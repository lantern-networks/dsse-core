package main

// plan_environment.go — the values each machine needs, derived from the plan rather than typed on it.
//
// ★★★ EVERY ENTRY HERE WAS ONCE SET BY HAND, AND EVERY ONE WAS A DEFECT WHEN IT WAS WRONG (2026-08-28, from
// standing up two real sites). The failures were silent in the way that matters: a machine that named another
// machine's address, a region that called itself by the name of the one it was packed from, two database
// members claiming one name, a region map whose two entries pointed at the same place. None of it was unknown
// when the deployment was decided. It is derived now.

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
)

// The ports a control-plane machine publishes its state and consensus on — the compose file's own defaults.
// Naming them here is what lets one region address another's.
const (
	planEtcdPortA = 12379
	planEtcdPortB = 12380
	planEtcdPortC = 12381
	// ★ WHERE MEMBERS GOSSIP. Clients use the ports above; members use this one, and until it was published
	// a member in another region could be told about this one and never reach it.
	planEtcdPeerPortA = 12390
	planPgPortA       = 15433
	planPgPortB       = 15434
	planPgAPIA        = 18008
	planPgAPIB        = 18009
	planCPAdminPortA  = 19543
	planCPDataPortA   = 19545
	planConsolePortA  = 19544
)

// MachineEnvironment is what one machine's deployment.env must say that is NOT the same on every machine.
// Everything else in that file belongs to the deployment and is carried unchanged.
func (p *Plan) MachineEnvironment(machineName string) (map[string]string, error) {
	region, machine, ok := p.find(machineName)
	if !ok {
		return nil, fmt.Errorf("this plan has no machine called %q", machineName)
	}
	env := map[string]string{}

	// ★ WHICH REGION THIS IS. The name devices use to choose a region and the name every record carries.
	env["DSSE_EDGE_REGION"] = strings.ToLower(strings.TrimSpace(region.ID))

	// ★★★ AND WHICH MACHINE THIS IS (2026-09-03, after a fourth machine was added and could not be found on
	// any screen). Nothing in a generated deployment named the machine it was generated for. A node reports
	// itself to the control plane as its container's hostname — a hex id that changes every time the container
	// is recreated — so the fleet a Console can show is a list of hex ids in regions, and the answer to "which
	// machine is behind" is not derivable from anything on screen.
	//
	// The plan already holds both: the name the operator wrote and the name TLS verifies. This carries them
	// onto the machine so the machine can say them.
	env["DSSE_NODE_NAME"] = strings.TrimSpace(machine.Name)
	// Only the machine that minted the deployment signs its certificates' renewals (certificate_renewal_service.go).
	env[certificateRenewalSignsEnv] = "0"
	if strings.EqualFold(strings.TrimSpace(machine.Name), strings.TrimSpace(p.foundingRegion().controlPlane().Name)) {
		env[certificateRenewalSignsEnv] = "1"
	}
	// The form the deployment keeps its data in is NOT the plan's to say: it is written where the deployment is made,
	// and carried as it is, so that -upgrade can tell a deployment it can move from one it cannot (deploymentFormKey;
	// eighteenth review of 2026-11-20 — written here, it made an earlier or unknown form this installer's).
	// Where this deployment publishes revocation lists, for the control plane: an interception authority it
	// makes for an organization names these origins in its certificates.
	if len(p.DeploymentCRLOrigins) > 0 {
		env["DSSE_DEPLOYMENT_CRL_ORIGINS"] = strings.Join(p.DeploymentCRLOrigins, ",")
	}
	// And that it publishes none, where the plan said so: -verify tells a declared absence from an undeclared one.
	if p.DeploymentCRLNotPublished {
		env[deploymentCRLNotPublishedEnv] = "1"
	}
	// ★★★ EVERY MACHINE'S ADDRESSES, FOR THE EDGES (2026-12-30). The machines publish ports for each other on
	// these addresses — the database's member and its Patroni API, the store, the control plane's own listeners
	// — and the firewall that keeps those ports to the deployment's machines lets an Edge through, which dials
	// outward for every steered device. An Edge refuses to carry a device's flow to one of these addresses on
	// any port but 443 and 80 (swg.SetDeploymentNodeAddresses).
	env["DSSE_DEPLOYMENT_NODE_ADDRESSES"] = strings.Join(p.nodeAddresses(), ",")
	if r := strings.TrimSpace(machine.Reachable); r != "" {
		env["DSSE_NODE_ADDRESS"] = r
	} else if len(machine.Addresses) > 0 {
		env["DSSE_NODE_ADDRESS"] = strings.TrimSpace(machine.Addresses[0])
	}

	// ★ WHICH ADDRESS EACH FRONT DOOR BINDS. A pair is two ADDRESSES because both doors are on 443.
	//
	// ★★★ A MACHINE THAT RUNS ONLY EDGES BINDS NO DOORWAY (2026-09-02). It sits BEHIND the region's front
	// door, so it needs one address and publishes its Edge ports there for the doorway to reach.
	if !machine.Holds.has("control-plane") && machine.Holds.has("edges") {
		// ★ ONLY A MACHINE WITHOUT A DOOR PUBLISHES ITS EDGE, and the compose file it is packed with is the
		// one that decides that — see edgePortsFor. These are the ports it publishes on.
		env["DSSE_EDGE_AGENT_PORT"] = fmt.Sprintf("%d", planEdgeBehindDoorAgentPort)
		env["DSSE_EDGE_ADMIN_PORT"] = fmt.Sprintf("%d", planEdgeBehindDoorAdminPort)
		// ★★★ AND IT TRUSTS THE DOOR THAT FRONTS IT, BY ADDRESS (2026-09-02). -trusted-front-doors expresses
		// trust as addresses, and it is what makes the PROXY protocol header believable — without it this Edge
		// drops every connection the doorway sends, and every device in the region arrives from nowhere. The
		// doorway is on another machine now, so the list has to name that machine rather than a container.
		doors := []string{}
		for _, other := range region.Machines {
			if !other.Holds.has("control-plane") {
				continue
			}
			for _, a := range other.Addresses {
				if a = strings.TrimSpace(a); a != "" {
					doors = append(doors, a)
				}
			}
		}
		if len(doors) > 0 {
			sort.Strings(doors)
			env["DSSE_TRUSTED_FRONT_DOORS"] = strings.Join(doors, ",")
		}
	} else {
		env["DSSE_REGION_BIND_A"] = strings.TrimSpace(machine.Addresses[0]) + ":"
		env["DSSE_REGION_PORT"] = "443"
	}

	// ★★★ THE EDGES OF THIS REGION THAT ARE NOT ON THIS MACHINE (2026-09-02). This is the seam that made
	// "Edges scaled horizontally behind the region's front door" possible, and until today NOTHING WROTE IT:
	// edgeFleetBackends read DSSE_EDGE_BACKENDS from deployment.env and no code path ever put a value there,
	// so every doorway named its own containers and a region could only grow by adding whole doorways beside
	// each other.
	//
	// Derived from the plan, so an operator declares machines and the doors follow. The health check is on the
	// admin port and traffic on the agent one — see edgeFleetServers.
	if machine.Holds.has("control-plane") {
		behind := []string{}
		for _, other := range p.doorwayEdgeCandidates(region) {
			if other.Name == machine.Name || (!p.oneRegionThreeNodes() && other.Holds.has("control-plane")) || !other.Holds.has("edges") {
				continue
			}
			if len(other.Addresses) == 0 {
				continue
			}
			at := strings.TrimSpace(other.Addresses[0])
			if declaredNodeMapProfile(p.Profile) {
				at = other.reachableAt()
			}
			behind = append(behind, fmt.Sprintf("%s:%d", at, planEdgeBehindDoorAgentPort))
		}
		if len(behind) > 0 {
			sort.Strings(behind)
			// A CP-only door has no local Edge. Name only the Edge machines that actually exist.
			if machine.Holds.has("edges") {
				behind = append([]string{"dsse-edge-a:8443"}, behind...)
			}
			env[edgeBackendsKey] = strings.Join(behind, ",")
		}
	}

	// ★★★ ONE MACHINE: ITS CONTAINERS MUST RESOLVE THE DEPLOYMENT'S OWN NAMES (2026-11-04, found by installing
	// docs/plans/single-region.json from the published 0.4.0 images). The control plane, the Edge and the database
	// reach each other by the plan's names, and the containers do not read the host's /etc/hosts. The guide told the
	// reader to fill four alias slots by hand with host-gateway, but the door binds the plan's address, not the
	// gateway, so the documented value reached nothing on 443. The plan already knows the one address that answers.
	// Plans with more than one machine use DNS (or the declared node maps above) and are left alone, because a
	// hosts entry silently beats DNS.
	if len(p.machines()) == 1 && !declaredNodeMapProfile(p.Profile) && machine.Holds.has("control-plane") && len(machine.Addresses) > 0 {
		at := strings.TrimSpace(machine.Addresses[0])
		planes := p.PlaneNamesFor(region.ID)
		for i, name := range []string{machine.reachableName(), planes["agents"], planes["admin"], planes["authority"]} {
			if name != "" && at != "" && name != at {
				env[fmt.Sprintf("DSSE_HOST_ALIAS_%d", i+1)] = name + ":" + at
			}
		}
	}

	// ★★★ WHERE A CONTROL PLANE REPORTS ITS AUTHENTICATION-ROLLOUT EVIDENCE (0.4.1 final acceptance A, 2026-11-09).
	// The report went to DSSE_AUTHORITY_ORIGIN, https://authority.<deployment> — a name the names report never
	// listed, and on one machine none of the container aliases. So on the single-region and three-region plans no
	// control plane ever reported: the census stayed incomplete (node-a/cp "awaiting-first-report"), and
	// revocation reauthentication, grant evidence, single-request grants and ceremony recovery never switched on.
	// Its region's authority name is listed for every plan, aliased on one machine, and routed by that region's
	// door to whichever control plane leads. DSSE_AUTHORITY_ORIGIN itself is left alone: the doorway renderer
	// derives the deployment's own names from it. The declared node maps already reach their authority and keep
	// the value they were walked with.
	if machine.Holds.has("control-plane") && !declaredNodeMapProfile(p.Profile) {
		if authority := p.PlaneNamesFor(region.ID)["authority"]; authority != "" {
			env["DSSE_AUTH_ROLLOUT_REPORT_ORIGIN"] = "https://" + authority
		}
	}

	// ★ THE MAP OF EVERY REGION, IDENTICAL EVERYWHERE. An Edge holding a shorter one is healthy and hands its
	// devices a map missing the region it never heard about.
	env["DSSE_REGION_ENDPOINTS"] = p.RegionEndpoints()
	if p.oneRegionThreeNodes() {
		// A colocated CP can be a standby. Machine reports (including newly
		// issued grants) must reach the elected writer through the Region door,
		// rather than the local container merely because it is on the same Node.
		planes := p.PlaneNamesFor(region.ID)
		env["DSSE_CONTROL_PLANE"] = "https://" + planes["admin"]
		env["DSSE_CONTROL_PLANE_DATA"] = "https://" + planes["authority"]
		// Node-specific agent doors do not imply node-specific Console names.
		env["ADMIN_CONSOLE_ORIGINS"] = "https://" + p.PlaneNamesFor(region.ID)["console"]
	}
	if pub := strings.TrimSpace(p.Publisher); pub != "" {
		env["DSSE_AGENT_PUBLISHER"] = pub
	}

	// ★★★ THE CONSENSUS STORE OF THE WHOLE DEPLOYMENT, which lives in the founding region and which every
	// other region must reach. Published on the founding control plane's own address; advertised by a NAME,
	// so one value is correct at home and abroad.
	spanning := p.stateBearingRegions()
	founding := p.foundingRegion().controlPlane()
	etcd := []string{}
	if p.oneRegionThreeNodes() {
		env["DSSE_TOPOLOGY_PROFILE"] = p.Profile
		env[planHostAliasesKey] = p.oneRegionHostAliases(region)
		adminTargets, _ := json.Marshal(p.nodeAdminTargets())
		env[planNodeAdminKey] = string(adminTargets)
		// The front door has a fixed address inside this region's Compose subnet.
		// Keep its bind address and the Edge's trusted PROXY sender in the same network.
		octet := regionSubnetOctet(region.ID)
		env["DSSE_SUBNET"] = fmt.Sprintf("10.%d.0.0/16", octet)
		env["DSSE_SUBNET_RANGE"] = fmt.Sprintf("10.%d.1.0/24", octet)
		env["DSSE_SUBNET_V6"] = fmt.Sprintf("fd00:d55e:%d::/64", octet)
		env["DSSE_FRONT_DOOR_A"] = fmt.Sprintf("10.%d.0.5", octet)
		for key, address := range fixedServiceAddresses(octet) {
			env[key] = address
		}
		// The Console on this node is a backend of every node's doorway, so a connection from another node's
		// door arrives from that machine's address; it may state the browser's address only from those.
		consoleDoors := []string{env["DSSE_FRONT_DOOR_A"]}
		for _, m := range region.Machines {
			if !m.Holds.has("control-plane") {
				continue
			}
			etcd = append(etcd, fmt.Sprintf("'%s:%d'", m.reachableName(), planEtcdPortA))
			if !strings.EqualFold(m.Name, machine.Name) {
				consoleDoors = append(consoleDoors, dedupeSorted(m.Addresses, m.reachableAt())...)
			}
		}
		env["DSSE_CONSOLE_TRUSTED_FRONT_DOORS"] = strings.Join(dedupeSorted(consoleDoors[1:], consoleDoors[0]), ",")
		quorumEndpoints := []string{}
		for _, m := range region.Machines {
			if !m.Holds.has("control-plane") {
				continue
			}
			quorumEndpoints = append(quorumEndpoints, fmt.Sprintf("https://%s:%d", m.reachableName(), planEtcdPortA))
		}
		quorumJSON, _ := json.Marshal(quorumEndpoints)
		env["DSSE_CP_QUORUM_ENDPOINTS"] = string(quorumJSON)
	} else if len(spanning) > 1 {
		// ★★★ ONE MEMBER IN EACH STATE-BEARING REGION. Every one of them is a client endpoint, and Patroni is
		// told all of them: the cluster it asks for its member list will answer with these.
		for _, r := range spanning {
			etcd = append(etcd, fmt.Sprintf("'%s:%d'", r.controlPlane().reachableName(), planEtcdPortA))
		}
	} else {
		// ★ ONE REGION MEANS ONE MEMBER (2026-09-03) — see stateBearingServicesFor. Naming three here while
		// the compose file renders one is how Patroni ends up waiting for members that do not exist.
		etcd = append(etcd, fmt.Sprintf("'%s:%d'", founding.reachableName(), planEtcdPortA))
	}
	env["DSSE_ETCD_HOSTS"] = strings.Join(etcd, ",")

	if machine.Holds.has("control-plane") {
		local := strings.TrimSpace(machine.Addresses[0])
		reach := machine.reachableName()
		switch {
		// ★ EVERY STATE-HOLDING MEMBER SPEAKS TLS AND ASKS FOR A CLIENT CERTIFICATE, the one-host deployment
		// included (2026-11-07, security review S4). The one-host member used to listen in the clear on the
		// grounds that its container network never leaves the machine; but the Edge on that same host dials
		// outward on behalf of every steered device, and the store that decides which database is primary
		// must not be one DNS answer away from any of them. The member material is minted for every control
		// plane already; only this condition kept the single member from using it.
		//
		// ★ AND THE FOUNDING REGION HOLDS STATE WHETHER OR NOT IT SAYS SO: it is where the database is
		// minted (stateBearingRegions), so a plan that omits holds_state on it must land here too.
		case region.Founding || region.HoldsState || p.oneRegionThreeNodes():
			// ★★★ THIS REGION'S ONE MEMBER OF THE DEPLOYMENT'S ONE STORE (2026-08-31).
			env["DSSE_ETCD_A_NAME"] = storeMemberName(region.ID)
			if p.oneRegionThreeNodes() {
				env["DSSE_ETCD_A_NAME"] = storeMemberNameForMachine(machine)
			}
			env["DSSE_ETCD_A_PUBLISH"] = fmt.Sprintf("%s:%d", local, planEtcdPortA)
			env["DSSE_ETCD_A_PEER_PUBLISH"] = fmt.Sprintf("%s:%d", local, planEtcdPeerPortA)
			env["DSSE_ETCD_A_ADVERTISE"] = fmt.Sprintf("https://%s:%d", reach, planEtcdPortA)
			env["DSSE_ETCD_A_PEER_ADVERTISE"] = fmt.Sprintf("https://%s:%d", reach, planEtcdPeerPortA)

			// ★★★ AND IT IS ENCRYPTED, BECAUSE OF WHERE IT NOW GOES (2026-08-31). A store with a member in
			// another region carries which database is primary across whatever is between them, which between
			// two cloud regions nobody has peered is the public network. The database beside it was fixed the
			// same way when its sslmode was disable.
			//
			// ★ PEER AND CLIENT ARE SEPARATE, AND BOTH ARE ASKED FOR A CERTIFICATE. Encrypting without
			// requiring one leaves a peer anybody can be; the material is issued from this deployment's own
			// store authority, which nothing outside these machines has.
			for _, kv := range storeTransportEnvironment() {
				env[kv[0]] = kv[1]
			}

			// ★★★ THE FOUNDING MEMBER STARTS A CLUSTER OF ONE, AND THE OTHERS JOIN IT (2026-08-31).
			//
			// A static three-member bootstrap needs all three machines at once, and the install order is
			// sequential — the founding region would stop being able to finish on its own, because its
			// control plane waits for a database whose Patroni waits for a quorum that needs machines nobody
			// has built yet.
			//
			// ★ AND EACH JOINER IS ADDED AS A LEARNER FIRST. `member add` changes the quorum the instant it
			// runs: adding a second voting member to a cluster of one makes the quorum two, so a joiner that
			// then fails to start takes the founding region's database read-only — with no way back, because
			// the store is what would have to agree to remove it. Learners do not count toward quorum, are
			// refused promotion by the server until they have caught up, and reject client traffic until they
			// are promoted. The install order carries `member add --learner` and `member promote` for exactly
			// this reason. See the design note beside this shape.
			members := []string{}
			if p.oneRegionThreeNodes() {
				for _, m := range region.Machines {
					members = append(members, storeMemberNameForMachine(m)+"="+storeMemberPeerURLForMachine(m))
					if strings.EqualFold(m.Name, machine.Name) {
						break
					}
				}
			} else {
				for _, r := range spanning {
					members = append(members, storeMemberName(r.ID)+"="+p.storeMemberPeerURL(r))
					if strings.EqualFold(r.ID, region.ID) {
						break // a joining member names the cluster as it will be when it joins
					}
				}
			}
			env["DSSE_ETCD_INITIAL_CLUSTER"] = strings.Join(members, ",")
			// ★★★ AND THE LOG STORE'S MEMBERS, ALL OF THEM, ON EVERY MACHINE (see the_log_store_is_one_store.go).
			// Unlike the list above this does not stop at this machine: Keeper's membership is fixed, and a
			// machine that names fewer members than the others disagrees with them about what a majority is.
			var logMembers []logStoreMember
			selfMember := ""
			if p.oneRegionThreeNodes() {
				for _, m := range region.Machines {
					logMembers = append(logMembers, logStoreMember{Name: storeMemberNameForMachine(m), Host: m.reachableName()})
					if strings.EqualFold(m.Name, machine.Name) {
						selfMember = storeMemberNameForMachine(m)
					}
				}
			} else {
				for _, r := range spanning {
					logMembers = append(logMembers, logStoreMember{Name: storeMemberName(r.ID), Host: r.controlPlane().reachableName()})
					if strings.EqualFold(r.ID, region.ID) {
						selfMember = storeMemberName(r.ID)
					}
				}
			}
			logEnv, lerr := logStoreEnvironment(logMembers, selfMember, local)
			if lerr != nil {
				return nil, lerr
			}
			for k, v := range logEnv {
				env[k] = v
			}
			if region.Founding && (!p.oneRegionThreeNodes() || machine.Name == region.controlPlane().Name) {
				env["DSSE_ETCD_INITIAL_CLUSTER_STATE"] = "new"
			} else {
				env["DSSE_ETCD_INITIAL_CLUSTER_STATE"] = "existing"
			}
		case region.Founding:
			// One member: the B and C addresses named nothing once the store stopped rendering them.
			env["DSSE_ETCD_A_PUBLISH"] = fmt.Sprintf("%s:%d", local, planEtcdPortA)
			env["DSSE_ETCD_A_ADVERTISE"] = fmt.Sprintf("http://%s:%d", reach, planEtcdPortA)
			for k, v := range oneMachineLogStoreEnvironment(storeMemberName(region.ID)) {
				env[k] = v
			}
		}
		// ★★★ AND WHAT ITS DATABASE MEMBERS CALL THEMSELVES. The default is the compose service name, the
		// same in every region — so the second region's first member announces a name the deployment already
		// has, and Patroni refuses it outright. One cluster spans every region.
		env["DSSE_PG_A_NAME"] = "dsse-pg-" + env["DSSE_EDGE_REGION"] + "-a"
		if p.oneRegionThreeNodes() {
			env["DSSE_PG_A_NAME"] = "dsse-pg-" + strings.ToLower(strings.TrimSpace(machine.Name))
		}
		env["DSSE_PG_B_NAME"] = "dsse-pg-" + env["DSSE_EDGE_REGION"] + "-b"
		env["DSSE_PG_A_MEMBER_PUBLISH"] = fmt.Sprintf("%s:%d", local, planPgPortA)
		env["DSSE_PG_B_MEMBER_PUBLISH"] = fmt.Sprintf("%s:%d", local, planPgPortB)
		env["DSSE_PG_A_API_PUBLISH"] = fmt.Sprintf("%s:%d", local, planPgAPIA)
		env["DSSE_PG_B_API_PUBLISH"] = fmt.Sprintf("%s:%d", local, planPgAPIB)
		env["DSSE_PG_A_ADVERTISE"] = fmt.Sprintf("%s:%d", reach, planPgPortA)
		env["DSSE_PG_B_ADVERTISE"] = fmt.Sprintf("%s:%d", reach, planPgPortB)
		env["DSSE_PG_A_API_ADVERTISE"] = fmt.Sprintf("%s:%d", reach, planPgAPIA)
		env["DSSE_PG_B_API_ADVERTISE"] = fmt.Sprintf("%s:%d", reach, planPgAPIB)
	}

	// ★★★ THE DATABASE MEMBERS IN THE OTHER REGIONS. The deployment has ONE primary and it can be in any
	// region; a door knowing only local members has no backend whenever the primary is elsewhere, and
	// everything that needs the database stops — measured, in the region that was still healthy.
	peers := []string{}
	for _, other := range p.Regions {
		if strings.EqualFold(other.ID, region.ID) {
			continue
		}
		cp := other.controlPlane()
		if cp.reachableName() == "" {
			continue
		}
		// ★ THE ADDRESS, NOT THE NAME. This door speaks plain TCP and verifies nothing, and its server lines
		// carry no resolvers — so a name here is resolved once, at start-up, inside a container. See
		// PlanMachine.ReachableAddress: given a name, the peer sat at ECONNRESET while that very name answered
		// 200 from inside the same container.
		// ★ ONE MEMBER PER MACHINE SINCE 2026-09-02 — the second beside the first was retired, so a region
		// contributes one address, not two.
		peers = append(peers, fmt.Sprintf("%s:%d:%d", cp.reachableAt(), planPgPortA, planPgAPIA))
	}
	sort.Strings(peers)
	env["DSSE_PG_PEERS"] = strings.Join(peers, ",")

	// ★★★ EVERY MEMBER OF THE DEPLOYMENT'S DATABASE, FOR THE CLIENT TO CHOOSE BETWEEN (2026-09-02). The proxy
	// that used to stand in front of the database on this machine is gone: it health-checked Patroni's REST
	// port and forwarded to whichever member led, which libpq does itself given the list and
	// target_session_attrs=read-write. Local member first — a control plane that can be served from its own
	// machine should be.
	hosts := []string{fmt.Sprintf("dsse-postgres-a:%d", 5432)}
	for _, other := range p.Regions {
		if strings.EqualFold(other.ID, region.ID) {
			continue
		}
		if cp := other.controlPlane(); cp.reachableAt() != "" {
			hosts = append(hosts, fmt.Sprintf("%s:%d", cp.reachableAt(), planPgPortA))
		}
	}
	env["DSSE_PG_HOSTS"] = strings.Join(hosts, ",")

	// ★★★ THE OTHER EDGE MACHINES OF THIS REGION (2026-09-02). A connector attaches to ONE Edge of its region
	// and every other node reaches its estate by relaying to that one, so a region that grows by adding Edge
	// machines needs each of them to know the others. Until today this was a container name — the second Edge
	// beside the first — which is the co-location that has been retired.
	if machine.Holds.has("edges") {
		siblings := []string{}
		for _, other := range region.Machines {
			if other.Name == machine.Name || !other.Holds.has("edges") || len(other.Addresses) == 0 {
				continue
			}
			siblings = append(siblings, siblingEdgeURL(other))
		}
		if len(siblings) > 0 {
			sort.Strings(siblings)
			env["DSSE_EDGE_SIBLINGS"] = strings.Join(siblings, ",")
		}
	}

	// ★★★ AND THE TWO DOORS THAT CROSS REGIONS, BY NAME AND AT AN ADDRESS (2026-08-28).
	//
	// DSSE_REGION_ENDPOINTS is what DEVICES are handed, so it names each region's agent plane and nothing
	// else — an address in it would be an address on every device. The doors need somewhere to CONNECT, and
	// their server lines resolve nothing at run time. Both come from the plan, so this is still one answer
	// rather than a second list to keep in step: written name@address, TLS verifies the name and the
	// connection goes to the address.
	//
	// ★★★ AT THE OTHER CONTROL PLANE ITSELF, NOT AT ITS REGION'S DOOR (2026-11-06, measured on a three-region
	// deployment). Stopping only region-a's front door, while region-a's control plane went on leading, left
	// every other region's Console answering 502 at sign-in: their doors reached the leader only THROUGH
	// region-a's door, and leadership does not move while the leader is healthy. Devices and connectors
	// failed over in seconds and administration stopped everywhere. Each region's one control plane now
	// publishes its admin and data listeners on its own private address (DSSE_CP_A_BIND below), the way the
	// one-region three-node and multi-edge profiles already do, and the doors reach those.
	//
	// ★ THE DOORWAYS STAY, AS A SEPARATE WAY TO THE LEADER. A deployment upgraded one machine at a time has
	// peers that were rendered before this and publish nothing yet; until they are re-rendered the door still
	// finds the leader through them, but only while no direct one answers, and only a doorway whose own region
	// leads (see the_edges_door_must_reach_the_other_regions.go).
	admin, data, adminDoors, dataDoors := []string{}, []string{}, []string{}, []string{}
	for _, other := range p.Regions {
		if strings.EqualFold(other.ID, region.ID) {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(other.ID))
		at := other.controlPlane().reachableAt()
		if at == "" {
			continue
		}
		admin = append(admin, fmt.Sprintf("https://%s@%s:%d", p.PlaneNamesFor(id)["admin"], at, planCPAdminPortA))
		data = append(data, fmt.Sprintf("https://%s@%s:%d", p.PlaneNamesFor(id)["authority"], at, planCPDataPortA))
		// The doorway is checked by that region's own node name (see the_edges_door_must_reach_the_other_regions.go).
		node := fmt.Sprintf("%s-control-plane-a.admin.%s", id, strings.TrimSpace(p.Deployment))
		adminDoors = append(adminDoors, fmt.Sprintf("https://%s@%s:443", node, at))
		dataDoors = append(dataDoors, fmt.Sprintf("https://%s@%s:443", node, at))
	}
	sort.Strings(admin)
	sort.Strings(data)
	sort.Strings(adminDoors)
	sort.Strings(dataDoors)
	if p.dedicatedMultiEdge() {
		// That profile renders its own direct peers (threeRegionEnvironment, below); its Edge-only machines
		// keep what they have always been handed.
		admin, data, adminDoors, dataDoors = adminDoors, dataDoors, nil, nil
	}
	env["DSSE_CP_PEERS"] = strings.Join(admin, ",")
	env[controlPlaneDoorwayPeersKey] = strings.Join(adminDoors, ",")
	env[controlPlaneDataDoorwayPeersKey] = strings.Join(dataDoors, ",")
	if len(adminDoors) > 0 && machine.Holds.has("control-plane") && len(machine.Addresses) > 0 {
		// Bound to this machine's own address only: the listeners are for the other control planes'
		// doors, not additional public mouths.
		env["DSSE_CP_A_BIND"] = strings.TrimSpace(machine.Addresses[0]) + ":"
		env["DSSE_CP_A_ADMIN_PORT"] = fmt.Sprint(planCPAdminPortA)
		env["DSSE_CP_A_DATA_PORT"] = fmt.Sprint(planCPDataPortA)
	}
	// ★★★ AND WHERE AN EDGE MAY ASK WHEN THE REGION IT ASKS DIES (2026-08-28, reported by -verify): "this
	// deployment spans more than one region and every Edge takes configuration from ONE control-plane
	// address. Losing the region that answers it leaves every Edge — in every region — serving what it last
	// applied, with nowhere to ask and nothing to show for it."
	//
	// The plan knows every region's control plane, so the list is derived rather than asked for.
	//
	// ★ AND IN THE SHAPE THE START SCRIPT READS: region=URL, semicolon-separated. A list of bare URLs is
	// accepted by the file and used by nothing — start-edge.sh keys it by region, and the Edge went on taking
	// configuration from one address while deployment.env said otherwise.
	endpoints := []string{}
	for _, r := range p.Regions {
		id := strings.ToLower(strings.TrimSpace(r.ID))
		endpoints = append(endpoints, id+"=https://"+p.PlaneNamesFor(id)["admin"])
	}
	sort.Strings(endpoints)
	env["DSSE_CP_ENDPOINTS"] = strings.Join(endpoints, ";")

	// ★★★ AND WHERE THE SAME REGIONS ARE WRITTEN TO (2026-08-31). The list above is where a node READS from.
	// What it WRITES — the history it recorded, an enrolment it completed, a connector that joined — goes to
	// the DATA plane, which is a different NAME of the same region. start-edge.sh has read this since
	// 2026-08-25 and turns it into -config-source-data-endpoints; nothing wrote it, so an Edge that had
	// followed leadership for reading still shipped to one fixed address.
	dataEndpoints := []string{}
	for _, r := range p.Regions {
		id := strings.ToLower(strings.TrimSpace(r.ID))
		dataEndpoints = append(dataEndpoints, id+"=https://"+p.PlaneNamesFor(id)["authority"])
	}
	sort.Strings(dataEndpoints)
	env["DSSE_CP_DATA_ENDPOINTS"] = strings.Join(dataEndpoints, ";")

	// ★ AND WHICH ONE THIS NODE PREFERS: its own region, so a deployment whose leader is at home does not
	// send every read across an ocean to discover that.
	// ★★★ AND THE MESH, WHEN THE PLAN SAYS THIS DEPLOYMENT HAS ONE (2026-09-01). start-edge.sh has read
	// DSSE_MESH_PEERS since 2026-08-25 and the printed order names the mesh as a step; nothing wrote it, so
	// the step could only be done by composing peer URLs by hand from names this plan already holds. Empty
	// stays the default and stays a decision — see Plan.Mesh — but a deployment that declared one gets the
	// addresses derived rather than typed, in both directions, because a mesh link is mutual and a hand-typed
	// half looks like a network fault.
	if peers := p.MeshPeersFor(region.ID); peers != "" {
		env["DSSE_MESH_PEERS"] = peers
	}
	env["DSSE_CP_HOME"] = strings.ToLower(strings.TrimSpace(region.ID))
	if machine.Holds.has("edges") {
		if targets := p.regionalIngestTargets(region, machine); targets != "" {
			env["DSSE_CP_INGEST_TARGETS"] = targets
		}
	}
	env["DSSE_CP_DATA_PEERS"] = strings.Join(data, ",")
	if p.oneRegionThreeNodes() {
		// The existing region loops intentionally skip their own region. This profile has
		// three independently addressable stateful machines *inside* that one region.
		// The peer leader checks use these published ports. Bind them to the Node's
		// private address so the direct CP listeners are not additional public mouths.
		env["DSSE_CP_A_BIND"] = strings.TrimSpace(machine.Addresses[0]) + ":"
		env["DSSE_CP_A_ADMIN_PORT"] = fmt.Sprint(planCPAdminPortA)
		env["DSSE_CP_A_DATA_PORT"] = fmt.Sprint(planCPDataPortA)
		env["DSSE_EDGE_BIND"] = strings.TrimSpace(machine.Addresses[0]) + ":"
		env["DSSE_CONSOLE_BIND"] = strings.TrimSpace(machine.Addresses[0]) + ":"
		env["DSSE_CONSOLE_PORT"] = fmt.Sprint(planConsolePortA)
		env["DSSE_CONSOLE_LOCAL_CP_LEADER_URL"] = "https://dsse-control-plane-a:9443/leader"
		env["DSSE_CONSOLE_LOCAL_CP_LEADER_NAME"] = p.PlaneNamesFor(region.ID)["admin"]
		pgPeers, pgHosts, adminPeers, dataPeers := []string{},
			[]string{"dsse-postgres-a:5432"}, []string{}, []string{}
		consoleBackends, portalPeers, portalOrigins := []string{}, []string{}, []string{}
		trusted := []string{fmt.Sprintf("10.%d.0.5", regionSubnetOctet(region.ID))}
		// The Console leaves for admin.<host> and <node>.admin.<host> through this machine's door; every other
		// node's door routes the same names, so it may leave through those when this one is stopped
		// (acceptance C, 2026-11-08: one stopped entrance cost sign-in at all three).
		doorFallbacks := []string{}
		for _, candidate := range region.Machines {
			consoleBackends = append(consoleBackends, fmt.Sprintf("%s:%d", candidate.reachableAt(), planConsolePortA))
			portalOrigins = append(portalOrigins, "https://"+strings.ToLower(strings.TrimSpace(candidate.Portal)))
			if !strings.EqualFold(candidate.Name, machine.Name) {
				portalPeers = append(portalPeers, strings.ToLower(strings.TrimSpace(candidate.Portal))+"@"+candidate.reachableAt())
			}
		}
		for _, other := range region.Machines {
			if strings.EqualFold(other.Name, machine.Name) {
				continue
			}
			at := other.reachableAt()
			pgPeers = append(pgPeers, fmt.Sprintf("%s:%d:%d", at, planPgPortA, planPgAPIA))
			pgHosts = append(pgHosts, fmt.Sprintf("%s:%d", at, planPgPortA))
			// Reach the peer CP itself. Sending a leader probe through another Node's
			// region doorway can report that doorway healthy because it routes back to
			// this Node, and can create a forwarding loop after a leader change.
			adminPeers = append(adminPeers, fmt.Sprintf("https://%s@%s:%d", p.PlaneNamesFor(region.ID)["admin"], at, planCPAdminPortA))
			dataPeers = append(dataPeers, fmt.Sprintf("%s:%d:%d", at, planCPDataPortA, planCPAdminPortA))
			trusted = append(trusted, at)
			doorFallbacks = append(doorFallbacks, net.JoinHostPort(at, "443"))
		}
		sort.Strings(pgPeers)
		sort.Strings(adminPeers)
		sort.Strings(dataPeers)
		sort.Strings(trusted)
		sort.Strings(consoleBackends)
		sort.Strings(portalPeers)
		sort.Strings(portalOrigins)
		env["DSSE_PG_PEERS"] = strings.Join(pgPeers, ",")
		env["DSSE_PG_HOSTS"] = strings.Join(pgHosts, ",")
		env["DSSE_CP_PEERS"] = strings.Join(adminPeers, ",")
		env["DSSE_CP_DATA_PEERS"] = strings.Join(dataPeers, ",")
		env["DSSE_CONSOLE_BACKENDS"] = strings.Join(consoleBackends, ",")
		env["DSSE_CONSOLE_LOCAL_BACKEND"] = fmt.Sprintf("%s:%d", machine.reachableAt(), planConsolePortA)
		env["DSSE_CONSOLE_DOOR_FALLBACKS"] = strings.Join(doorFallbacks, ",")
		// The Edge and control plane on this machine leave through the same doors (third walk, C-1); only a
		// dial to this machine's door may take the detour.
		env["DSSE_EDGE_DOOR_FALLBACKS"] = strings.Join(doorFallbacks, ",")
		env["DSSE_EDGE_LOCAL_DOORS"] = net.JoinHostPort(env["DSSE_FRONT_DOOR_A"], "443")
		env["DSSE_PORTAL_PEERS"] = strings.Join(portalPeers, ",")
		env["DSSE_STEPUP_PORTAL_ORIGINS"] = strings.Join(portalOrigins, ",")
		env["DSSE_TRUSTED_FRONT_DOORS"] = strings.Join(trusted, ",")
		env["DSSE_EDGE_AGENT_PORT"] = fmt.Sprint(planEdgeBehindDoorAgentPort)
		env["DSSE_EDGE_ADMIN_PORT"] = fmt.Sprint(planEdgeBehindDoorAdminPort)
		// New mux connections can land on any healthy Edge. The legacy multi-request
		// session API is disabled on those Edges, so a follow-up cannot lose its owner.
		env["DSSE_EDGE_BALANCE"] = "leastconn"
		env["DSSE_STEER_MUX_ONLY"] = "true"
		env["DSSE_EDGE_CHECK_TLS_NAME"] = p.PlaneNamesFor(region.ID)["agents"]
		env["DSSE_NODE_PORTAL_NAME"] = strings.ToLower(strings.TrimSpace(machine.Portal))
		env["DSSE_CLIENTLESS_BASE_URL"] = "https://" + env["DSSE_NODE_PORTAL_NAME"]
	}
	if p.dedicatedMultiEdge() {
		p.threeRegionEnvironment(region, machine, env)
	}
	if p.Archive != nil {
		env["DSSE_ARCHIVE_ENDPOINT"] = p.Archive.Endpoint
		env["DSSE_ARCHIVE_BUCKET"] = p.Archive.Bucket
		env["DSSE_ARCHIVE_REGION"] = p.Archive.Region
		env["DSSE_ARCHIVE_AUTH_MODE"] = p.Archive.AuthMode
		env["DSSE_ARCHIVE_WEBHOOK_URL"] = p.Archive.WebhookURL
	}
	for key, value := range map[string]string{"DSSE_IMAGE": p.ServiceImage, "DSSE_CONSOLE_IMAGE": p.ConsoleImage, "DSSE_IMAGE_REVISION": p.ImageRevision} {
		if value != "" {
			env[key] = value
		}
	}
	if d := p.DataLayer; d != nil {
		env["DSSE_ETCD_IMAGE"] = d.EtcdImage
		env["DSSE_POSTGRES_IMAGE"] = d.PostgresImage
		env["DSSE_PSQL_IMAGE"] = d.PostgresToolsImage
		env["DSSE_HAPROXY_IMAGE"] = d.HAProxyImage
		env["DSSE_POSTGRES_MAJOR"] = fmt.Sprintf("%d", d.PostgresMajor)
	}

	if declaredNodeMapProfile(p.Profile) {
		// These profiles require an operator-provisioned browser SAN pair on
		// every Edge. CP-only hosts issue the same profile contract without
		// holding those browser private keys themselves.
		env[stepUpPortalCertEnvKey] = "operator"
	}
	if p.oneRegionMultiEdge() {
		// One state-bearing host is intentional; do not invent three voters.
		env["DSSE_CP_QUORUM_ENDPOINTS"] = ""
	}
	if declaredNodeMapProfile(p.Profile) {
		env[consoleLeaderRoutingKey] = p.consoleLeaderRouting(machine)
		env[entrancePortalOriginsKey] = p.entrancePortalOrigins()
	}
	return env, nil
}

// PlanEnvironmentFor writes those values into a deployment.env, replacing what is there and appending what is
// not. A value the plan does not decide is left exactly as it was.
func PlanEnvironmentFor(env string, values map[string]string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := strings.Split(env, "\n")
	for _, key := range keys {
		set := false
		for i, line := range lines {
			if k, _, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == key {
				lines[i] = key + "=" + shellQuoted(values[key])
				set = true
				break
			}
		}
		if !set {
			lines = append(lines, key+"="+shellQuoted(values[key]))
		}
	}
	return withTrailingNewline(strings.Join(lines, "\n"))
}

func (p *Plan) find(machineName string) (PlanRegion, PlanMachine, bool) {
	machineName = strings.ToLower(strings.TrimSpace(machineName))
	for _, r := range p.Regions {
		for _, m := range r.Machines {
			if strings.ToLower(strings.TrimSpace(m.Name)) == machineName {
				return r, m, true
			}
		}
	}
	return PlanRegion{}, PlanMachine{}, false
}

// shellQuoted wraps a value for a file that is SOURCED.
//
// ★★★ THE VALUE THAT ALREADY HAD QUOTES IN IT (2026-08-28, caught by reading a packed machine). etcd wants its
// hosts quoted individually — 'a:2379','b:2379' — and wrapping that in single quotes again produced
//
//	DSSE_ETCD_HOSTS=''cp-a.dsse.lab:12379','cp-a.dsse.lab:12380''
//
// which a shell reads as something else entirely. Nothing would have reported it: the file sources without
// error and the consensus store is simply somewhere else.
func shellQuoted(value string) string {
	if !strings.Contains(value, "'") {
		return "'" + value + "'"
	}
	if !strings.ContainsAny(value, "\"$`\\") {
		return `"` + value + `"`
	}
	// Use the same escape form as the deployment writer and its reader.
	// Double quotes interpret backslashes; a trailing one even consumes the
	// closing quote and makes the generated file impossible to source.
	return shellQuote(value)
}

// siblingEdgeURL is how one Edge of a region dials another.
//
// ★★★ IT WAS AN ADDRESS, AND NO EDGE'S CERTIFICATE CARRIES ONE (2026-09-03, measured on a region given a
// second Edge machine — the first time this link has been exercised anywhere).
//
//	mesh peer tokyo-east (wss://10.21.1.158:8443/mesh/ingress/tunnel) link down:
//	  tls: failed to verify certificate: x509: certificate is valid for 10.77.0.10, 127.0.0.1, ::1,
//	  not 10.21.1.158
//
// 10.77.0.10 is the Edge's address on its own compose network — the only IP in the leaf. Every machine's
// leaf is otherwise identical and carries NAMES, including this one: CertificateNames() puts each machine's
// Reachable into every leaf, precisely so a node can be verified when another node dials it.
//
// So the sibling link has never come up on any deployment: it dialled by an address the certificate could
// not vouch for, retried every two seconds, and the only symptom was a log line. The relay it exists for —
// a flow arriving at one Edge of a region for a connector whose tunnel another Edge holds — silently had no
// path, and the door's source hashing makes that pairing ordinary rather than rare.
//
// ★ A MACHINE WITH NO Reachable KEEPS THE ADDRESS. It cannot be verified by name because it has none, and a
// deployment that has always worked that way is not made worse by this.
func siblingEdgeURL(m PlanMachine) string {
	host := strings.TrimSpace(m.Reachable)
	if host == "" {
		host = strings.TrimSpace(m.Addresses[0])
	}
	return fmt.Sprintf("wss://%s:%d/mesh/ingress/tunnel", host, planEdgeBehindDoorAgentPort)
}

// storeTransportEnvironment is the one answer to "how does a consensus-store member speak": TLS on both the
// client and the peer port, a certificate required on both, the member material minted beside the compose
// file, and Patroni's own client pair. Every generator that writes a state-holding member uses it, so there
// is no path on which the store listens in the clear (review R1).
func storeTransportEnvironment() [][2]string {
	const caPath, certPath, keyPath = "/deployment/store-ca.pem", "/deployment/store-member.pem", "/deployment/store-member-key.pem"
	return [][2]string{
		{"DSSE_ETCD_LISTEN_CLIENT_URLS", "https://0.0.0.0:2379"},
		{"DSSE_ETCD_LISTEN_PEER_URLS", "https://0.0.0.0:2380"},
		{"DSSE_ETCD_TRUSTED_CA_FILE", caPath},
		{"DSSE_ETCD_CERT_FILE", certPath},
		{"DSSE_ETCD_KEY_FILE", keyPath},
		{"DSSE_ETCD_CLIENT_CERT_AUTH", "true"},
		{"DSSE_ETCD_PEER_TRUSTED_CA_FILE", caPath},
		{"DSSE_ETCD_PEER_CERT_FILE", certPath},
		{"DSSE_ETCD_PEER_KEY_FILE", keyPath},
		{"DSSE_ETCD_PEER_CLIENT_CERT_AUTH", "true"},
		{"DSSE_ETCD_CLIENT_SCHEME", "https"},
		{"DSSE_ETCD_CLIENT_CACERT", caPath},
		{"DSSE_ETCD_CLIENT_CERT", "/run/dsse-postgres-tls/store-client.pem"},
		{"DSSE_ETCD_CLIENT_KEY", "/run/dsse-postgres-tls/store-client-key.pem"},
	}
}

// oneHostStoreTransportEnvironment is storeTransportEnvironment for the deployment generated without a plan
// (-host): one member, named as its compose service, advertising itself over TLS. The member certificate
// minted beside deployment.env carries that name (storeMemberMaterialFor falls back to it).
func oneHostStoreTransportEnvironment() [][2]string {
	out := [][2]string{
		{"DSSE_ETCD_HOSTS", "'dsse-store-a:2379'"},
		{"DSSE_ETCD_A_NAME", "dsse-store-a"},
		{"DSSE_ETCD_A_ADVERTISE", "https://dsse-store-a:2379"},
		{"DSSE_ETCD_A_PEER_ADVERTISE", "https://dsse-store-a:2380"},
		{"DSSE_ETCD_INITIAL_CLUSTER", "dsse-store-a=https://dsse-store-a:2380"},
		{"DSSE_ETCD_INITIAL_CLUSTER_STATE", "new"},
	}
	// One log store member beside the one store member (the_log_store_is_one_store.go).
	logEnv := oneMachineLogStoreEnvironment("dsse-store-a")
	for _, k := range logStoreEnvironmentKeys {
		if v, ok := logEnv[k]; ok {
			out = append(out, [2]string{k, v})
		}
	}
	return append(out, storeTransportEnvironment()...)
}
