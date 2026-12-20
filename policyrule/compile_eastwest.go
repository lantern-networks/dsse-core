package policyrule

import (
	"github.com/lantern-networks/dsse-core/model"
	"log"

	"github.com/lantern-networks/dsse-core/decision"
)

// sourceNoMatchSentinel is emitted as the device selector when an authored rule's source resolves to ZERO
// device identities (e.g. its source devices are not enrolled yet). It can never equal a real device id, so
// the rule matches nothing — fail-closed — instead of degrading to a wildcard source. The NUL byte keeps it
// distinct from any legitimate identifier.
const sourceNoMatchSentinel = "\x00no-such-source-device"

// destinationNoMatchSentinel is the destination-side analogue: emitted when an authored rule's NON-Any
// destination resolves to ZERO tokens (e.g. its endpoint was removed from the catalog). An empty Destinations
// slice matches ANY destination, so without this an unresolved destination would silently widen the rule to the
// whole lateral plane (fail-open); the sentinel can never equal a real destination token, so the rule matches
// nothing instead — symmetric with the source path.
const destinationNoMatchSentinel = "\x00no-such-destination"

// EastWestResolver resolves authored subject/service references to the match tokens the enforcement
// primitive (decision.EastWestRule) compares against the decision request. The asset catalog implements it.
type EastWestResolver interface {
	// SourceDeviceTokens returns the device identities of the steered endpoints denoted by the source subject
	// ids (groups expand to members), compared against req.DeviceID.
	SourceDeviceTokens(tenant string, ids []string) []string
	// DestinationTokens returns the match tokens (FQDN/IP address, else alias) for the destination subject
	// ids, compared against req.Destination / req.FQDN / req.ApplicationID.
	DestinationTokens(tenant string, ids []string) []string
	// ServiceTransportPorts returns exact transport/port pairs. An unresolved named service must match nothing.
	ServiceTransportPorts(tenant string, serviceID string) map[string][]int
}

// CompileEastWest compiles authored OUTBOUND east-west rules into the live enforcement primitive. All axes
// map faithfully: mode ← access, destination ← destination tokens, transport/port ← service, and SOURCE is
// RESTRICTED to the authored source: devices to their identities (matched against the transport device), people
// and IdP groups to the flow's person (the person assigned to the device's OS account) — so a rule really
// segments WHICH devices and people may reach a destination. If the authored devices resolve to no enrolled
// device, the rule is compiled fail-closed (a never-matching sentinel) rather than degrading to wildcard. Inbound rules
// are NOT compiled here — inbound enforces on Windows WFP at the receiver. See
// docs/east_west_rule_enforcement_mapping.md.
func CompileEastWest(tenant string, rules []Rule, resolver EastWestResolver) []decision.EastWestRule {
	out := make([]decision.EastWestRule, 0, len(rules))
	for _, r := range rules {
		if (r.TenantID != "" && r.TenantID != tenant) || r.Plane != PlaneEastWest || r.Status != StatusActive || r.Direction != DirectionOutbound {
			continue
		}
		// Source: explicit Any => wildcard (no selector). Otherwise the authored sources split by kind: devices and
		// device groups resolve to device identities (a fail-closed sentinel when none resolve, so an unresolved
		// non-Any source never becomes wildcard); people (iduser:) and IdP groups (idgroup:) match the flow's
		// person. They were all handed to the device resolver before, which found no device for a person, so a
		// rule written for people matched nothing — a deny or a sign-in requirement for them did not apply.
		var sourceDevices, sourceUsers, sourceGroups []string
		var sourcePeople []model.PersonRef
		if !IsAnySubject(r.Source) {
			var deviceSubjects []string
			// A person named with their source matches only that source's person; a subject named alone (a rule
			// written before sources were recorded) is matched by subject (policyrule.go, PeopleNamed).
			sourcePeople, sourceUsers = PeopleNamed(r.Source, r.People)
			for _, s := range r.Source {
				if _, ok := IdentityUserToken(s); ok {
					continue
				}
				if g, ok := IdentityGroupToken(s); ok {
					sourceGroups = append(sourceGroups, g)
					continue
				}
				if _, ok := AgentToken(s); ok {
					continue // an agent is not a device and has no East-West identity; it matches nothing here
				}
				deviceSubjects = append(deviceSubjects, s)
			}
			if len(deviceSubjects) > 0 {
				sourceDevices = resolver.SourceDeviceTokens(tenant, deviceSubjects)
			}
			if len(deviceSubjects) > 0 && len(sourceDevices) == 0 || len(sourceDevices)+len(sourceUsers)+len(sourcePeople)+len(sourceGroups) == 0 {
				sourceDevices = []string{sourceNoMatchSentinel}
			}
		}
		// Destination: explicit Any => wildcard (empty Destinations matches any). A non-Any destination that
		// resolves to ZERO tokens must NOT collapse to that wildcard (fail-open review #10) — emit the no-match
		// sentinel so the rule matches nothing, symmetric with the source path.
		var destinations []string
		if !IsAnySubject(r.Destination) {
			destinations = resolver.DestinationTokens(tenant, r.Destination)
			if len(destinations) == 0 {
				destinations = []string{destinationNoMatchSentinel}
			}
		}
		ew := decision.EastWestRule{
			ID:            r.ID,
			Priority:      r.Priority,
			SourceDevices: sourceDevices,
			SourceUsers:   sourceUsers,
			SourcePeople:  sourcePeople,
			SourceGroups:  sourceGroups,
			// A rule naming people that denies or asks for sign-in also applies when the flow's person is unknown.
			MatchUnknownPerson: len(sourceUsers)+len(sourcePeople)+len(sourceGroups) > 0 && (r.Action.Access == AccessDeny || r.Action.Access == AccessAuthenticate),
			Destinations:       destinations,
			Mode:               r.Action.Access,
			// Learning-lifecycle Warn stage: soften authenticate/deny to allow-with-notice (non-holding).
			Warn: r.Stage == StageWarn,
			// Carry the authored step-up assurance to the enforcement primitive (consumed when the authenticate
			// ceremony demands the phishing-resistant token; see docs/lateral_movement_per_hop_authentication.md).
			RequiredIdPID: r.Action.RequiredIdPID,
			MinACR:        r.Action.MinACR,
			RequiredAMR:   append([]string(nil), r.Action.RequiredAMR...),
			// "Sensitivity decides the mechanism": carry the machine/non-interactive opt-in so a device-attested
			// (verified mTLS + trusted posture) flow can release a low-sensitivity hop without a human ceremony.
			DeviceAttestedAuto:          r.Action.DeviceAttestedAuto,
			RequiredWorkloadAttestation: r.Action.RequireWorkloadAttestation,
			// Risk gate, expanded to "threshold or higher" — the SAME helper the egress compiler uses
			// (compile_egress.go), so both planes read one authored RiskAtLeast identically. Previously dropped
			// here, which silently turned an authored risk-gated east-west rule into an ungated one.
			RiskSeverities: RiskSeveritiesAtLeast(r.RiskAtLeast),
		}
		if r.Action.MaxAgeSeconds != nil {
			ew.MaxAgeSeconds = *r.Action.MaxAgeSeconds
			ew.MaxAgeSecondsSet = true
		}
		if r.ServiceID != "" {
			ports := resolver.ServiceTransportPorts(tenant, r.ServiceID)
			if ports == nil && r.Action.Access != AccessAllow {
				// ★ A MISSING SERVICE MUST NOT DISABLE AN EXISTING RESTRICTION (2026-12-11, found writing the Groups
				// & Services help). Deleting a service turned every Connector Access deny or sign-in rule that named
				// it into a rule that matched nothing — the protection gone, silently, the moment the service was
				// tidied away. The Internet Access compiler has kept a deny across every port for exactly this case;
				// this keeps the same rule: an allow still matches nothing (missing is not Any), a restriction keeps
				// its source and destination on every port.
				log.Printf("policyrule: east-west rule %q service is unresolved or invalid; allow matches nothing, deny/authenticate retain source and destination across ports; repair the service catalog", r.ID)
			} else {
				// Readers predating transport/port conditions must not decode this as
				// an unrestricted service. Current readers use ServiceTransportPorts;
				// legacy readers see a family that cannot enter the east-west layer.
				ew.Protocols = []string{"__dsse_transport_port_service__"}
				ew.ServiceTransportPorts = ports
				if ew.ServiceTransportPorts == nil {
					ew.ServiceTransportPorts = map[string][]int{} // Missing is not Any.
				}
			}
		}
		if r.Action.GrantTTLSeconds > 0 {
			ew.MaxTTLSeconds = r.Action.GrantTTLSeconds
		}
		out = append(out, ew)
	}
	return out
}
