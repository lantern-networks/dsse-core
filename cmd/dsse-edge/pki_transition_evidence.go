package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/authrollout"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Shared identifies the PostgreSQL population backend to the ledger's checked read.
func (p postgresBlobPersister) Shared() bool { return p.db != nil }

type pkiRegionTrustProbe func(context.Context, regionEndpoint, string, string, string, string) (agentpolicy.TrustBundlePayload, error)

// Probe the public enrolment door, which presents the organization's serving
// certificate without requiring a device identity. Both normal TLS verification and
// the deployment's pinned signature are required; redirects and session reuse are off.
func probePKIRegionTrust(ctx context.Context, region regionEndpoint, tenant, serverName, anchors, publicKey string) (agentpolicy.TrustBundlePayload, error) {
	var empty agentpolicy.TrustBundlePayload
	endpoint, err := url.Parse(region.Endpoint)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "https" && endpoint.Scheme != "wss") {
		return empty, fmt.Errorf("invalid configured region endpoint")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(anchors)) {
		return empty, fmt.Errorf("no verifiable retained transport authority")
	}
	endpoint.Scheme = "https"
	endpoint.Path = "/bootstrap/trust-bundle"
	endpoint.RawPath = ""
	endpoint.RawQuery = url.Values{"tenant": {tenant}}.Encode()
	endpoint.Fragment = ""
	transport := &http.Transport{DialContext: edgeDial, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: organizationEnrolmentName(serverName), MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return empty, err
	}
	response, err := client.Do(req)
	if err != nil {
		return empty, fmt.Errorf("region %s serving certificate: %w", region.Region, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		return empty, fmt.Errorf("region %s did not return a verified trust bundle (HTTP %d)", region.Region, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil {
		return empty, err
	}
	if len(raw) > 1<<20 {
		return empty, fmt.Errorf("trust bundle exceeds limit")
	}
	var envelope agentpolicy.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return empty, fmt.Errorf("region %s trust envelope: %w", region.Region, err)
	}
	payload, err := agentpolicy.VerifyTrustBundle(envelope, publicKey, 0)
	if err != nil {
		return empty, fmt.Errorf("region %s trust signature: %w", region.Region, err)
	}
	if payload.TenantID != tenant || payload.TransportServerName != serverName {
		return empty, fmt.Errorf("region %s bundle does not name the requested organization and transport name", region.Region)
	}
	return payload, nil
}

func newPKITransitionAdmission(config serverConfig) pkiTransitionAdmission {
	return newPKITransitionAdmissionWithProbe(config, probePKIRegionTrust)
}
func newPKITransitionAdmissionWithProbe(config serverConfig, probe pkiRegionTrustProbe) pkiTransitionAdmission {
	return func(change pkiAuthorityTransition) error {
		if config.AgentPolicySigner == nil || config.EnrolledLedger == nil || config.FleetConfigStatus == nil || probe == nil {
			return fmt.Errorf("pki_evidence_unavailable: shared inventory, trust signer and fleet membership are required")
		}
		observations, ok := config.ObservedExclusions.(*postgresObservedExclusionStore)
		if !ok || observations == nil || observations.db == nil {
			return fmt.Errorf("pki_evidence_unavailable: adoption source must be shared PostgreSQL telemetry, not a node-local cache")
		}
		inventory, err := config.EnrolledLedger.ListForPKI()
		if err != nil {
			return fmt.Errorf("pki_population_unavailable: %w", err)
		}
		known, err := pkiTransitionPopulation(config, change, inventory)
		if err != nil {
			return err
		}
		var registrations deviceCARegistrationSnapshot
		if change.Kind == "device" {
			registrations, err = readDeviceCARegistrations(config.TenantCARegistry, tenantCARegistryShared)
			if err != nil {
				return err
			}
			change.DeviceAdmissionCAPEM = deviceAdmissionAnchors(change.DeviceAfter, registrations)
		}
		catalog := regionMap.Catalog()
		if catalog == nil {
			catalog = config.RegionEndpoints
		}
		if catalog == nil || len(catalog.order) == 0 || len(catalog.order) > 16 {
			return fmt.Errorf("pki_fleet_unavailable: explicit region endpoints are required")
		}
		regions := catalog.allowedRegionEndpoints(nil, "")
		if change.Kind == "interception" {
			if err := pkiCensusKeepsRetiringRoots(time.Now()); err != nil {
				return err
			}
		}
		distributed, err := currentTrustDistributionDigest(config)
		if err != nil {
			return err
		}
		membership, err := pkiFleetMembership(config.FleetConfigStatus, regions, time.Now(), distributed)
		if err != nil {
			return err
		}
		transport := change.TransportBefore
		if change.Kind != "transport" {
			transport = nil
			if config.TenantTransportAuthority != nil {
				snapshot, err := config.TenantTransportAuthority.materialSnapshot()
				if err != nil {
					return err
				}
				transport = snapshot.cas[change.Tenant]
			}
		}
		// The regions' doors are asked for the organization's bundle under the name its devices send and verified
		// against what its devices verify them with: its own transport name and authority when it has one.
		//
		// ★★★ AND THE DEPLOYMENT'S WHEN IT HAS NONE (2026-12-05, the lab's first interception switch). An
		// organization is served the deployment's shared certificate until it is given its own — the default, and
		// the shape of every organization in the lab — and this gate refused every interception and device-identity
		// switch of such an organization ("organization transport authority missing") before asking anything. Its
		// devices send no name of their own (the bundle names none: TransportServerName is empty) and verify the
		// Edge with the deployment's anchor (-trust-bundle-ca), so that is what the doors are asked under here.
		serverName, roots := "", ""
		switch {
		case transport != nil:
			serverName = transport.ServerName
			roots = transport.CACertPEM
			if transport.Incoming != nil {
				roots += "\n" + transport.Incoming.CACertPEM
			}
		case change.Kind != "transport":
			roots = strings.TrimSpace(config.TrustBundleCAPEM)
			if roots == "" {
				return fmt.Errorf("pki_transport_unavailable: this organization is served the deployment's shared " +
					"certificate and no deployment transport anchor (-trust-bundle-ca) is configured to verify the regions' doors with")
			}
		default:
			return fmt.Errorf("pki_transport_unavailable: organization transport authority missing")
		}
		transportState := encodeAuthoritySnapshot(map[string]*storedTenantTransportCA{change.Tenant: transport})
		if change.Kind == "transport" {
			roots = change.TransportAfter.CACertPEM
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		bundles := make([]agentpolicy.TrustBundlePayload, 0, len(regions))
		for _, region := range regions {
			bundle, err := probe(ctx, region, change.Tenant, serverName, roots, config.AgentPolicySigner.PublicKeyHex())
			if err != nil {
				return fmt.Errorf("pki_fleet_not_ready: %w", err)
			}
			bundles = append(bundles, bundle)
		}
		// Read adoption after probing so all comparisons refer to the distribution just measured.
		reports, err := observations.loadTenantRows(change.Tenant)
		if err != nil {
			return fmt.Errorf("pki_adoption_unavailable: %w", err)
		}
		if err := checkPKITransitionEvidence(change, known, reports, deviceCertificates.snapshot(), bundles, time.Now()); err != nil {
			return err
		}
		// A changed population, topology or auxiliary authority requires a new judgement.
		inventory, err = config.EnrolledLedger.ListForPKI()
		if err != nil {
			return err
		}
		after, err := pkiTransitionPopulation(config, change, inventory)
		if err != nil {
			return err
		}
		if strings.Join(after, "\x00") != strings.Join(known, "\x00") {
			return fmt.Errorf("pki_population_changed: retry with the current device population")
		}
		current := regionMap.Catalog()
		if current == nil {
			current = config.RegionEndpoints
		}
		if current == nil || current.digest() != catalog.digest() {
			return fmt.Errorf("pki_regions_changed: retry with the current region map")
		}
		distributedAfter, err := currentTrustDistributionDigest(config)
		if err != nil {
			return err
		}
		if distributedAfter != distributed {
			return fmt.Errorf("pki_distribution_changed: the organization trust bundles changed during judgement; retry once every Edge has taken them")
		}
		members, err := pkiFleetMembership(config.FleetConfigStatus, regions, time.Now(), distributed)
		if err != nil {
			return err
		}
		if members != membership {
			return fmt.Errorf("pki_fleet_changed: retry after membership stabilizes")
		}
		if change.Kind != "transport" && config.TenantTransportAuthority != nil {
			snapshot, err := config.TenantTransportAuthority.materialSnapshot()
			if err != nil {
				return err
			}
			if string(encodeAuthoritySnapshot(map[string]*storedTenantTransportCA{change.Tenant: snapshot.cas[change.Tenant]})) != string(transportState) {
				return fmt.Errorf("pki_transport_changed: retry against the current transport authority")
			}
		}
		if change.Kind == "device" {
			after, err := readDeviceCARegistrations(config.TenantCARegistry, tenantCARegistryShared)
			if err != nil {
				return err
			}
			if after.fingerprint() != registrations.fingerprint() {
				return fmt.Errorf("pki_device_registrations_changed: retry with the current registered CAs")
			}
		}
		return nil
	}
}

// pkiFleetMembership is every Edge of every region, as the fleet view holds them, once each is accounted for.
//
// The regional probe reaches ONE Edge behind a region's door. Where the control plane distributes the
// organization trust bundles (distributed, the name of the set it distributes), each Edge also names the set it
// serves, and every Edge must name this one: then all of a region's Edges serve what the probe measured, and a
// region may have as many as it has. An Edge that names another set has not taken the current one, or runs a
// release before 0.5.1 — which, restarted after a switch, would announce the new root alone.
//
// ★ AN EDGE THAT STOPPED REPORTING IS NOT IN THE FLEET VIEW AT ALL (review 2026-12-03): the view keeps a report
// only while it is fresh, so an Edge whose status reports stopped would drop out of the list and its siblings
// would answer for it. So the Edges that must have named the set are the census's (census, the machines it says
// run an Edge), each by its own report — not whichever happen to be reporting. Without a census to name them,
// or without a distribution to compare against (a node that signs bundles itself), one Edge per region is all
// the probe can speak for.
//
// ★★ AND BY A REPORT ONLY THAT EDGE COULD HAVE SENT (review 2026-12-03, third). The fleet report travels under a
// credential every Edge shares, and names its machine in its body: with that credential, one Edge — or whoever
// took it from one — could say another had taken the set. So each Edge of the census must also have said it in
// its capability report, which the control plane takes only under that member's own certificate
// (authrollout.Store.Record), within the last authrollout.FreshFor; both must name the set.
func pkiFleetMembership(store *fleetConfigStatusStore, regions []regionEndpoint, now time.Time, distributed string) (string, error) {
	census, err := pkiCensusEdges()
	if err != nil {
		return "", err
	}
	return pkiFleetMembershipOf(store, regions, now, distributed, census)
}

// pkiFleetMembershipOf is pkiFleetMembership with the census's Edges given.
func pkiFleetMembershipOf(store *fleetConfigStatusStore, regions []regionEndpoint, now time.Time, distributed string, census []censusEdge) (string, error) {
	if store == nil || !store.HasFormed(now) {
		return "", fmt.Errorf("pki_fleet_unavailable: fleet view has not formed")
	}
	wanted := map[string]bool{}
	for _, r := range regions {
		wanted[r.Region] = true
	}
	byRegion := map[string][]string{}
	reported := map[string]bool{}
	for _, entry := range store.List(0, "", now) {
		if !wanted[entry.RegionID] || !entry.HaveApplied || entry.LastError != "" || entry.NodeID == "" {
			return "", fmt.Errorf("pki_fleet_unavailable: an unaccounted or unhealthy Edge is reporting")
		}
		if distributed != "" && entry.TrustDistributionDigest != distributed {
			return "", fmt.Errorf("pki_fleet_not_ready: Edge %s in region %s does not serve the organization trust bundles "+
				"this control plane distributes — it has not taken them yet, or runs a release before 0.5.1. Update every "+
				"Edge, and retry once each has taken them", entry.NodeID, entry.RegionID)
		}
		byRegion[entry.RegionID] = append(byRegion[entry.RegionID], entry.NodeID)
		if machine := strings.TrimSpace(entry.Machine); machine != "" {
			reported[machine] = true
		}
	}
	several := distributed != "" && census != nil
	if several {
		for _, edge := range census {
			if !reported[edge.Machine] {
				return "", fmt.Errorf("pki_fleet_not_ready: the Edge on %s, in the deployment's census, has not said in the "+
					"last %s which organization trust bundles it serves. Retry once it reports again", edge.Machine, store.freshFor)
			}
			o := edge.Observed
			if o == nil || o.TrustDistributionDigest != distributed || now.Before(o.ReceivedAt) || !now.Before(o.ReceivedAt.Add(authrollout.FreshFor)) {
				return "", fmt.Errorf("pki_fleet_not_ready: the Edge on %s, in the deployment's census, has not said under its "+
					"own certificate in the last %s that it serves the organization trust bundles this control plane "+
					"distributes. Retry once it has", edge.Machine, authrollout.FreshFor)
			}
		}
	}
	ids := []string{}
	for _, r := range regions {
		nodes := byRegion[r.Region]
		if len(nodes) == 0 || (!several && len(nodes) != 1) {
			return "", fmt.Errorf("pki_fleet_unavailable: region %s must have exactly one reporting node, or every Edge "+
				"of the deployment's census must say which organization trust bundles it serves", r.Region)
		}
		for _, node := range nodes {
			ids = append(ids, r.Region+"/"+node)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, "\x00"), nil
}

// censusEdge is an Edge the deployment's census names: the machine it runs on, and what it last said in its own
// capability report for the census's generation (nil: nothing yet).
type censusEdge struct {
	Machine  string
	Observed *authrollout.Observation
}

// pkiCensusEdges names the Edges the deployment's census says run: its members of the role "edge" that are not
// retired, by the machine name the installer gave each (dsse-install's authMemberID, "<machine>/edge") — the name
// each Edge reports itself under (DSSE_NODE_NAME) — with what each said in its own report. nil where there is no
// census.
var pkiCensusEdges = func() ([]censusEdge, error) {
	rollout := theAuthRollout.Load()
	if rollout == nil || rollout.authority == nil {
		return nil, nil
	}
	state, err := rollout.authority.Read()
	if err != nil {
		return nil, fmt.Errorf("pki_fleet_unavailable: the deployment census cannot be read: %w", err)
	}
	if state.Schema == 0 {
		return nil, nil
	}
	edges := []censusEdge{}
	for _, m := range state.Manifest.Members {
		if m.Retired || m.Role != "edge" {
			continue
		}
		edge := censusEdge{Machine: strings.TrimSuffix(m.ID, "/edge")}
		if o, ok := state.Observed[m.ID]; ok && o.Generation == state.Manifest.Generation {
			edge.Observed = &o
		}
		edges = append(edges, edge)
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].Machine < edges[j].Machine })
	return edges, nil
}

// currentTrustDistributionDigest names the set of organization trust bundles this control plane distributes to
// Edges — the same set its material route hands them (tenant_transport_material_route.go). Empty where it
// distributes none.
func currentTrustDistributionDigest(config serverConfig) (string, error) {
	if config.TenantTrustDistributor == nil || config.TenantTransportAuthority == nil {
		return "", nil
	}
	transport, err := config.TenantTransportAuthority.materialSnapshot()
	if err != nil {
		return "", fmt.Errorf("pki_distribution_unknown: %w", err)
	}
	var interception *tenantInterceptionAuthority
	if config.TenantInterceptionAuthority != nil {
		if interception, err = config.TenantInterceptionAuthority.materialSnapshot(); err != nil {
			return "", fmt.Errorf("pki_distribution_unknown: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	items, err := config.TenantTrustDistributor.PublishContext(ctx, transport, interception)
	if err != nil {
		return "", fmt.Errorf("pki_distribution_unknown: %w", err)
	}
	return tenantTrustDistributionsDigest(items), nil
}

// pkiCensusKeepsRetiringRoots: an organization switches to its next interception authority only once every
// control plane and Edge in the deployment's census says it keeps the roots an organization was moved off
// (authrollout.RetiringInterceptionRootsFeature). An earlier Edge restarted after the switch announces the new
// root alone, so a device pinned to the old one is told it is gone; an earlier control plane that leads again
// drops the retiring roots from the record. A deployment without a census (one not made by the installer) has
// nothing to ask and is not held back.
var pkiCensusKeepsRetiringRoots = func(now time.Time) error {
	rollout := theAuthRollout.Load()
	if rollout == nil || rollout.authority == nil {
		return nil
	}
	state, err := rollout.authority.Read()
	if err != nil {
		return fmt.Errorf("pki_fleet_unavailable: the deployment census cannot be read: %w", err)
	}
	if state.Schema == 0 {
		return nil
	}
	if !state.Ready([]string{authrollout.RetiringInterceptionRootsFeature}, now) {
		return fmt.Errorf("pki_fleet_not_updated: every control plane and Edge must run a release that keeps the " +
			"roots an organization was moved off (0.5.1 or later) and have reported in the last two minutes, before " +
			"an organization switches to its next interception authority")
	}
	return nil
}

func pkiTransitionPopulation(config serverConfig, change pkiAuthorityTransition, entries []enrolledinventory.Entry) ([]string, error) {
	known := []string{}
	seen := map[string]bool{}
	connectors := connectorIdentitiesFor(config.Registry, change.Tenant)
	for _, entry := range entries {
		if !entry.Enabled {
			continue
		}
		if strings.TrimSpace(entry.TenantID) == "" {
			return nil, fmt.Errorf("pki_population_unattributed: enabled identity %s has no organization", entry.Identity)
		}
		if entry.TenantID != change.Tenant {
			continue
		}
		if change.Kind != "device" && (entry.Kind == enrolledinventory.KindService || isConnectorIdentity(connectors, entry.Identity)) {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(entry.Identity))
		if id == "" || seen[id] {
			return nil, fmt.Errorf("pki_population_invalid: duplicate or empty identity")
		}
		seen[id] = true
		known = append(known, id)
	}
	if len(known) == 0 {
		// ★ AN ORGANIZATION WITH NO DEVICE CAN STILL MOVE TO ITS NEXT INSPECTION AUTHORITY. The deployment-made
		// one ends after two years and every device that enrols afterwards would be refused at the door, so a
		// gate that cannot be satisfied by an empty organization makes its authority impossible to renew. There
		// is nobody to strand; the withdrawal gate reached the same answer for the same reason. The other kinds
		// keep their rule.
		if change.Kind == "interception" {
			return known, nil
		}
		return nil, fmt.Errorf("pki_population_empty: no enabled device to measure; absence is not adoption evidence")
	}
	sort.Strings(known)
	return known, nil
}

func checkPKITransitionEvidence(change pkiAuthorityTransition, known []string, reports []observedExclusionEntry, facts []deviceCertificateFact,
	bundles []agentpolicy.TrustBundlePayload, now time.Time) error {
	if len(bundles) == 0 || (len(known) == 0 && change.Kind != "interception") {
		return fmt.Errorf("pki_evidence_unavailable: population and regional bundles must be nonempty")
	}
	sinceText := ""
	requiredRoots := []string{}
	retainedDevice := map[string]bool{}
	// stopsAnnouncing is every interception root this change takes out of the announcement: the roots the
	// authority named before and does not name after. A promotion keeps the root it moves off (as retiring),
	// so for a promotion this is empty; abandoning a staged authority removes the root that was incoming.
	stopsAnnouncing := map[string]bool{}
	switch change.Kind {
	case "transport":
		if change.TransportBefore == nil || change.TransportBefore.Incoming == nil || change.TransportAfter == nil {
			return fmt.Errorf("pki_transition_invalid")
		}
		sinceText = change.TransportBefore.Incoming.CreatedAt
		requiredRoots = []string{fingerprintOfFirstCert(change.TransportAfter.CACertPEM)}
	case "interception":
		if change.InterceptionBefore == nil || change.InterceptionBefore.Incoming == nil || change.InterceptionAfter == nil {
			return fmt.Errorf("pki_transition_invalid")
		}
		sinceText = change.InterceptionBefore.Incoming.ImportedAt
		requiredRoots = []string{fingerprintOfFirstCert(change.InterceptionAfter.RootPEM)}
		// Every device must also keep verifying Edges which have not applied the switch yet.
		if change.Action == "promote" {
			requiredRoots = append(requiredRoots, fingerprintOfFirstCert(change.InterceptionBefore.RootPEM))
		}
		after := map[string]bool{}
		for _, fp := range interceptionRootsAnnouncedFor(change.InterceptionAfter) {
			after[fp] = true
		}
		for _, fp := range interceptionRootsAnnouncedFor(change.InterceptionBefore) {
			if !after[fp] {
				stopsAnnouncing[fp] = true
			}
		}
	case "device":
		if change.DeviceBefore == nil || change.DeviceBefore.Incoming == nil || change.DeviceAfter == nil {
			return fmt.Errorf("pki_transition_invalid")
		}
		sinceText = change.DeviceBefore.Incoming.CreatedAt
		for _, cert := range certificatesInPEM([]byte(deviceAnchorsOf(change.DeviceAfter))) {
			retainedDevice[certFingerprint(cert)] = true
		}
		for _, cert := range certificatesInPEM([]byte(change.DeviceAdmissionCAPEM)) {
			retainedDevice[certFingerprint(cert)] = true
		}
		if len(retainedDevice) == 0 {
			return fmt.Errorf("pki_transition_invalid: no retained device CA")
		}
	default:
		return fmt.Errorf("pki_transition_invalid: unknown authority type")
	}
	for _, fp := range requiredRoots {
		if fp == "" {
			return fmt.Errorf("pki_transition_invalid: unreadable retained CA")
		}
	}
	since, err := time.Parse(time.RFC3339, sinceText)
	if err != nil || since.After(now) {
		return fmt.Errorf("pki_transition_invalid: rotation time is unavailable")
	}
	serial := bundles[0].Serial
	if serial <= 0 {
		return fmt.Errorf("pki_distribution_unknown: no current serial")
	}
	// announcedEverywhere is the interception roots EVERY region names. A device is served by whichever region
	// it reaches, so a root only some of them name is not one its pin can rely on.
	announcedEverywhere := map[string]bool{}
	for i, bundle := range bundles {
		here := map[string]bool{}
		for _, fp := range bundle.InterceptionRootSHA256 {
			fp = strings.ToLower(strings.TrimSpace(fp))
			if i == 0 || announcedEverywhere[fp] {
				here[fp] = true
			}
		}
		announcedEverywhere = here
	}
	for _, bundle := range bundles {
		if bundle.TenantID != change.Tenant || bundle.Serial != serial {
			return fmt.Errorf("pki_distribution_diverged: regions do not publish the same organization and serial")
		}
		announced := map[string]bool{}
		if change.Kind == "transport" {
			for _, cert := range certificatesInPEM([]byte(bundle.TransportCAPEM)) {
				announced[certFingerprint(cert)] = true
			}
		}
		if change.Kind == "interception" {
			for _, fp := range bundle.InterceptionRootSHA256 {
				announced[fp] = true
			}
		}
		for _, fp := range requiredRoots {
			if !announced[fp] {
				return fmt.Errorf("pki_distribution_missing: a region is not announcing every required CA")
			}
		}
	}
	latest := map[string]observedExclusionEntry{}
	for _, report := range reports {
		if report.TenantID != change.Tenant {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(report.DeviceIdentity))
		if previous, exists := latest[id]; !exists || report.ReportedAt.After(previous.ReportedAt) {
			latest[id] = report
		}
	}
	strict := newObservedExclusionStore(len(known) + 1)
	for _, id := range known {
		if change.Kind == "device" {
			continue
		} // Service identities do not consume an agent trust bundle.
		report, ok := latest[strings.ToLower(id)]
		if !ok || report.ReportedAt.IsZero() || report.ReportedAt.Before(since) || report.ReportedAt.After(now) || now.Sub(report.ReportedAt) > pkiAdoptionFreshFor || report.AdoptedTrustSerial != serial {
			return fmt.Errorf("pki_adoption_not_current: %s has no fresh report for current serial %d after rotation", id, serial)
		}
		strict.Record(report)
		if change.Kind == "interception" {
			// Holding a root in the OS store does not change the profile's fixed pin, and an armed agent stops
			// steering when its pinned root leaves the announcement. What matters is therefore whether the pin
			// is STILL ANNOUNCED after this change — never whether it equals the new root.
			//
			// ★ IT USED TO DEMAND THE NEW ROOT, WHICH NO REAL DEVICE CAN REPORT. A Mac reads its pin from the
			// configuration it was installed with, and a configuration made during a rotation still carries the
			// root in use; a Windows agent reports no pin at all. So the switch was refused for every
			// organization that had a device, and its authority could not be renewed before it ended. A
			// promotion keeps the root it moves off in the announcement (see Promote), so a device pinned to
			// that root keeps matching; it moves its pin when it is installed again.
			//
			// An empty pin is a device that pins nothing (older Mac configurations, Windows): there is no pin
			// to strand, and the holding check below still applies to it.
			if pin := strings.ToLower(strings.TrimSpace(report.InterceptionRootPinSHA256)); pin != "" {
				if stopsAnnouncing[pin] {
					return fmt.Errorf("pki_interception_pin_withdrawn: %s is pinned to a root this change stops announcing", id)
				}
				if !announcedEverywhere[pin] {
					return fmt.Errorf("pki_interception_pin_not_announced: %s is pinned to a root that not every region announces", id)
				}
			}
			held := map[string]bool{}
			for _, fp := range report.PinnedInterceptionRootSHA256 {
				held[fp] = true
			}
			for _, fp := range requiredRoots {
				if !held[fp] {
					return fmt.Errorf("pki_interception_not_adopted: %s has not adopted a required root", id)
				}
			}
		}
	}
	if change.Kind == "transport" {
		coverage := anchorCoverageAtSerial(serverConfig{ObservedExclusions: strict}, change.Tenant, requiredRoots[0], known, serial)
		// Operator acknowledgements must not substitute for the actual reports in this gate.
		measured := strict.TransportCAReadinessAtSerial(change.Tenant, requiredRoots[0], known, serial)
		if !coverage.SafeToCut || !measured.SafeToCut {
			return fmt.Errorf("pki_transport_not_adopted: every enabled device must report the retained CA")
		}
	}
	if change.Kind == "device" {
		latestFacts := map[string]deviceCertificateFact{}
		for _, fact := range facts {
			if fact.TenantID == change.Tenant {
				id := strings.ToLower(strings.TrimSpace(fact.Identity))
				if previous, ok := latestFacts[id]; !ok || fact.LastSeenAt > previous.LastSeenAt {
					latestFacts[id] = fact
				}
			}
		}
		for _, id := range known {
			fact, ok := latestFacts[strings.ToLower(id)]
			seen, err := time.Parse(time.RFC3339, fact.LastSeenAt)
			expiry, eerr := time.Parse(time.RFC3339, fact.NotAfter)
			if !ok || err != nil || eerr != nil || seen.Before(since) || seen.After(now) || now.Sub(seen) > pkiAdoptionFreshFor || !expiry.After(now) || !retainedDevice[fact.AnchorSHA256] {
				return fmt.Errorf("pki_device_not_migrated: %s has no fresh verified certificate under a retained CA", id)
			}
		}
	}
	return nil
}
