package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof" // DIAGNOSTIC: registers /debug/pprof on http.DefaultServeMux; served only when -pprof-listen is set
	"net/url"
	"strings"
	"time"

	accessdecision "github.com/lantern-networks/dsse-core/accessdecision"
	appcatalog "github.com/lantern-networks/dsse-core/appcatalog"
	"github.com/lantern-networks/dsse-core/assetcatalog"
	delegatedgrant "github.com/lantern-networks/dsse-core/delegatedgrant"
	eastwest "github.com/lantern-networks/dsse-core/eastwest"
	"github.com/lantern-networks/dsse-core/edgeplane"
	enrolledinventory "github.com/lantern-networks/dsse-core/enrolledinventory"
	humanapproval "github.com/lantern-networks/dsse-core/humanapproval"
	"github.com/lantern-networks/dsse-core/humanidentity"
	nhi "github.com/lantern-networks/dsse-core/nhi"
	"github.com/lantern-networks/dsse-core/revocation"
	"github.com/lantern-networks/dsse-core/tenantca"
	usagemeter "github.com/lantern-networks/dsse-core/usagemeter"

	// The IANA timezone database, compiled in. The runtime image is FROM scratch, so there is no
	// /usr/share/zoneinfo and time.LoadLocation would fail for EVERY zone — including the ones an operator
	// just typed into the Console. Validation that passes on a developer's machine and rejects everything in
	// the container is worse than no validation, because it looks like the operator's mistake.
	_ "time/tzdata"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
	sessionstore "github.com/lantern-networks/dsse-core/session"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// Only the /clientless/apps front door may put an already checked IdP session
// here. The relay must not re-read a client-controlled session_id query value.
type verifiedClientlessSessionKey struct{}

func withVerifiedClientlessSession(r *http.Request, session model.Session) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), verifiedClientlessSessionKey{}, session))
}

func verifiedClientlessSessionFromRequest(r *http.Request) (model.Session, bool) {
	session, ok := r.Context().Value(verifiedClientlessSessionKey{}).(model.Session)
	return session, ok && session.ID != "" && session.TenantID != ""
}

// Browsers authenticate the clientless front door with its session cookie.
// Query/header session IDs are not proof for this public browser route.
func clientlessBrowserSession(r *http.Request, store *sessionstore.Store) (model.Session, bool) {
	if store == nil {
		return model.Session{}, false
	}
	cookie, err := r.Cookie("session_id")
	if err != nil || cookie.Value == "" {
		return model.Session{}, false
	}
	return store.GetActiveAt(cookie.Value, time.Now())
}

// Agent application GETs may carry a session in a header or cookie, but the
// query string cannot override the browser cookie or assert another actor.
func applicationSessionID(r *http.Request) string {
	if cookie, err := r.Cookie("session_id"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	return r.Header.Get("x-session-id")
}

func verifiedManagedApplicationDevice(r *http.Request, tenantID string, deps connectorApplicationDeps) (model.Device, bool, error) {
	deviceID, ok := transportDeviceIdentityFromRequest(r)
	if !ok || deviceID == "" {
		return model.Device{}, false, nil
	}
	if deps.tenantCARegistry != nil {
		certTenant, ok := transportTenantFromRequest(r, deps.tenantCARegistry)
		if !ok || certTenant != tenantID {
			return model.Device{}, false, nil
		}
	}
	// A connector certificate also chains to a tenant CA. Its identity is not
	// an enrolled endpoint, even if the same ID was accidentally registered in
	// both stores.
	if deps.registry != nil {
		_, isConnector, err := connectorRegistrationForTenantWithContext(r.Context(), deps.registry, deviceID, tenantID)
		if err != nil {
			return model.Device{}, false, err
		}
		if isConnector {
			return model.Device{}, false, nil
		}
	}
	if deps.deviceStore == nil {
		return model.Device{}, false, nil
	}
	device, found, err := deviceForTenant(deps.deviceStore, tenantID, deviceID)
	if err != nil {
		return model.Device{}, false, err
	}
	if !found || device.TenantID != tenantID || strings.EqualFold(strings.TrimSpace(device.Status), "revoked") {
		return model.Device{}, false, nil
	}
	return device, true, nil
}

// The device record that proved managed status is also the record used for risk
// evaluation. A second storage read could fail after admission and erase an
// administrator's high-risk signal from the policy decision.
type applicationDeviceSnapshotStore struct {
	deviceRuntimeStore
	device model.Device
}

func (s applicationDeviceSnapshotStore) Get(id string) (model.Device, bool) {
	if id == s.device.ID {
		return s.device, true
	}
	return s.deviceRuntimeStore.Get(id)
}

func (s applicationDeviceSnapshotStore) GetByTenant(tenantID, id string) (model.Device, bool, error) {
	if id == s.device.ID && tenantID == s.device.TenantID {
		return s.device, true, nil
	}
	return model.Device{}, false, nil
}

// connectorApplicationDeps carries the private-app (connector application) data-plane
// dependencies. One value is built in newServerWithConfig and shared by every route
// that dispatches here. Every field is set once during construction and read-only
// afterwards — the handler must not treat this as a mutable service locator.
type connectorApplicationDeps struct {
	evaluator                 decision.Evaluator
	configBundleSource        *configBundleSource
	configSyncStatus          *configBundleSyncStatus
	policyStore               policy.RuntimeStore
	writer                    *logs.Writer
	registry                  connectorRegistryStore
	tunnelManager             *tunnel.Manager
	sessionStore              *sessionstore.Store
	tenantCARegistry          *tenantca.TenantCARegistry
	deviceStore               deviceRuntimeStore
	proxyClient               *http.Client
	routeProfiles             map[string]edgeplane.ApplicationRouteProfile
	applicationCatalogStore   appcatalog.RuntimeStore
	humanApprovals            *humanapproval.Store
	delegatedGrants           *delegatedgrant.Store
	nonHumanIdentities        nhi.RuntimeStore
	decisionStore             *accessdecision.Store
	domainEventOutbox         domainEventOutboxWriter
	usageMeters               usagemeter.UsageMeterRuntimeStore
	eastWestAuthChallenges    *eastwest.AuthChallengeStore
	workloadAttestationSecret string
	devMode                   bool
	workloadAttestations      runtimeWorkloadAttestationNonceStore
	highRisk                  *revocation.HighRiskOverlay
	humanIdentities           humanidentity.HumanIdentityDirectoryRuntimeStore
	enrolledLedger            *enrolledinventory.Ledger
	steeredPeople             *steeredPersonResolver // the signed-in person's source (enrichSignedIn)
}

func handleConnectorApplication(w http.ResponseWriter, r *http.Request, deps connectorApplicationDeps) {
	if !configBundleReadyForTraffic(deps.configBundleSource, deps.configSyncStatus) {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("initial policy configuration is not yet applied"))
		return
	}
	policyStore := deps.policyStore
	writer := deps.writer
	registry := deps.registry
	tunnelManager := deps.tunnelManager
	sessionStore := deps.sessionStore
	deviceStore := deps.deviceStore
	proxyClient := deps.proxyClient
	routeProfiles := deps.routeProfiles
	applicationCatalogStore := deps.applicationCatalogStore
	humanApprovals := deps.humanApprovals
	delegatedGrants := deps.delegatedGrants
	nonHumanIdentities := deps.nonHumanIdentities
	decisionStore := deps.decisionStore
	domainEventOutbox := deps.domainEventOutbox
	usageMeters := deps.usageMeters
	eastWestAuthChallenges := deps.eastWestAuthChallenges
	workloadAttestationSecret := deps.workloadAttestationSecret
	devMode := deps.devMode
	workloadAttestations := deps.workloadAttestations
	highRisk := deps.highRisk
	enrolledLedger := deps.enrolledLedger
	evaluator := runtimeEvaluatorForPolicyStore(deps.evaluator, policyStore)
	// Clientless identity is supplied only by the pre-authorized front door.
	// Direct application sessions additionally require an enrolled mTLS device.
	activeSession, clientlessVerified := verifiedClientlessSessionFromRequest(r)
	hasSession := clientlessVerified
	sessionID := ""
	if clientlessVerified {
		sessionID = activeSession.ID
	} else if r.Method == http.MethodGet || r.Method == http.MethodConnect {
		if r.Method == http.MethodGet {
			sessionID = applicationSessionID(r)
		} else {
			sessionID = sessionIDFromRequest(r)
		}
		if sessionID != "" {
			if sessionStore == nil {
				writeError(w, http.StatusUnauthorized, fmt.Errorf("application session is unavailable"))
				return
			}
			var ok bool
			activeSession, ok = sessionStore.GetActiveAt(sessionID, time.Now())
			if !ok {
				writeError(w, http.StatusUnauthorized, fmt.Errorf("application session is inactive"))
				return
			}
			hasSession = true
		}
	}
	callerTenant := evaluator.PolicyBundle.TenantID
	if hasSession {
		callerTenant = activeSession.TenantID
	}
	certificateTenant, hasCertificateTenant := transportTenantFromRequest(r, deps.tenantCARegistry)
	if hasCertificateTenant {
		if hasSession && activeSession.TenantID != certificateTenant {
			writeError(w, http.StatusForbidden, fmt.Errorf("session and device certificate belong to different tenants"))
			return
		}
		callerTenant = certificateTenant
	}
	managedDeviceRecord, managedDevice, deviceErr := verifiedManagedApplicationDevice(r, callerTenant, deps)
	if deviceErr != nil {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("managed device authority cannot be read"))
		return
	}
	if hasSession && !clientlessVerified && !managedDevice {
		writeError(w, http.StatusForbidden, fmt.Errorf("application session requires a verified managed device"))
		return
	}
	if hasSession && !clientlessVerified && activeSession.DeviceID != nil &&
		strings.TrimSpace(*activeSession.DeviceID) != "" && strings.TrimSpace(*activeSession.DeviceID) != managedDeviceRecord.ID {
		writeError(w, http.StatusForbidden, fmt.Errorf("application session belongs to another device"))
		return
	}
	applicationID := r.PathValue("application_id")
	if applicationID == "" {
		// ★ NO APPLICATION MEANS NO ANSWER, NOT A SAMPLE ONE (2026-09-04). This used to fall back to
		// "app_dummy_https", so a request that named no application was served as if it had named the lab's
		// sample one — and on a deployment where nothing is called that, the caller got "connector for
		// application app_dummy_https is not registered": an error naming an application they never asked for.
		writeError(w, http.StatusBadRequest, fmt.Errorf("no application named in the request path"))
		return
	}
	// This path carries the request through a tunnel this node holds, so that is what "reachable" means here.
	conn, ok, err := connectorForApplicationPreferring(r.Context(), r, registry, applicationCatalogStore, callerTenant, applicationID,
		func(candidate model.ConnectorRegistration) bool {
			_, held := tunnelManager.Get(candidate.ID)
			return held
		})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Errorf("connector for application %s is not registered", applicationID))
		return
	}

	// Slice 2: overlay PUBLISHED catalog routes onto the startup file routes for the connector's tenant. The
	// file route map stays the fallback for un-published apps (lab invariant).
	routeProfiles, err = edgeplane.RouteProfilesWithPublishedCatalog(r.Context(), routeProfiles, applicationCatalogStore, conn.TenantID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("application catalog cannot be read"))
		return
	}
	publishedWebRoute := false
	if r.Method == http.MethodGet {
		publishedWebRoute, err = publishedWebAppRoute(r.Context(), applicationCatalogStore, conn.TenantID, applicationID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("application catalog cannot be read"))
			return
		}
	}

	baseReq := decisionRequestForApplicationRoute(r, conn, applicationID, routeProfiles)
	if r.Method == http.MethodConnect {
		baseReq = decisionRequestForApplicationConnect(r, conn, applicationID, routeProfiles)
	}
	if r.Method == http.MethodGet || r.Method == http.MethodConnect {
		baseReq.SessionID = sessionID
	}
	if managedDevice {
		baseReq.DeviceID = managedDeviceRecord.ID
		baseReq.SourceRole = "managed_endpoint"
	} else if strings.EqualFold(baseReq.ApplicationSensitivity, "high") {
		writeError(w, http.StatusForbidden, fmt.Errorf("high-sensitivity application requires a verified managed device"))
		return
	}
	baseReq.ConnectorRouteVerified = true // conn was selected by the server above.
	evaluator = runtimeEvaluatorForTenant(deps.evaluator, policyStore, conn.TenantID)
	req := enrichDecisionRequestWithSession(baseReq, sessionStore)
	if !managedDevice {
		// An IdP session's optional device_id is identity metadata, not a
		// transport certificate proving this browser is a managed endpoint.
		req.DeviceID = ""
		req.SourceRole = ""
	}
	req = deps.steeredPeople.enrichSignedIn(r.Context(), req, time.Now())
	req, riskErr := enrichDecisionRequestWithDirectoryRisk(r.Context(), req, deps.humanIdentities, highRisk)
	if riskErr != nil {
		writeError(w, http.StatusServiceUnavailable, riskErr)
		return
	}
	riskDeviceStore := deviceStore
	if managedDevice {
		riskDeviceStore = applicationDeviceSnapshotStore{deviceRuntimeStore: deviceStore, device: managedDeviceRecord}
	}
	req = enrichDecisionRequestWithRisk(req, riskDeviceStore, highRisk, enrolledLedger)
	req = deriveDecisionRequestActor(req, delegatedGrants)
	var attestation runtimeWorkloadAttestationEvidence
	req, attestation, err = enrichDecisionRequestWithRuntimeAttestation(r, req, workloadAttestationSecret, devMode, workloadAttestations, time.Now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, err)
		return
	}
	dec := evaluateWithRuntimeEvidence(r.Context(), evaluator, req, humanApprovals, delegatedGrants, nonHumanIdentities, time.Now())
	eastwest.TouchGrantIfSatisfied(policyStore, req, dec, time.Now())
	annotateRuntimeWorkloadAttestationMetadata(&dec, attestation)
	recordNonHumanIdentityRuntimeUse(r.Context(), nonHumanIdentities, &dec, time.Now())
	decisionStore.Upsert(dec)
	recordDecisionMetric(dec.Decision)
	if err := appendAccessDecisionLogs(r.Context(), writer, domainEventOutbox, dec, time.Now()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	usagemeter.RecordUsageMeterDecision(usageMeters, dec, time.Now())

	details := map[string]any{
		"access_decision_id": dec.ID,
		"application_id":     applicationID,
		"decision":           dec.Decision,
		"destination_port":   req.DestinationPort,
		"reason_codes":       dec.ReasonCodes,
		"service_family":     req.ServiceFamily,
		"tunnel_id":          nil,
	}
	tunnelSession, tunnelAvailable := tunnelManager.Get(conn.ID)
	if tunnelAvailable {
		details["tunnel_id"] = tunnelSession.TunnelID
	}
	if eastwest.RequiresAuthentication(dec.Decision) {
		// East-west authenticate mode (E2): HOLD the flow at the Edge -- the upstream destination is NOT
		// dialed -- and record a pending challenge bound to (identity x device x destination x protocol).
		// The OOB browser ceremony (E4) + ephemeral grant (E3) release it. Authoritative hold is here
		// because the endpoint is untrusted and the Edge is the only bypass-resistant chokepoint.
		challenge := eastWestAuthChallenges.Create(eastwest.BuildAuthChallenge(req), time.Now())
		details["challenge_id"] = challenge.ID
		details["east_west_hold"] = true
		if err := appendConnectorLog(r.Context(), writer, domainEventOutbox, connectorAudit("connector_route_held_pending_authentication", conn, details), time.Now()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Boundary checkpoint (non-secret enum: protocol only; never IP/host/secret).
		logDebugf("east_west_hold_started tenant=%s protocol=%s challenge=%s", challenge.TenantID, challenge.Protocol, challenge.ID)
		writeJSON(w, http.StatusUnauthorized, eastwest.AuthChallengeResponse{
			SchemaVersion:       "east_west_auth_challenge.v1",
			Decision:            dec.Decision,
			ChallengeID:         challenge.ID,
			Destination:         challenge.Destination,
			Protocol:            challenge.Protocol,
			CeremonyURL:         "/auth/oidc/login?challenge_id=" + url.QueryEscape(challenge.ID),
			ExpiresAt:           challenge.ExpiresAt,
			NoSecretAttestation: true,
		})
		return
	}
	if !decisionPermitsConnectorRoute(dec.Decision) {
		if err := appendConnectorLog(r.Context(), writer, domainEventOutbox, connectorAudit("connector_route_denied", conn, details), time.Now()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if decisionRequiresOIDCRedirect(dec.Decision) && wantsHTMLResponse(r) {
			loginPath := "/auth/oidc/login"
			if returnTo, ok := connectorApplicationReturnTo(r); ok {
				loginPath += "?return_to=" + url.QueryEscape(returnTo)
			}
			http.Redirect(w, r, loginPath, http.StatusFound)
			return
		}
		writeJSON(w, statusForDecision(dec.Decision), dec)
		return
	}

	if err := appendConnectorLog(r.Context(), writer, domainEventOutbox, connectorAudit("connector_route_allowed", conn, details), time.Now()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if r.Method == http.MethodConnect {
		if !tunnelAvailable {
			writeError(w, http.StatusBadGateway, fmt.Errorf("connector tunnel is required for CONNECT application %s", applicationID))
			return
		}
		edgeplane.ProxyConnectViaTunnel(w, r, tunnelSession, conn, dec, req, connectorAuditAppender(writer, domainEventOutbox), applicationID, routeProfiles)
		return
	}
	// Published web private app (publish_protocol=web with a routable destination): proxy the HTTP GET over the
	// connector tunnel's CONNECT (FrameTCPOpen-to-destination) path so it reaches the PUBLISHED destination,
	// instead of the legacy privateBaseURL HTTP frame (which targets the connector's built-in server and ignores
	// the published destination). Requires a live tunnel; otherwise fall through to the legacy path. Authorization
	// already ran above (Published != Allow); the connector authorizes the destination via reachable_routes.
	if tunnelAvailable && publishedWebRoute {
		edgeplane.ProxyPublishedWebAppViaTunnel(w, r, tunnelSession, conn, dec, req, connectorAuditAppender(writer, domainEventOutbox), applicationID, routeProfiles)
		return
	}
	if tunnelAvailable {
		proxyViaTunnel(w, r, tunnelSession, applicationID, routeProfiles)
		return
	}
	proxyToConnector(w, r, proxyClient, conn.PrivateBaseURL+edgeplane.ApplicationPrivatePath(applicationID, routeProfiles), applicationID, conn.ID, dec)
}

func decisionRequestForApplicationRoute(r *http.Request, conn model.ConnectorRegistration, applicationID string, routeProfiles map[string]edgeplane.ApplicationRouteProfile) model.DecisionRequest {
	profile := edgeplane.ApplicationRouteProfileFor(applicationID, routeProfiles)
	return model.DecisionRequest{
		TenantID:               conn.TenantID,
		SessionID:              "", // supplied only after trusted route/session selection
		ApplicationID:          applicationID,
		ApplicationSensitivity: profile.ApplicationSensitivity,
		ConnectorID:            conn.ID,
		SourceIP:               sourceIPFromRequest(r),
		Destination:            profile.Destination,
		DestinationPort:        profile.DestinationPort,
		Protocol:               profile.Protocol,
		FQDN:                   profile.Destination,
		SNI:                    profile.Destination,
		ServiceFamily:          profile.ServiceFamily,
		ConnectionInitiator:    "client",
		DestinationRole:        profile.DestinationRole,
	}
}

func decisionRequestForApplicationConnect(r *http.Request, conn model.ConnectorRegistration, applicationID string, routeProfiles map[string]edgeplane.ApplicationRouteProfile) model.DecisionRequest {
	profile := edgeplane.ApplicationRouteProfileFor(applicationID, routeProfiles)
	return model.DecisionRequest{
		TenantID:               conn.TenantID,
		SessionID:              sessionIDFromRequest(r),
		ApplicationID:          applicationID,
		ApplicationSensitivity: profile.ApplicationSensitivity,
		ConnectorID:            conn.ID,
		SourceIP:               sourceIPFromRequest(r),
		Destination:            profile.Destination,
		DestinationPort:        profile.DestinationPort,
		Protocol:               profile.Protocol,
		FQDN:                   profile.Destination,
		SNI:                    profile.Destination,
		ServiceFamily:          profile.ServiceFamily,
		ConnectionInitiator:    "client",
		SourceRole:             "", // assigned only after enrolled mTLS device proof
		DestinationRole:        profile.DestinationRole,
	}
}

// applicationPublishReview builds the review block that makes "Published != Allow" explicit:
//
//	published_route   — the entry is published AND carries a routable destination (reachability exists)
//	policy_assigned   — a rule lets somebody through to this application: an active Connector Access rule
//	                    that allows (or asks for sign-in first) and covers the application's route, or an
//	                    active, route-permitting policy that explicitly references this application_id
//	users_allowed_now — distinct named people and groups those rules and policies name; 0 when none is
//	                    assigned, so a freshly published-but-unbound app authorizes nobody
//	allows_everyone   — one of those rules admits every user (its source is Any), which no count can say
func applicationPublishReview(entry appcatalog.Entry, evaluator decision.Evaluator, policyStore policy.RuntimeStore, connectorAccess connectorAccessCatalog) map[string]any {
	evaluator = runtimeEvaluatorForPolicyStore(evaluator, policyStore)
	var flow model.DecisionRequest
	if profile, ok := edgeplane.ApplicationRouteProfileFromPublishedEntry(entry); ok {
		flow = applicationFlowRequest(entry.TenantID, entry.ApplicationID, profile)
	}
	review := map[string]any{
		"published_route": entry.Published && entry.Status != "disabled" && strings.TrimSpace(entry.Destination) != "",
	}
	applicationPolicyAssignment(entry.TenantID, entry.ApplicationID, flow, evaluator, connectorAccess).addTo(review)
	return review
}

// connectorAccessCatalog is where the Connector Access rules an administrator writes in the Console are held,
// and the endpoint catalogue their sources and destinations name. With either missing, only policies are
// counted.
type connectorAccessCatalog struct {
	rules  *policyrule.Store
	assets *assetcatalog.Store
}

// applicationAccess is who the rules let through to one application.
type applicationAccess struct {
	assigned   bool
	everyone   bool
	principals map[string]bool // "user:<id>" and "group:<name>"
}

func (a applicationAccess) addTo(out map[string]any) {
	out["policy_assigned"] = a.assigned
	out["users_allowed_now"] = len(a.principals)
	out["allows_everyone"] = a.everyone
}

// applicationFlowRequest is the part of the request a flow to the application carries that rules match on:
// where it goes and over what. Who sends it is left out; the callers read that from the rules as written.
func applicationFlowRequest(tenantID, applicationID string, profile edgeplane.ApplicationRouteProfile) model.DecisionRequest {
	return model.DecisionRequest{
		TenantID:               tenantID,
		ApplicationID:          applicationID,
		ApplicationSensitivity: profile.ApplicationSensitivity,
		Destination:            profile.Destination,
		DestinationPort:        profile.DestinationPort,
		Protocol:               profile.Protocol,
		FQDN:                   profile.Destination,
		SNI:                    profile.Destination,
		ServiceFamily:          profile.ServiceFamily,
		ConnectionInitiator:    "client",
		DestinationRole:        profile.DestinationRole,
	}
}

// applicationPolicyAssignment reports which rules let somebody through to the application and whom they name.
//
// Two kinds count. A Connector Access rule — what the Applications screen tells the administrator to add — counts
// when it is active, outbound, lets the flow through (allow, or authenticate: the flow is held until the person
// signs in and then released), and its destination and service cover the flow to this application. A policy
// counts as before: active, route-permitting, and referencing this application_id explicitly (not a broad
// base-allow), so the review reflects an intentional binding. A deny rule never counts, in any stage.
//
// Priority between rules is not weighed: a higher deny that shadows an allow still leaves the allow counted.
func applicationPolicyAssignment(tenantID, applicationID string, flow model.DecisionRequest, evaluator decision.Evaluator, connectorAccess connectorAccessCatalog) applicationAccess {
	access := applicationAccess{principals: map[string]bool{}}
	applicationID = strings.TrimSpace(applicationID)
	tenantID = strings.TrimSpace(tenantID)
	if applicationID == "" {
		return access
	}
	for _, p := range evaluator.Policies {
		if p.Status != "active" {
			continue
		}
		// Every organization's policies share one evaluator, and the evaluator never lets one organization's
		// policy decide another's request; the review must not count it either. Empty on either side is global.
		if pt := strings.TrimSpace(p.TenantID); pt != "" && tenantID != "" && pt != tenantID {
			continue
		}
		if !decisionPermitsConnectorRoute(p.Action.Decision) {
			continue
		}
		if !policyConditionReferences(p.Conditions, "application_id", applicationID) {
			continue
		}
		access.assigned = true
		for _, v := range policyConditionStringValues(p.Conditions, "user_id") {
			access.principals["user:"+v] = true
		}
		for _, v := range policyConditionStringValues(p.Conditions, "user_groups") {
			access.principals["group:"+v] = true
		}
	}
	addConnectorAccessRules(&access, tenantID, flow, connectorAccess)
	return access
}

// addConnectorAccessRules counts the Connector Access rules that let a flow through to the application. Whether
// a rule covers the application is asked the way enforcement asks it: the rule is compiled by the compiler the
// live rule set is built with, and its destination and service are matched by the live matcher against the flow.
// So a rule naming the application, a group holding it, Any, or another endpoint or range with the same address
// all count, and a rule whose service leaves out the application's port does not.
func addConnectorAccessRules(access *applicationAccess, tenantID string, flow model.DecisionRequest, catalog connectorAccessCatalog) {
	if catalog.rules == nil || catalog.assets == nil || tenantID == "" || strings.TrimSpace(flow.Destination) == "" {
		return
	}
	// Another node may have saved the rule. A failed refresh leaves the last copy this node holds, which is
	// what this node is enforcing too.
	if err := catalog.rules.RefreshShared(); err != nil {
		log.Printf("application review: Connector Access rules could not be refreshed: %v", err)
	}
	if err := catalog.assets.RefreshShared(); err != nil {
		log.Printf("application review: endpoint catalog could not be refreshed: %v", err)
	}
	for _, rule := range catalog.rules.List(tenantID, policyrule.PlaneEastWest) {
		if rule.Action.Access != policyrule.AccessAllow && rule.Action.Access != policyrule.AccessAuthenticate {
			continue
		}
		// The compiler drops disabled and inbound rules, as it does for the live rule set.
		for _, compiled := range policyrule.CompileEastWest(tenantID, []policyrule.Rule{rule}, catalog.assets) {
			// A sign-in rule only at Warn asks for nothing yet and admits no one by itself (review R5-2): it is
			// not access the application has been given.
			if compiled.Warn && strings.EqualFold(strings.TrimSpace(compiled.Mode), decision.EastWestModeAuthenticate) {
				continue
			}
			compiled.SourceUsers, compiled.SourcePeople, compiled.SourceGroups, compiled.SourceDevices, compiled.RiskSeverities = nil, nil, nil, nil, nil
			if _, covers := decision.MatchedEastWestRule([]decision.EastWestRule{compiled}, flow); !covers {
				continue
			}
			access.assigned = true
			if policyrule.IsAnySubject(rule.Source) {
				access.everyone = true
				continue
			}
			for _, id := range rule.Source {
				if group, ok := policyrule.IdentityGroupToken(id); ok {
					access.principals["group:"+group] = true
				} else if user, ok := policyrule.IdentityUserToken(id); ok {
					access.principals["user:"+user] = true
				}
			}
		}
	}
}
