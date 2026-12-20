package main

import (
	"reflect"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/humanapproval"
	"github.com/lantern-networks/dsse-core/model"
)

// ★★★ WHAT A CALLER MAY PUT IN A DECISION REQUEST, AND WHAT ONLY THIS EDGE MAY (2026-11-29, the operator's
// decision after the same route was corrected in five reviews running).
//
// POST /decisions/evaluate takes a request body and decodes it into model.DecisionRequest — every field of it.
// That type is also what the evaluator reads, so the body could state not only the flow being asked about but
// the FACTS a policy is written against: who the user is and which groups they are in, whether a second factor
// was used, which device this is and how trusted, whether a certificate was verified, how risky the user or
// device is, whether a token is bound or a tool's signature checked. Each of those that was believed let
// anything holding a connector's credentials have a policy of its own organization answered "allow" and
// recorded. They were being closed one field at a time; the type has some ninety.
//
// So the rule is stated once, for the whole type. A field is one of two kinds:
//
//   - a DESCRIPTION of what is being asked about — the organization, the destination, the tool, and REFERENCES
//     to things this Edge holds (a session id, a delegated grant id, an approval id, an agent's id), each of
//     which is looked up and checked before it counts;
//   - a FACT, which this Edge establishes itself — from the connection, from the session it holds, from the
//     device inventory, from its risk state and catalogs, from a signature — or which stays unset, and the
//     policy sees "not established".
//
// Outside -lab-mode a request arriving from a caller keeps its descriptions and nothing else; the enrichment
// that follows fills in the facts. Under -lab-mode the request is taken as written, which is what the quick
// start and the lab harnesses use it for.
//
// ★ A NEW FIELD HAS TO BE PUT IN ONE LIST OR THE OTHER. A test walks the type and fails for a field in
// neither — so a field added later is not silently something a caller can assert.

// aCallerMayDescribe names the fields a caller's request keeps. Every other field is this Edge's to establish.
var aCallerMayDescribe = map[string]bool{
	// Whose request this is claimed to be — held to the organization the caller was authenticated for.
	"TenantID": true,
	// References, each resolved against what this Edge holds before it counts for anything.
	"SessionID":              true, // an active session of that organization, or it is cleared
	"DelegatedAccessGrantID": true, // an active grant of that organization, matched to the request
	"HumanApprovalEventID":   true, // an active approval of that organization, matched to the grant
	"ActorNHIID":             true, // a registered non-human identity of that organization
	"AgentTaskSessionID":     true,
	// The tool call being asked about.
	"ToolID":                    true,
	"ToolActionType":            true,
	"ToolPermissionProfile":     true,
	"ToolVersion":               true,
	"MCPServerID":               true,
	"MCPResourceURI":            true,
	"MCPAudience":               true,
	"MCPTokenPassthroughPolicy": true,
	"RuntimeEnvironmentID":      true,
	"ContextBoundaryID":         true,
	"DataClassification":        true,
	// The flow being asked about.
	"ApplicationID":   true,
	"SourceIP":        true,
	"SourcePort":      true,
	"Destination":     true,
	"DestinationIP":   true,
	"DestinationPort": true,
	"Protocol":        true,
	"FQDN":            true,
	"SNI":             true,
	"ServiceFamily":   true,
}

// onlyThisEdgeEstablishes names every other field, with where its value comes from. It exists so that the two
// lists together are the whole type (the test checks that), and so a reader can see why a field is not the
// caller's to state.
var onlyThisEdgeEstablishes = map[string]string{
	// From the session this Edge holds.
	"AuthenticationEventID":     "the session",
	"UserID":                    "the session",
	"UserGroups":                "the session",
	"AMR":                       "the session",
	"ACR":                       "the session",
	"MFAState":                  "the session",
	"AuthTime":                  "the session",
	"AuthMethod":                "the session",
	"IDPID":                     "the session's identity provider",
	"Issuer":                    "the session's identity provider",
	"BreakGlassRequestID":       "the session an administrator's break-glass approval minted",
	"BreakGlassReasonPresent":   "that session",
	"BreakGlassTicketIDPresent": "that session",
	"DeviceID":                  "the session, which names the device it was established from",
	// Whose behalf an agent acts on: the session's user, or the subject of the grant that was looked up.
	"SubjectUserID": "the session or the delegated grant",
	"ActorType":     "derived from which references the request carries",
	// From the connection.
	"TransportClientCertVerified": "the TLS layer",
	"TransportDeviceIdentity":     "the verified certificate",
	// Who is at a steered device: the IdP registry's assignment of the device's OS account, looked up by the
	// steered paths. Neither is decoded from a request (json:"-").
	"SteeredPersonSubject": "the IdP assignment of the device's OS account",
	"SteeredPersonUnknown": "the IdP assignment of the device's OS account",
	"SteeredPersonSource":  "the people directory, for the person the IdP assignment names",
	// Who signed in, on a flow that is not steered: the session's subject, and the people directory's source for
	// them through the IdP connection whose issuer signed the session.
	"SignedInPersonSubject": "the session",
	"SignedInPersonSource":  "the people directory, for the IdP connection whose issuer signed the session",
	// From the device inventory, the risk state and the registries.
	"DeviceTrustLevel":      "the device inventory",
	"DeviceGroup":           "the enrolled inventory",
	"RiskStateID":           "the device inventory",
	"RiskStateSeverity":     "the risk overlay, the device inventory and the group's floor",
	"RiskRecommendedAction": "the device inventory",
	"RiskSignalSources":     "the device inventory",
	"AdminHighRisk":         "the risk overlay and the device inventory",
	"IDPRiskLevel":          "the device inventory",
	"AgentTamperSignal":     "the device inventory",
	"AuthenticationAnomaly": "the device inventory",
	"NHIRiskSeverity":       "the non-human identity registry",
	// Established by a signature, or not at all.
	"WorkloadAttestationState": "a signed runtime attestation",
	"ToolSignatureState":       "nothing on this route verifies a tool's signature, so it is not established",
	"TokenBindingState":        "nothing on this route verifies a token's binding, so it is not established",
	// The state of an approval is read from the approval this Edge holds, never stated.
	"HumanApprovalEventTrustState":     "the stored approval",
	"HumanApprovalEventBindingState":   "the stored approval",
	"HumanApprovalEventFreshnessState": "the stored approval",
	// What the routes that carry a flow know about it; a description of a flow does not carry them.
	"ApplicationSensitivity":     "the application catalog, on the routes that carry the flow",
	"ConnectorID":                "the connector route",
	"ConnectorRouteVerified":     "the connector route",
	"ConnectorFlowFromDevice":    "the agent's tunnel",
	"ConnectorSignInDoneForRule": "the agent's tunnel",
	"ConnectionInitiator":        "the application catalog",
	"SourceRole":                 "the application catalog",
	"DestinationRole":            "the application catalog",
	"SourceServer":               "the legacy-exception registry",
	"SteeringMode":               "the agent's tunnel",
	"DestinationResolvedIP":      "this Edge's own resolution",
	// What the evaluator classifies and selects for itself.
	"SaaSApplicationID":   "the SaaS catalog",
	"SaaSName":            "the SaaS catalog",
	"SaaSProvider":        "the SaaS catalog",
	"SaaSCategory":        "the SaaS catalog",
	"SaaSRiskTier":        "the SaaS catalog",
	"SaaSMatchedDomain":   "the SaaS catalog",
	"SaaSMatchedPattern":  "the SaaS catalog",
	"SaaSMatchType":       "the SaaS catalog",
	"InspectionProfileID": "the matched policy",
	"InspectionMode":      "the matched policy",
	"TrustProfileID":      "the matched policy",
	"TenantRootCAID":      "the matched policy",
	"QUICPolicyMode":      "the matched policy",
	"QUICPolicyAction":    "the matched policy",
}

// onlyWhatACallerMayDescribe returns the request with every field a caller may not state set back to empty.
func onlyWhatACallerMayDescribe(req model.DecisionRequest) model.DecisionRequest {
	v := reflect.ValueOf(&req).Elem()
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		if !aCallerMayDescribe[t.Field(i).Name] {
			v.Field(i).Set(reflect.Zero(t.Field(i).Type))
		}
	}
	return req
}

// theApprovalAsThisEdgeHoldsIt replaces what a request says about a human approval with what this Edge holds.
//
// The three states a policy can require of an approval — trusted, bound to this request, fresh — were only ever
// the caller's words: nothing set them. And the id itself counts: the ordinary "this needs a person's approval"
// condition is met by a request that carries an approval id at all, so an id nobody ever recorded, or one that
// was refused, revoked, expired, another organization's, or given for a different grant, agent, task,
// application, resource or action, satisfied it.
//
// So the request keeps its approval id only when this Edge holds that approval, for this organization, approved,
// in force now, and of this request; and then all three states say so. Otherwise the request carries no
// approval, and the policy sees a request that has none.
func theApprovalAsThisEdgeHoldsIt(req model.DecisionRequest, approvals *humanapproval.Store, grants *delegatedgrant.Store, now time.Time) model.DecisionRequest {
	id, tenant := strings.TrimSpace(req.HumanApprovalEventID), strings.TrimSpace(req.TenantID)
	req.HumanApprovalEventID = ""
	req.HumanApprovalEventTrustState, req.HumanApprovalEventBindingState, req.HumanApprovalEventFreshnessState = "", "", ""
	if id == "" || tenant == "" || approvals == nil {
		return req
	}
	approval, ok := approvals.GetForAuthorization(tenant, id)
	if !ok || strings.TrimSpace(approval.TenantID) != tenant || !humanapproval.IsActive(approval, now) {
		return req
	}
	// The grant the request names, when it names one this organization holds; an approval limited to a grant
	// is not met by a request that names none.
	var grant model.DelegatedAccessGrant
	if grants != nil {
		if held, found := grants.GetForTenant(tenant, strings.TrimSpace(req.DelegatedAccessGrantID)); found && strings.TrimSpace(held.TenantID) == tenant {
			grant = held
		}
	}
	if validateHumanApprovalContext(approval, grant, req) != nil {
		return req
	}
	req.HumanApprovalEventID = id
	req.HumanApprovalEventTrustState, req.HumanApprovalEventBindingState, req.HumanApprovalEventFreshnessState = "trusted", "bound", "fresh"
	return req
}

// theDescribedFlowRouteIsOffered says whether POST /decisions/evaluate is registered: under lab mode only. It
// is a variable so that tests can register the route on a node that is otherwise a production one, and hold
// the handler to the form a production caller would meet. Nothing but a test changes it; there is no flag.
var theDescribedFlowRouteIsOffered = func(labMode bool) bool { return labMode }
