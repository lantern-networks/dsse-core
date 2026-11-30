package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lantern-networks/dsse-core/accessdecision"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// The external route admitted a connector by its own certificate and then forgot whose it was: what followed used
// this Edge's organization for a request that brought none. On an Edge shared by organizations, a connector of
// organization B was judged by A's policy, recorded under A — and, once the route reached connectors, carried
// through A's connector to A's internal application.
func TestTheExternalRouteDecidesRecordsAndDialsForTheConnectorsOwnOrganization(t *testing.T) {
	const edgeTenant, connectorTenant = "tenant-a-this-edge", "tenant-b-the-connector"
	visit := func(t *testing.T, proved string, ok bool) (int, *accessdecision.Store, string) {
		t.Helper()
		writer, err := logs.NewWriter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		decisions := newAccessDecisionStore()
		dialledFor := "(not dialled)"
		handler := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
			Evaluator: decision.Evaluator{
				PolicyBundle: model.PolicyBundle{TenantID: edgeTenant},
				// Organization A allows everything: the request is carried wherever A's policy says, if A's
				// policy is the one asked.
				Policies: []model.Policy{{ID: "a-allows-all", TenantID: edgeTenant, Status: "active", Priority: 1,
					Action: model.PolicyAction{Decision: "allow"}}},
			},
			Writer: writer, DecisionStore: decisions, InspectionEvents: newInspectionEventStore(),
			ProxyClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				dialledFor = edgeplane.FlowTenantFromContext(r.Context())
				return nil, errors.New("the test's upstream is not reached")
			})},
			provenConnectorTenant: func(w http.ResponseWriter, _ *http.Request) (string, bool) {
				if !ok {
					writeError(w, http.StatusForbidden, errors.New("connector tenant cannot be verified"))
				}
				return proved, ok
			},
		})
		req := httptest.NewRequest(http.MethodGet, edgeplane.EdgeSWGHTTPEgressPath, nil)
		req.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, "https://app.internal.example/")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, decisions, dialledFor
	}

	code, decisions, dialledFor := visit(t, connectorTenant, true)
	if n := len(decisions.SnapshotByTenant(edgeTenant)); n != 0 {
		t.Fatalf("status %d: a request from organization B's connector was decided and recorded under this Edge's organization (%d decision(s))", code, n)
	}
	made := decisions.SnapshotByTenant(connectorTenant)
	if len(made) != 1 {
		t.Fatalf("status %d: %d decision(s) recorded for the connector's organization, want 1", code, len(made))
	}
	if made[0].PolicyID == "a-allows-all" {
		t.Fatal("organization A's rule decided a request of organization B")
	}
	if dialledFor == edgeTenant {
		t.Fatal("the upstream was dialled for this Edge's organization: its connector, its private authorities")
	}

	// An organization that cannot be proved is refused at the door, and nothing is decided for anybody.
	code, decisions, dialledFor = visit(t, "", false)
	if code != http.StatusForbidden || dialledFor != "(not dialled)" {
		t.Fatalf("an unproved connector: status %d, dialled for %q", code, dialledFor)
	}
	if len(decisions.SnapshotByTenant(edgeTenant))+len(decisions.SnapshotByTenant(connectorTenant)) != 0 {
		t.Fatal("a decision was made for a connector whose organization was not proved")
	}
}
