package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// The Console offers to remove a registered device CA (0.5.2, B6) and says why the server kept one. The refusal
// carries a stable code and the devices it names, so the reason can be said in the reader's language.
func TestAKeptDeviceCASaysWhyByItsCode(t *testing.T) {
	// The only CA of the organization.
	if v := deviceCAWithdrawalGate(serverConfig{}, "TenantA", "outgoing", 0); v.Allowed || v.Code != deviceCAWithdrawalOnlyOneCode {
		t.Fatalf("only CA: %+v", v)
	}
	// A CA this deployment still issues the organization's certificates under.
	authority := newTenantDeviceAuthority(nil, nil, time.Now)
	row, err := authority.EnsureCA("TenantA", "a")
	if err != nil {
		t.Fatal(err)
	}
	if v := deviceCAWithdrawalGate(serverConfig{TenantDeviceAuthority: authority}, "TenantA", fingerprintOfFirstCert(row.CACertPEM), 1); v.Allowed || v.Code != deviceCAWithdrawalManagedCode {
		t.Fatalf("managed CA: %+v", v)
	}
	// A device of the organization that no DSSE Edge has seen present a certificate.
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.Enroll("laptop-1", "TenantA", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	v := deviceCAWithdrawalGate(serverConfig{EnrolledLedger: ledger, ObservedExclusions: newObservedExclusionStore(1)}, "TenantA", "outgoing", 1)
	if v.Allowed || v.Code != deviceCAWithdrawalDevicesCode || !slices.Contains(v.Silent, "laptop-1") {
		t.Fatalf("device not seen: %+v", v)
	}
	answer := deviceCAWithdrawalRefusal(v)
	if answer["code"] != deviceCAWithdrawalDevicesCode || !slices.Equal(answer["not_seen"].([]string), v.Silent) {
		t.Fatalf("refusal answer: %v", answer)
	}
	// An allowed withdrawal carries no code.
	if v := deviceCAWithdrawalGate(serverConfig{}, "TenantA", "outgoing", 1); !v.Allowed || v.Code != "" {
		t.Fatalf("allowed: %+v", v)
	}
}

// Through the route: removing the only CA registered for an organization is answered 409 with its code.
func TestRemovingTheOnlyDeviceCAIsRefusedWithItsCode(t *testing.T) {
	handler, _, _, _ := tenantCARoutesForTest(t)
	_, onlyPEM := tenantCATestCA(t, "Northwind Device CA 2026")
	body, _ := json.Marshal(map[string]string{"tenant_id": "tenant_northwind", "ca_pem": string(onlyPEM)})
	req := httptest.NewRequest(http.MethodPost, "/admin/tenant-cas", bytes.NewReader(body))
	req.Header.Set("authorization", "Bearer "+testTenantCANorthwindBearer)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register: HTTP %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodDelete, "/admin/tenant-cas/tenant_northwind/"+tenantCAFingerprint(t, onlyPEM), nil)
	req.Header.Set("authorization", "Bearer "+testTenantCANorthwindBearer)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var answer map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	if rec.Code != http.StatusConflict || answer["code"] != deviceCAWithdrawalOnlyOneCode || answer["error"] == "" {
		t.Fatalf("remove the only CA: HTTP %d %v", rec.Code, answer)
	}
}
