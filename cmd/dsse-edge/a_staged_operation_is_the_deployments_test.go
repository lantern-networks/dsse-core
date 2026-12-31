package main

import (
	"net/http/httptest"
	"testing"
)

// The staged replacement of a deployment authority is the operator's, and its stages name the devices that have not
// taken the new trust yet and the operator who started it. GET /admin/pki/operations answered all of it to any
// administrator who may read certificates. A caller answered for one organization is told that an operation is in
// flight, and whether it is complete.
func TestAStagedOperationIsTheDeployments(t *testing.T) {
	tenantCARoutesForTest(t) // says which organization is the operator's (tenant_lab_001)
	whole := pkiOperationView{SchemaVersion: "v", InFlight: true, Kind: "transport", TargetSubject: "CN=New Transport CA",
		StartedBy: "adm_operator", NextStage: "distribute", Stages: []pkiOperationStage{{}}}
	as := func(identity adminIdentity) pkiOperationView {
		return pkiOperationViewForCaller(whole, requestWithAdminIdentity(httptest.NewRequest("GET", "/admin/pki/operations", nil), identity))
	}
	customer := as(adminIdentity{PrincipalID: "adm_northwind", TenantID: "tenant_northwind", Roles: []string{"admin"}, AuthMethod: "admin_session"})
	if !customer.InFlight || len(customer.Stages) != 0 || customer.StartedBy != "" || customer.TargetSubject != "" || customer.NextStage != "" {
		t.Fatalf("an organization's administrator is answered %+v", customer)
	}
	operator := as(adminIdentity{PrincipalID: "adm_operator", TenantID: "tenant_lab_001", Roles: []string{"admin", "super_admin"}, AuthMethod: "admin_session"})
	if len(operator.Stages) != 1 || operator.StartedBy != "adm_operator" {
		t.Fatalf("the operator is answered %+v", operator)
	}
}
