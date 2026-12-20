package policy

import (
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/lantern-networks/dsse-core/model"
)

// notShippedPerTenant are the Store's string-keyed maps that are not a tenant's distributed setting: derived
// from one that is, keyed by something other than a tenant, or carried to the Edges another way. Every other
// string-keyed map must make Tenants name its tenant (see eachTenantKeyedSettingLocked).
var notShippedPerTenant = map[string]string{
	"tenantRestrictionRuleStatus": "keyed by tenant-restriction rule id, shipped whole",
	"eastWestInternalNetworks":    "derived on each node, not in the tenant config bundle",
	"compiledEastWestRules":       "compiled from eastWestRules on each node",
	"eastWestGrants":              "runtime grants, not in the tenant config bundle",
	"runtimeBasePolicies":         "the config source's policies, a merge input of policies",
}

// A tenant that holds exactly one per-tenant setting, whichever it is, is a tenant the control plane must name
// when it ships every tenant's settings to the Edges. The incoming exceptions were the setting found missing
// (2026-12-15): the Console showed a block exception as active and no Edge ever had it.
func TestATenantWithOnlyOneSettingIsStillNamed(t *testing.T) {
	typ := reflect.TypeOf(Store{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Map || f.Type.Key().Kind() != reflect.String {
			continue
		}
		seen[f.Name] = true
		if _, skip := notShippedPerTenant[f.Name]; skip {
			continue
		}
		t.Run(f.Name, func(t *testing.T) {
			store := NewStore(nil)
			const tenant = "tenant-only-" + "x"
			field := reflect.ValueOf(store).Elem().FieldByName(f.Name)
			writable := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
			if writable.IsNil() {
				writable.Set(reflect.MakeMap(field.Type()))
			}
			writable.SetMapIndex(reflect.ValueOf(tenant), reflect.Zero(field.Type().Elem()))
			for _, got := range store.Tenants() {
				if got == tenant {
					return
				}
			}
			t.Fatalf("a tenant whose only setting is %s is not named by Tenants: %v; the control plane would never ship it to an Edge", f.Name, store.Tenants())
		})
	}
	for name := range notShippedPerTenant {
		if !seen[name] {
			t.Errorf("notShippedPerTenant names %s, which is no longer a string-keyed map of Store", name)
		}
	}
}

// The case found on the lab, through the public setters: incoming settings only.
func TestATenantWithOnlyIncomingExceptionsIsNamed(t *testing.T) {
	store := NewStore(nil)
	store.SetServerInitiatedEnabled("tenant-b", true)
	store.UpsertLegacyException("tenant-b", model.LegacyException{ID: "ex-1", TenantID: "tenant-b", SourceServer: "10.0.0.0/8",
		Protocol: "tcp", Port: 18080, Mode: "deny", Status: "active", ExpiresAt: "2099-01-01T00:00:00Z"})
	if got := strings.Join(store.Tenants(), ","); !strings.Contains(got, "tenant-b") {
		t.Fatalf("Tenants() = %q, want tenant-b named (its toggle and exception must reach the Edges)", got)
	}
	cfg := store.SnapshotTenantConfig("tenant-b")
	if !cfg.ServerInitiatedEnabled || len(cfg.LegacyExceptions) != 1 {
		t.Fatalf("snapshot = enabled %v, %d exceptions; want true, 1", cfg.ServerInitiatedEnabled, len(cfg.LegacyExceptions))
	}
}
