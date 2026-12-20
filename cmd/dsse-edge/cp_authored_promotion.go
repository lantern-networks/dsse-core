package main

import (
	"sync"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// Installed before the elector starts. Refreshing only the Console's raw stores
// leaves the promoted process enforcing its startup snapshot indefinitely.
func configureAuthoredPromotion(e *cpLeaderElector, rules *policyrule.Store, assets *assetcatalog.Store, recompile func()) {
	if e == nil {
		return
	}
	previous := e.prepareLeadership
	e.prepareLeadership = func() error {
		if previous != nil {
			if err := previous(); err != nil {
				return err
			}
		}
		if err := rules.RefreshShared(); err != nil {
			return err
		}
		if err := assets.RefreshShared(); err != nil {
			return err
		}
		recompile()
		return nil
	}
}

// One instance is shared by startup, promotion and all rule/catalog change
// handlers. Include prior compiled owners to remove a tenant's last deleted rule.
// The enrolled devices are brought up to date first, so a rule naming a group of
// them is compiled with the members the catalog lists (a_group_follows_its_enrolled_devices.go).
//
// The catalog is also given the compiler of one organization: a device reporting another OS changes that
// organization's rules and no other's (review R8-6 of 0.5.2: each first report compiled every organization's).
func newAuthoredRuleCompiler(defaultTenant string, policies policy.RuntimeStore, rules *policyrule.Store, assets *assetcatalog.Store, applyInspection func(string), devices *enrolledCatalog) func() {
	var mu sync.Mutex
	compile := func(tenant string) {
		if applyInspection != nil {
			applyInspection(tenant)
		}
		if s, ok := policies.(interface {
			SetCompiledEastWestRules(string, []decision.EastWestRule)
		}); ok {
			s.SetCompiledEastWestRules(tenant, policyrule.CompileEastWest(tenant, rules.List(tenant, policyrule.PlaneEastWest), assets))
		}
		if s, ok := policies.(interface{ SetCompiledPolicies(string, []model.Policy) }); ok {
			s.SetCompiledPolicies(tenant, policyrule.CompileEgressPolicies(tenant, rules.List(tenant, policyrule.PlaneEgress), assets))
		}
	}
	devices.compilesOneOrganizationWith(func(tenant string) {
		mu.Lock()
		defer mu.Unlock()
		compile(tenant)
	})
	return func() {
		mu.Lock()
		defer mu.Unlock()
		devices.derive()
		tenants := append([]string{defaultTenant}, rules.Tenants()...)
		if s, ok := policies.(interface{ CompiledRuleTenants() []string }); ok {
			tenants = append(tenants, s.CompiledRuleTenants()...)
		}
		seen := map[string]bool{}
		for _, tenant := range tenants {
			if seen[tenant] {
				continue
			}
			seen[tenant] = true
			compile(tenant)
		}
	}
}

// Runtime controls must be fresh before the newly elected CP serves or compiles.
func configureRuntimePromotion(e *cpLeaderElector, store policy.RuntimeStore) {
	if e == nil {
		return
	}
	shared, ok := store.(interface{ RefreshSharedRuntime() error })
	if !ok {
		return
	}
	previous := e.prepareLeadership
	e.prepareLeadership = func() error {
		if previous != nil {
			if err := previous(); err != nil {
				return err
			}
		}
		return shared.RefreshSharedRuntime()
	}
}
