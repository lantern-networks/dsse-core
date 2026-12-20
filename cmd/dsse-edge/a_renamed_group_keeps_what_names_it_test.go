package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentrollout"
	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/configversion"
	enrolledinventory "github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/enrolltoken"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policy"
	steerexclusion "github.com/lantern-networks/dsse-core/steerexclusion"
)

// A steering exclusion scoped to a device group and the rollout order's waves name the group by its name. A rename
// moved the group's devices and left both on the old name, so they quietly stopped applying; a delete left them
// waiting for the next group given the name.

const namedGroupTenant = "tenant_lab_001"

// aLedgerStoreThatStopsTakingWrites is a durable store for the ledger that refuses every write once armed, as a
// store that did not commit does.
type aLedgerStoreThatStopsTakingWrites struct {
	mu     sync.Mutex
	data   []byte
	refuse bool
}

func (s *aLedgerStoreThatStopsTakingWrites) Load() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.data...), nil
}

func (s *aLedgerStoreThatStopsTakingWrites) Save(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuse {
		return blobstore.ErrWriteNotCommitted
	}
	s.data = append([]byte(nil), b...)
	return nil
}

type namedGroupFixture struct {
	ledger       *enrolledinventory.Ledger
	ledgerStore  *aLedgerStoreThatStopsTakingWrites
	exclusions   *steerexclusion.Store
	exclusionsAt string
	rollout      *agentrollout.AgentRolloutStore
	rolloutAt    string
	incoming     *policy.Store
	tokens       *enrolltoken.Store
	finance      enrolledinventory.Group
}

func newNamedGroupFixture(t *testing.T) (*namedGroupFixture, func(method, path string, body any) (int, map[string]any)) {
	t.Helper()
	root := t.TempDir()
	now := time.Now().UTC().Format(time.RFC3339)

	f := &namedGroupFixture{ledger: enrolledinventory.NewLedger(), ledgerStore: &aLedgerStoreThatStopsTakingWrites{}, incoming: policy.NewStore(nil), tokens: enrolltoken.NewStore()}
	if err := f.ledger.SetPersisterChecked(f.ledgerStore); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.finance, err = f.ledger.CreateGroup("Finance", namedGroupTenant, "", "", now); err != nil {
		t.Fatal(err)
	}
	// Another organization's group of the same name, which nothing here may touch.
	if _, err := f.ledger.CreateGroup("Finance", "tenant_other", "", "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ledger.EnrollGroup("laptop-fin", namedGroupTenant, "Finance", "", now); err != nil {
		t.Fatal(err)
	}

	f.exclusionsAt = filepath.Join(root, "steer", "policies.json")
	if err := os.MkdirAll(filepath.Dir(f.exclusionsAt), 0o700); err != nil {
		t.Fatal(err)
	}
	if f.exclusions, err = steerexclusion.NewStoreWithPersistence(steerexclusion.NewFilePersistence(f.exclusionsAt)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []steerexclusion.Policy{
		{ID: "sx_fin", TenantID: namedGroupTenant, ScopeType: "device_group", ScopeID: "Finance", Note: "Finance remote support", ExcludedAppSigningIDs: []string{"com.example.remote"}},
		{ID: "sx_fin_bare", TenantID: namedGroupTenant, ScopeType: "device_group", ScopeID: "Finance", ExcludedAppSigningIDs: []string{"com.example.bank"}},
		{ID: "sx_all", TenantID: namedGroupTenant, ScopeType: "tenant", ExcludedAppSigningIDs: []string{"com.example.all"}},
		{ID: "sx_other", TenantID: "tenant_other", ScopeType: "device_group", ScopeID: "Finance", ExcludedAppSigningIDs: []string{"com.example.other"}},
	} {
		if _, err := f.exclusions.Upsert(p, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	f.rolloutAt = filepath.Join(root, "rollout", "plans.json")
	f.rollout = agentrollout.NewAgentRolloutStore()
	if err := f.rollout.LoadFrom(f.rolloutAt); err != nil {
		t.Fatal(err)
	}
	zero := 0
	if err := f.rollout.Set(namedGroupTenant, agentrollout.AgentRolloutPlan{Frozen: true, Intent: agentrollout.AgentRolloutIntentFreeze, Reason: "incident",
		Waves: &agentrollout.WaveSchedule{Waves: []agentrollout.RolloutWave{{Group: "Finance", DelayDays: 0, Priority: 2}, {Group: "Sales", DelayDays: 3}}, DefaultDelayDays: &zero}}); err != nil {
		t.Fatal(err)
	}
	if err := f.rollout.Set("tenant_other", agentrollout.AgentRolloutPlan{Intent: agentrollout.AgentRolloutIntentSchedule,
		Waves: &agentrollout.WaveSchedule{Waves: []agentrollout.RolloutWave{{Group: "Finance", DelayDays: 5}}}}); err != nil {
		t.Fatal(err)
	}

	return f, f.serve(t)
}

// serve is the server over the fixture's stores as they are now, called as an administrator of namedGroupTenant.
func (f *namedGroupFixture) serve(t *testing.T) func(method, path string, body any) (int, map[string]any) {
	t.Helper()
	h := f.server(t)
	return func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		res := steerMutationRequest(h, method, path, body)
		var out map[string]any
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		return res.Code, out
	}
}

// server is the server over the fixture's stores as they are now, for a request the caller builds itself.
func (f *namedGroupFixture) server(t *testing.T) http.Handler {
	t.Helper()
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "steering-admin", TenantID: namedGroupTenant, Roles: []string{"admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "steering-token", TokenHash: adminTokenHash("steering-review-token"), TenantID: namedGroupTenant, CreatedByAdminPrincipalID: "steering-admin", Roles: []string{"admin"}, Scopes: []string{"*"}, Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: w, AdminAuth: auth, SteerExclusions: f.exclusions,
		AdminAuditOutbox: &recordingAdminAuditOutboxDeadReader{}, ConfigVersions: configversion.NewMemoryStore(),
		EnrolledLedger: f.ledger, AgentRolloutPlans: f.rollout, PolicyStore: f.incoming, EnrolmentTokens: f.tokens})
	return h
}

func (f *namedGroupFixture) scopeOf(t *testing.T, id, tenant string) string {
	t.Helper()
	p, ok := f.exclusions.Get(id, tenant)
	if !ok {
		t.Fatalf("exclusion %s is gone", id)
	}
	return p.ScopeID
}

func (f *namedGroupFixture) waveGroups(tenant string) []string {
	var out []string
	if plan := f.rollout.Get(tenant); plan.Waves != nil {
		for _, w := range plan.Waves.Waves {
			out = append(out, w.Group)
		}
	}
	return out
}

func TestRenamingAGroupCarriesItsExclusionsAndWavesToTheNewName(t *testing.T) {
	f, call := newNamedGroupFixture(t)

	code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"})
	if code != 200 {
		t.Fatalf("rename: %d %v", code, body)
	}
	if got := body["renamed_steer_exclusions"]; !slices.Equal(toStrings(got), []string{"sx_fin", "sx_fin_bare"}) {
		t.Fatalf("renamed_steer_exclusions = %v", got)
	}
	if got := body["renamed_rollout_waves"]; got != float64(1) {
		t.Fatalf("renamed_rollout_waves = %v", got)
	}

	// The group's device carries the new name, and the exclusions written for the group still reach it.
	if g, _ := f.ledger.GroupFor("laptop-fin"); g != "Accounting" {
		t.Fatalf("device group = %q", g)
	}
	for _, id := range []string{"sx_fin", "sx_fin_bare"} {
		if got := f.scopeOf(t, id, namedGroupTenant); got != "Accounting" {
			t.Fatalf("%s still names %q", id, got)
		}
	}
	if got := f.exclusions.ResolveForDevice(namedGroupTenant, "laptop-fin", "Accounting"); !slices.Contains(got, "com.example.remote") || !slices.Contains(got, "com.example.bank") {
		t.Fatalf("the renamed group's device no longer gets its exclusions: %v", got)
	}
	// The wave keeps its place and priority under the new name; the halt and the rest of the schedule are untouched.
	plan := f.rollout.Get(namedGroupTenant)
	if plan.Waves == nil || len(plan.Waves.Waves) != 2 || plan.Waves.Waves[0] != (agentrollout.RolloutWave{Group: "Accounting", DelayDays: 0, Priority: 2}) ||
		plan.Waves.Waves[1].Group != "Sales" || !plan.Frozen || plan.Reason != "incident" || plan.Intent != agentrollout.AgentRolloutIntentFreeze {
		t.Fatalf("rollout plan after rename: %+v waves=%+v", plan, plan.Waves)
	}
	if a := plan.Waves.AssignmentFor([]string{"Accounting"}); !a.Explicit || a.Group != "Accounting" {
		t.Fatalf("the renamed group's devices fell out of their wave: %+v", a)
	}

	// Another organization's group of the old name, its exclusion and its wave are its own.
	if got := f.scopeOf(t, "sx_other", "tenant_other"); got != "Finance" {
		t.Fatalf("another organization's exclusion was renamed to %q", got)
	}
	if got := f.waveGroups("tenant_other"); !slices.Equal(got, []string{"Finance"}) {
		t.Fatalf("another organization's waves were renamed: %v", got)
	}

	// And it is what the durable copies hold.
	reread, err := steerexclusion.NewStoreWithPersistence(steerexclusion.NewFilePersistence(f.exclusionsAt))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := reread.Get("sx_fin", namedGroupTenant); p.ScopeID != "Accounting" {
		t.Fatalf("the saved exclusion names %q", p.ScopeID)
	}
	rollout := agentrollout.NewAgentRolloutStore()
	if err := rollout.LoadFrom(f.rolloutAt); err != nil {
		t.Fatal(err)
	}
	if p := rollout.Get(namedGroupTenant); p.Waves == nil || p.Waves.Waves[0].Group != "Accounting" {
		t.Fatalf("the saved schedule: %+v", p.Waves)
	}

	// A rename that changes only how the name is written moves no device, and so moves nothing that names it.
	accounting, _ := f.ledger.GroupByID(f.finance.ID)
	if code, body := call("PATCH", "/admin/device-groups/"+accounting.ID, map[string]any{"name": "ACCOUNTING"}); code != 200 || body["renamed_rollout_waves"] != float64(0) {
		t.Fatalf("case-only rename: %d %v", code, body)
	}
	if got := f.scopeOf(t, "sx_fin", namedGroupTenant); got != "Accounting" {
		t.Fatalf("a case-only rename moved an exclusion away from the name its devices carry: %q", got)
	}
}

func TestARenameTheRegistryRefusesPutsBackWhatNamesTheGroup(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	f.ledgerStore.mu.Lock()
	f.ledgerStore.refuse = true
	f.ledgerStore.mu.Unlock()

	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code == 200 {
		t.Fatalf("a rename the store refused answered 200: %v", body)
	}
	if g, _ := f.ledger.GroupByID(f.finance.ID); g.Name != "Finance" {
		t.Fatalf("group name = %q", g.Name)
	}
	for _, id := range []string{"sx_fin", "sx_fin_bare"} {
		if got := f.scopeOf(t, id, namedGroupTenant); got != "Finance" {
			t.Fatalf("%s was left on %q although the group kept its name", id, got)
		}
	}
	if got := f.waveGroups(namedGroupTenant); !slices.Equal(got, []string{"Finance", "Sales"}) {
		t.Fatalf("waves were left on the new name although the group kept its name: %v", got)
	}
}

func TestARenameWhoseExclusionsCannotBeSavedLeavesTheGroupAsItWas(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	dir := filepath.Dir(f.exclusionsAt)
	if err := os.Rename(dir, dir+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("blocked parent"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"})
	if code != 503 {
		t.Fatalf("status %d %v, want 503", code, body)
	}
	if g, _ := f.ledger.GroupByID(f.finance.ID); g.Name != "Finance" {
		t.Fatalf("the group was renamed although what names it could not move: %q", g.Name)
	}
	if g, _ := f.ledger.GroupFor("laptop-fin"); g != "Finance" {
		t.Fatalf("device group = %q", g)
	}
	if got := f.scopeOf(t, "sx_fin", namedGroupTenant); got != "Finance" {
		t.Fatalf("exclusion = %q", got)
	}
	if got := f.waveGroups(namedGroupTenant); !slices.Equal(got, []string{"Finance", "Sales"}) {
		t.Fatalf("waves = %v", got)
	}
}

func TestDeletingAGroupThatExclusionsOrWavesNameIsRefused(t *testing.T) {
	f, call := newNamedGroupFixture(t)

	for _, path := range []string{"/admin/device-groups/" + f.finance.ID, "/admin/device-groups/" + f.finance.ID + "?force=true"} {
		code, body := call("DELETE", path, nil)
		if code != 409 || body["code"] != groupInUseCode {
			t.Fatalf("%s: %d %v", path, code, body)
		}
		if got := toStrings(body["steer_exclusions"]); !slices.Equal(got, []string{"Finance remote support", "sx_fin_bare"}) {
			t.Fatalf("steer_exclusions = %v", got)
		}
		if got := toStrings(body["rollout_waves"]); !slices.Equal(got, []string{"Finance"}) {
			t.Fatalf("rollout_waves = %v", got)
		}
		if _, ok := f.ledger.GroupByID(f.finance.ID); !ok {
			t.Fatal("the group was deleted")
		}
	}

	// Only exclusions left: still refused, and the answer names only them.
	if _, _, _, err := f.rollout.RenameWaveGroupContext(t.Context(), namedGroupTenant, "Finance", "Retired", time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, body := call("DELETE", "/admin/device-groups/"+f.finance.ID+"?force=true", nil); code != 409 || len(toStrings(body["rollout_waves"])) != 0 {
		t.Fatalf("with exclusions only: %d %v", code, body)
	}

	// Once nothing names it, it is deleted as before.
	for _, id := range []string{"sx_fin", "sx_fin_bare"} {
		if ok, err := f.exclusions.DeleteChecked(id, namedGroupTenant, time.Now()); !ok || err != nil {
			t.Fatal(id, ok, err)
		}
	}
	if code, body := call("DELETE", "/admin/device-groups/"+f.finance.ID+"?force=true", nil); code != 200 {
		t.Fatalf("delete with nothing naming the group: %d %v", code, body)
	}
}

// A delete is not answered from a store that could not be read: "nothing names it" would be a guess.
func TestDeletingAGroupIsRefusedWhenWhatNamesItCannotBeRead(t *testing.T) {
	f, _ := newNamedGroupFixture(t)
	for _, id := range []string{"sx_fin", "sx_fin_bare"} {
		if ok, err := f.exclusions.DeleteChecked(id, namedGroupTenant, time.Now()); !ok || err != nil {
			t.Fatal(id, ok, err)
		}
	}
	// The rollout schedule on a store shared between control planes, which stops answering.
	shared := &aSharedRolloutStore{}
	f.rollout = agentrollout.NewAgentRolloutStore()
	if err := f.rollout.LoadFromPersister(shared); err != nil {
		t.Fatal(err)
	}
	call := f.serve(t)
	shared.setDown(true)
	if code, body := call("DELETE", "/admin/device-groups/"+f.finance.ID+"?force=true", nil); code != 503 {
		t.Fatalf("delete with an unreadable rollout store: %d %v", code, body)
	}
	if _, ok := f.ledger.GroupByID(f.finance.ID); !ok {
		t.Fatal("the group was deleted although what names it could not be read")
	}
	shared.setDown(false)
	if code, body := call("DELETE", "/admin/device-groups/"+f.finance.ID+"?force=true", nil); code != 200 {
		t.Fatalf("delete once the store answers: %d %v", code, body)
	}
}

// aSharedRolloutStore is a rollout store shared between control planes, which can stop answering.
type aSharedRolloutStore struct {
	mu   sync.Mutex
	data []byte
	down bool
}

func (p *aSharedRolloutStore) setDown(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
}

func (p *aSharedRolloutStore) Load() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return nil, errors.New("the store did not answer")
	}
	return append([]byte(nil), p.data...), nil
}

func (p *aSharedRolloutStore) Save(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return errors.New("the store did not answer")
	}
	p.data = append([]byte(nil), b...)
	return nil
}

func (p *aSharedRolloutStore) UpdateContext(_ context.Context, edit func([]byte) ([]byte, error)) error {
	raw, err := p.Load()
	if err != nil {
		return err
	}
	next, err := edit(raw)
	if err != nil {
		return err
	}
	return p.Save(next)
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
