package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
)

// A site store whose generation takes a moment to read and can be made to move by itself: the first stands in
// for a configuration large enough that assembling it is slower than the gap between two writes, the second for
// something the deployment records about itself while a bundle is being assembled.
type slowSiteGeneration struct {
	adminSiteStore
	delay  time.Duration
	drift  atomic.Bool
	offset atomic.Uint64
}

func (s *slowSiteGeneration) ConfigGenerationChecked(context.Context) (uint64, error) {
	time.Sleep(s.delay)
	if s.drift.Load() {
		return s.adminSiteStore.ConfigGeneration() + s.offset.Add(1), nil
	}
	return s.adminSiteStore.ConfigGeneration() + s.offset.Load(), nil
}

func bundleServerForTurns(t *testing.T, sites *slowSiteGeneration) (http.Handler, string) {
	t.Helper()
	const tenant, token = "operator", "synthetic-turns-token"
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: tenant, TenantID: tenant, TokenHash: adminTokenHash(token),
		Roles: []string{"admin"}, Scopes: []string{"admin.policy.read", "admin.endpoints.write"}, CreatedByAdminPrincipalID: tenant,
		Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	// The operator's token writes; the configuration is pulled with the fleet's credential, another value, answered
	// on the routes Edges call alone (fifteenth review of 2026-11-20).
	useTheFleetCredentialForTest(t, token+"-fleet", tenant)
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Registry: connector.NewRegistry(),
		OperatorTenantID: tenant, AdminAuth: auth, SiteStore: sites,
		FleetConfigStatus: newFleetConfigStatusStore(time.Second)})
	return handler, token
}

func askAdmin(handler http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func withTurns(t *testing.T, writeWait, assemblyWait time.Duration) {
	t.Helper()
	savedTurns, savedWrite, savedAssembly := theConfigurationTurns, administrativeWriteWaitsForAssembly, bundleAssemblyWaitsForWrites
	theConfigurationTurns, administrativeWriteWaitsForAssembly, bundleAssemblyWaitsForWrites = newConfigurationTurns(), writeWait, assemblyWait
	t.Cleanup(func() {
		theConfigurationTurns, administrativeWriteWaitsForAssembly, bundleAssemblyWaitsForWrites = savedTurns, savedWrite, savedAssembly
	})
}

// Measured 2026-11-17: three administrative writes a second against a large configuration, and every Edge was
// refused every pull for 33 minutes. Here four writers never pause and assembling takes longer than a write.
func TestTheBundleIsDeliveredWhileAdministratorsKeepWriting(t *testing.T) {
	for _, c := range []struct {
		name         string
		assemblyWait time.Duration
		wantAll      bool
	}{
		{"taking turns", 5 * time.Second, true},
		// The control: an assembly that never waits for its turn is judged as every assembly used to be, and
		// under the same writers it is refused. Without this case the one above could pass for another reason.
		{"without a turn", 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			withTurns(t, 10*time.Second, c.assemblyWait)
			sites := &slowSiteGeneration{adminSiteStore: newDurableAdminSiteStore(t.TempDir() + "/sites.json"), delay: 15 * time.Millisecond}
			handler, token := bundleServerForTurns(t, sites)
			if got := askAdmin(handler, token+"-fleet", http.MethodGet, "/admin/config-bundle", ""); got.Code != http.StatusOK {
				t.Fatalf("the bundle is not served at rest: %d %s", got.Code, got.Body.String())
			}
			stop := make(chan struct{})
			var wrote, refusedWrites atomic.Int64
			var writers sync.WaitGroup
			for w := 0; w < 4; w++ {
				writers.Add(1)
				go func(w int) {
					defer writers.Done()
					for n := 0; ; n++ {
						select {
						case <-stop:
							return
						default:
						}
						body := fmt.Sprintf(`{"alias":"w%d-%05d","kind":"network","source":"manual","address":"10.%d.%d.%d"}`, w, n, w+1, n/250, n%250+1)
						if got := askAdmin(handler, token, http.MethodPost, "/admin/assets/endpoints", body); got.Code == http.StatusOK {
							wrote.Add(1)
						} else {
							refusedWrites.Add(1)
						}
					}
				}(w)
			}
			for began := time.Now(); wrote.Load() < 20; { // the writers are under way before the first pull
				if time.Since(began) > 30*time.Second {
					// A write that is never taken fails here, and does not wait for the test's deadline (it waited
					// 28 minutes once, when the token it wrote with was refused).
					close(stop)
					writers.Wait()
					t.Fatalf("the writers never got under way: %d write(s) taken, %d refused", wrote.Load(), refusedWrites.Load())
				}
				time.Sleep(time.Millisecond)
			}
			served, refused := 0, 0
			for pull := 0; pull < 25; pull++ {
				switch got := askAdmin(handler, token+"-fleet", http.MethodGet, "/admin/config-bundle", ""); got.Code {
				case http.StatusOK:
					served++
				case http.StatusServiceUnavailable:
					refused++
				default:
					t.Errorf("pull %d: %d %s", pull, got.Code, got.Body.String())
				}
			}
			close(stop)
			writers.Wait()
			t.Logf("%d pulls served, %d refused, beside %d writes carried out", served, refused, wrote.Load())
			if refusedWrites.Load() != 0 {
				t.Errorf("%d writes were not carried out", refusedWrites.Load())
			}
			if c.wantAll && refused != 0 {
				t.Errorf("%d of 25 pulls were refused while administrators kept writing", refused)
			}
			if !c.wantAll && refused == 0 {
				t.Error("the control was never refused, so this test does not show that taking turns is what delivers the bundle")
			}
			if wrote.Load() < 100 {
				t.Errorf("only %d writes were carried out: the assemblies held the administrators out", wrote.Load())
			}
		})
	}
}

// What the deployment records about itself does not take a turn. A bundle assembled between administrative
// writes is served although the generation moved, and it carries the generation taken before its first read.
func TestABundleAssembledBetweenWritesIsServedWhenTheDeploymentsOwnRecordsMoved(t *testing.T) {
	withTurns(t, 10*time.Second, 5*time.Second)
	sites := &slowSiteGeneration{adminSiteStore: newDurableAdminSiteStore(t.TempDir() + "/sites.json")}
	handler, token := bundleServerForTurns(t, sites)
	generationOf := func(rec *httptest.ResponseRecorder) uint64 {
		t.Helper()
		var payload struct {
			Generation uint64 `json:"generation"`
			Payload    string `json:"payload_b64"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Payload != "" { // a signed envelope
			raw, err := base64.StdEncoding.DecodeString(payload.Payload)
			if err != nil || json.Unmarshal(raw, &payload) != nil {
				t.Fatalf("unreadable bundle: %v", err)
			}
		}
		return payload.Generation
	}
	atRest := askAdmin(handler, token+"-fleet", http.MethodGet, "/admin/config-bundle", "")
	if atRest.Code != http.StatusOK {
		t.Fatalf("at rest: %d %s", atRest.Code, atRest.Body.String())
	}
	before := generationOf(atRest)
	sites.drift.Store(true) // from here every reading of the site generation is one higher than the last
	moved := askAdmin(handler, token+"-fleet", http.MethodGet, "/admin/config-bundle", "")
	if moved.Code != http.StatusOK {
		t.Fatalf("a bundle assembled between writes was refused because the deployment's own records moved: %d %s", moved.Code, moved.Body.String())
	}
	// The first reading after the drift began is the one taken before the sections were read.
	if got := generationOf(moved); got != before+1 {
		t.Errorf("the bundle carries generation %d, want %d: the one taken before its first read, so that the next poll fetches what moved after it", got, before+1)
	}
}

func TestWritesAndAssembliesTakeTurnsAndNeitherHoldsTheOtherOut(t *testing.T) {
	turns := newConfigurationTurns()
	ctx := context.Background()
	// Two writes run together.
	w1 := turns.begin(ctx, administrativeWrite, time.Second)
	w2 := turns.begin(ctx, administrativeWrite, time.Second)
	if !w1.inTurn || !w2.inTurn {
		t.Fatal("two administrative writes did not run together")
	}
	// An assembly waits for both.
	started := make(chan *configurationTurn)
	go func() { started <- turns.begin(ctx, bundleAssembly, 5*time.Second) }()
	select {
	case <-started:
		t.Fatal("an assembly began while writes were running")
	case <-time.After(30 * time.Millisecond):
	}
	// A write that arrives behind the waiting assembly is not let in ahead of it.
	late := make(chan *configurationTurn)
	go func() { late <- turns.begin(ctx, administrativeWrite, 5*time.Second) }()
	select {
	case <-late:
		t.Fatal("a later write went in ahead of the assembly that was waiting")
	case <-time.After(30 * time.Millisecond):
	}
	w1.end()
	w2.end()
	// Which of the two waiters goes first is not promised; both must get their turn, one after the other.
	var assembly, lateWrite *configurationTurn
	for i := 0; i < 2; i++ {
		select {
		case assembly = <-started:
			if !assembly.inTurn || !assembly.ranBetweenWrites() {
				t.Fatal("the assembly did not get a turn between writes")
			}
			assembly.end()
		case lateWrite = <-late:
			if !lateWrite.inTurn {
				t.Fatal("the later write did not get a turn")
			}
			lateWrite.end()
		case <-time.After(2 * time.Second):
			t.Fatal("a waiter was never given its turn")
		}
	}
	w1.end() // ending twice gives nothing back twice
	if again := turns.begin(ctx, bundleAssembly, time.Second); !again.inTurn {
		t.Fatal("ending a turn twice left the turns out of count")
	}
}

func TestWorkThatCannotHaveItsTurnGoesAheadAndSaysSo(t *testing.T) {
	turns := newConfigurationTurns()
	ctx := context.Background()
	write := turns.begin(ctx, administrativeWrite, time.Second)
	assembly := turns.begin(ctx, bundleAssembly, 20*time.Millisecond) // the write does not end in time
	if assembly.inTurn || assembly.ranBetweenWrites() {
		t.Fatal("an assembly that went ahead beside a running write says it ran between writes")
	}
	assembly.end()
	write.end()

	// And the other way: an assembly in its turn learns that a write went ahead beside it.
	assembly = turns.begin(ctx, bundleAssembly, time.Second)
	impatient := turns.begin(ctx, administrativeWrite, 20*time.Millisecond)
	if impatient.inTurn {
		t.Fatal("a write was given a turn while an assembly was running")
	}
	if assembly.ranBetweenWrites() {
		t.Fatal("an assembly beside which a write went ahead still says it ran between writes")
	}
	impatient.end()
	assembly.end()
	if next := turns.begin(ctx, bundleAssembly, time.Second); !next.inTurn || !next.ranBetweenWrites() {
		t.Fatal("after both ended, the next assembly did not get a clean turn")
	}
}

// Found in review. A write gave up waiting behind an assembly and went ahead. It is still running when that
// assembly ends and the next one begins — and the next one must not conclude that no write ran beside it.
func TestAWriteThatWentAheadIsRunningUntilItEnds(t *testing.T) {
	turns := newConfigurationTurns()
	ctx := context.Background()

	first := turns.begin(ctx, bundleAssembly, time.Second)
	write := turns.begin(ctx, administrativeWrite, 20*time.Millisecond) // gives up behind the first assembly
	if write.inTurn {
		t.Fatal("the write was given a turn while an assembly ran")
	}
	if first.ranBetweenWrites() {
		t.Error("the assembly a write went ahead of says it ran between writes")
	}
	first.end()

	second := turns.begin(ctx, bundleAssembly, time.Second)
	if !second.inTurn {
		t.Fatal("the second assembly was not given its turn")
	}
	if second.ranBetweenWrites() {
		t.Fatal("an assembly that began while a write was still running says it ran between writes")
	}
	write.end()
	if second.ranBetweenWrites() {
		t.Fatal("an assembly that began beside a write says it ran between writes once the write has ended")
	}
	second.end()

	// And one that begins after the write has ended did run between writes.
	third := turns.begin(ctx, bundleAssembly, time.Second)
	if !third.ranBetweenWrites() {
		t.Fatal("an assembly that began after every write had ended does not say it ran between writes")
	}
	// Until a write goes ahead beside it, and for as long as that is true and after.
	late := turns.begin(ctx, administrativeWrite, 20*time.Millisecond)
	if third.ranBetweenWrites() {
		t.Fatal("an assembly a write went ahead of says it ran between writes")
	}
	late.end()
	late.end() // ending twice is harmless
	if third.ranBetweenWrites() {
		t.Fatal("the same assembly says it ran between writes after that write ended")
	}
	third.end()
	if got := turns.writesOutOfTurn; got != 0 {
		t.Fatalf("%d writes are counted as running after all of them ended", got)
	}
}
