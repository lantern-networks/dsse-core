package agentrollout

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var retryNow = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

// Two control planes over one shared store: what one records, the other answers.
func TestARetryRecordedOnOneControlPlaneIsAnsweredByTheOther(t *testing.T) {
	shared := &countSharedAuthority{}
	a, b := NewRetryStore(), NewRetryStore()
	for _, s := range []*RetryStore{a, b} {
		if err := s.LoadFromPersister(shared); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Request(context.Background(), "acme", "laptop-1", "0.5.4", "windows/amd64", retryNow); err != nil {
		t.Fatal(err)
	}
	r, ok := b.For("acme", "laptop-1")
	if !ok || r.Version != "0.5.4" || r.RequestedAt != "2026-12-08T10:00:00Z" {
		t.Fatalf("the other control plane did not answer the retry: %+v %v", r, ok)
	}
	// A newer request for the same device replaces the older one.
	if _, err := b.Request(context.Background(), "acme", "laptop-1", "0.5.5", "windows/amd64", retryNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, _ := a.For("acme", "laptop-1"); r.Version != "0.5.5" {
		t.Fatalf("the newer request did not replace the older: %+v", r)
	}
	if _, ok := a.For("globex", "laptop-1"); ok {
		t.Fatal("a retry answered for another organization's device of the same name")
	}
}

// A file-backed store keeps the request across a restart, and writes it before it answers.
func TestARetryIsKeptBeforeItIsAcknowledged(t *testing.T) {
	blob := &rolloutSnapshotBlob{}
	s := NewRetryStore()
	if err := s.LoadFromPersister(blob); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request(context.Background(), "acme", "laptop-1", "0.5.4", "windows/amd64", retryNow); err != nil {
		t.Fatal(err)
	}
	if blob.saves != 1 {
		t.Fatalf("the request was acknowledged with %d writes", blob.saves)
	}
	again := NewRetryStore()
	if err := again.LoadFromPersister(blob); err != nil {
		t.Fatal(err)
	}
	if r, ok := again.For("acme", "laptop-1"); !ok || r.Version != "0.5.4" {
		t.Fatal("the request did not survive a restart")
	}
}

// ★ AN UNREADABLE STORE REFUSES, IT DOES NOT ACKNOWLEDGE INTO MEMORY. Not a halt — the control plane starts —
// but a request answered 200 and lost would leave an administrator waiting on nothing.
func TestAnUnreadableRetryStoreRefusesRequests(t *testing.T) {
	blob := &rolloutSnapshotBlob{data: []byte(`{"acme":{"laptop-1":{"version":"0.5.4"}}}`)}
	s := NewRetryStore()
	if err := s.LoadFromPersister(blob); err == nil {
		t.Fatal("a stored request with no time was read")
	}
	if _, err := s.Request(context.Background(), "acme", "laptop-1", "0.5.4", "windows/amd64", retryNow); !errors.Is(err, ErrPersistence) {
		t.Fatalf("a request to an unreadable store was not refused: %v", err)
	}
	if blob.saves != 0 {
		t.Fatal("an unreadable store was overwritten")
	}
	shared := &countSharedAuthority{raw: []byte(`{"acme":{"laptop-1":{"version":"0.5.4","requested_at":"x"}}}`)}
	t2 := NewRetryStore()
	_ = t2.LoadFromPersister(shared)
	if _, err := t2.Request(context.Background(), "acme", "laptop-1", "0.5.4", "windows/amd64", retryNow); !errors.Is(err, ErrPersistence) {
		t.Fatalf("a request to an unreadable shared store was not refused: %v", err)
	}
}

func TestStoredRetriesAreReadStrictly(t *testing.T) {
	for name, raw := range map[string]string{
		"unknown field": `{"acme":{"laptop-1":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z","all":true}}}`,
		"no version":    `{"acme":{"laptop-1":{"version":"","requested_at":"2026-12-08T10:00:00Z"}}}`,
		"bad time":      `{"acme":{"laptop-1":{"version":"0.5.4","requested_at":"soon"}}}`,
		"no device":     `{"acme":{" ":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z"}}}`,
		"padded tenant": `{" acme":{"laptop-1":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z"}}}`,
		"bad target":    `{"acme":{"laptop-1":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z","target":"windows"}}}`,
		"trailing":      `{} {}`,
	} {
		if _, err := DecodeRetries([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if set, err := DecodeRetries([]byte(`{}`)); err != nil || len(set) != 0 {
		t.Fatalf("an empty set was not read: %v", err)
	}
	// A request stored before targets were kept is still read; it is the server that declines to serve it.
	set, err := DecodeRetries([]byte(`{"acme":{"laptop-1":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z"}}}`))
	if err != nil || set["acme"]["laptop-1"].Target != "" {
		t.Fatalf("a request stored without a target was not read as one: %+v %v", set, err)
	}
}

// ★ THE TARGET IS STORED WITH THE REQUEST AND IS NOT PART OF WHAT A PLAN CARRIES (2026-12-19). A device decodes its
// plan strictly: a field it does not know refuses the whole plan, a freeze included.
func TestARetryKeepsItsTargetAndAPlanDoesNotCarryIt(t *testing.T) {
	s := NewRetryStore()
	if _, err := s.Request(context.Background(), "acme", "laptop-1", "0.5.4", "", retryNow); err == nil {
		t.Fatal("a request with no target was stored")
	}
	if _, err := s.Request(context.Background(), "acme", "laptop-1", "0.5.4", "darwin/arm64", retryNow); err != nil {
		t.Fatal(err)
	}
	r, ok := s.For("acme", "laptop-1")
	if !ok || r.Target != "darwin/arm64" {
		t.Fatalf("the target was not kept with the request: %+v", r)
	}
	plan := r.Plan()
	if plan.Version != "0.5.4" || plan.RequestedAt != "2026-12-08T10:00:00Z" {
		t.Fatalf("the plan's request is not the stored one: %+v", plan)
	}
}

// The retries live beside the halt, under their own name — never in the halt's own file.
func TestRetriesLiveBesideTheHaltNotInIt(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"memory":                           "",
		"postgres":                         "postgres",
		"postgres+import:/cp/rollout.json": "postgres",
		"/var/dsse/agent_rollout.json":     "/var/dsse/agent_update_retries.json",
	} {
		if got := RetryStoreValue(in); got != want {
			t.Errorf("RetryStoreValue(%q) = %q, want %q", in, got, want)
		}
	}
	if strings.Contains(RetryStoreValue("/var/dsse/agent_rollout.json"), "agent_rollout") {
		t.Fatal("the retries would be written into the halt's file")
	}
}

// An organization's requests name its devices: counted with it, and erased with it, and nobody else's touched.
func TestAnOrganizationsRetriesAreCountedAndErasedWithIt(t *testing.T) {
	shared := &countSharedAuthority{}
	s := NewRetryStore()
	if err := s.LoadFromPersister(shared); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"laptop-1", "laptop-2"} {
		if _, err := s.Request(context.Background(), "acme", d, "0.5.4", "windows/amd64", retryNow); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Request(context.Background(), "globex", "pc-1", "0.5.4", "windows/amd64", retryNow); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountForTenantChecked("acme"); err != nil || n != 2 {
		t.Fatalf("acme's requests counted %d (%v), want 2", n, err)
	}
	if n, err := s.RemoveTenantContext(context.Background(), "acme"); err != nil || n != 2 {
		t.Fatalf("erasing acme removed %d (%v), want 2", n, err)
	}
	if n, _ := s.CountForTenantChecked("acme"); n != 0 {
		t.Fatalf("acme still has %d request(s) after its erasure", n)
	}
	if _, ok := s.For("globex", "pc-1"); !ok {
		t.Fatal("erasing one organization removed another's request")
	}
	// Unknown is not zero: an erasure must not report complete over a store it cannot read.
	shared.loadFail = true
	if _, err := s.CountForTenantChecked("acme"); err == nil {
		t.Fatal("an unreadable store was counted as empty")
	}
}

// A request older than RetryKeepFor is dropped at the next write, so the set every Edge reads stays bounded by
// what devices may still read (fourteenth review, R14-4).
func TestAnOldRetryIsDroppedAtTheNextRequest(t *testing.T) {
	s := NewRetryStore()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.Request(context.Background(), "acme", "old-1", "0.5.4", "windows/amd64", start); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request(context.Background(), "globex", "recent-1", "0.5.4", "windows/amd64", start.Add(RetryKeepFor)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.For("acme", "old-1"); !ok {
		t.Fatal("a request exactly RetryKeepFor old was dropped")
	}
	if _, err := s.Request(context.Background(), "globex", "recent-2", "0.5.4", "windows/amd64", start.Add(RetryKeepFor+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.For("acme", "old-1"); ok {
		t.Fatal("a request older than RetryKeepFor was kept")
	}
	set, _ := s.SnapshotChecked()
	if _, left := set["acme"]; left {
		t.Fatalf("an organization with no request left is still in the set: %v", set)
	}
	if _, ok := s.For("globex", "recent-1"); !ok {
		t.Fatal("a recent request was dropped")
	}
}
