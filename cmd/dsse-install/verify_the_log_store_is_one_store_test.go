package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTheLogStoreCheckReadsTheReplicatedTableItself(t *testing.T) {
	savedWait, savedPoll := logStoreSettleWait, logStoreSettlePoll
	logStoreSettleWait, logStoreSettlePoll = 0, 0
	t.Cleanup(func() { logStoreSettleWait, logStoreSettlePoll = savedWait, savedPoll })
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"),
		[]byte("DSSE_LOG_STORE_MEMBERS='1=a.example,2=b.example,3=c.example'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, body string
		ok         bool
		says       string
	}{
		{"every member active", `{"replication":{"mode":"replicated","replicas":[{"table":"events","active_replicas":3,"total_replicas":3},{"table":"events_rollup_5m","active_replicas":3,"total_replicas":3}]}}`, true, "events 3/3"},
		{"a member away", `{"replication":{"mode":"replicated","replicas":[{"table":"events","active_replicas":2,"total_replicas":3}]}}`, false, "2 of 3"},
		{"a member never joined", `{"replication":{"mode":"replicated","replicas":[{"table":"events","active_replicas":2,"total_replicas":2}]}}`, false, "declares 3"},
		{"no majority", `{"replication":{"mode":"replicated","replicas":[{"table":"events","read_only":true,"active_replicas":1,"total_replicas":3}]}}`, false, "read-only"},
		{"still local", `{"replication":{"mode":"local","waiting":"keeper_unavailable"}}`, false, "waiting for keeper_unavailable"},
		{"still moving", `{"replication":{"mode":"replicated","moving":true}}`, false, "still being copied"},
		{"an older release", `{"status":"ok"}`, false, "keeps each machine's records apart"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			got := verifyLogStoreIsOneStore(srv.Client(), dir, srv.URL, "token")
			if len(got) != 1 || got[0].ok != c.ok || got[0].skipped || !strings.Contains(got[0].note, c.says) {
				t.Fatalf("got %+v, want ok=%v saying %q", got, c.ok, c.says)
			}
		})
	}
}

// The machine started last joins a moment after the install order's closing check begins: the check waits for
// that, bounded, rather than failing a deployment seconds from settled.
func TestTheLogStoreCheckWaitsForTheLastMachineToJoin(t *testing.T) {
	savedWait, savedPoll := logStoreSettleWait, logStoreSettlePoll
	logStoreSettleWait, logStoreSettlePoll = 5*time.Second, 10*time.Millisecond
	t.Cleanup(func() { logStoreSettleWait, logStoreSettlePoll = savedWait, savedPoll })
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte("DSSE_LOG_STORE_MEMBERS='1=a,2=b,3=c'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		total := 1
		if asked >= 3 {
			total = 3
		}
		_, _ = w.Write([]byte(fmt.Sprintf(`{"replication":{"mode":"replicated","replicas":[{"table":"events","active_replicas":%d,"total_replicas":%d}]}}`, total, total)))
	}))
	defer srv.Close()
	got := verifyLogStoreIsOneStore(srv.Client(), dir, srv.URL, "token")
	if len(got) != 1 || !got[0].ok || asked < 3 {
		t.Fatalf("got %+v after %d answers, want a pass once the third replica appeared", got, asked)
	}
}
