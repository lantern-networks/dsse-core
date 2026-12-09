package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sync/atomic"
	"testing"
	"time"
)

var errDoorSaysExpired = errors.New(`Post "https://agents.region-b.example:443/steer/dns-query": remote error: tls: expired certificate`)

func TestOnlyTheDoorSayingExpiredWakesTheRenewalCheck(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"expired certificate alert", errDoorSaysExpired, true},
		{"bad certificate alert", errors.New("remote error: tls: bad certificate"), false},
		{"unreachable", errors.New("dial tcp 192.0.2.1:443: connectex: timeout"), false},
		{"our own check of the door's certificate", errors.New("x509: certificate has expired or is not yet valid"), false},
		{"nil", nil, false},
	} {
		tr := newExpiredRefusalTrigger()
		if got := tr.note(c.err); got != c.want {
			t.Errorf("%s: woke=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestExpiredRefusalsWakeTheCheckAtMostOnceAMinute(t *testing.T) {
	now := time.Date(2027, 2, 19, 8, 51, 25, 0, time.UTC)
	tr := newExpiredRefusalTrigger()
	tr.now = func() time.Time { return now }
	if !tr.note(errDoorSaysExpired) {
		t.Fatal("the first expired refusal did not wake the check")
	}
	for i := 0; i < 80; i++ { // the lab's 81 refusals, most within the same second
		now = now.Add(500 * time.Millisecond)
		if now.Sub(time.Date(2027, 2, 19, 8, 51, 25, 0, time.UTC)) < time.Minute && tr.note(errDoorSaysExpired) {
			t.Fatalf("refusal %d woke the check again %s after the first", i+2, now.Sub(time.Date(2027, 2, 19, 8, 51, 25, 0, time.UTC)))
		}
	}
	now = time.Date(2027, 2, 19, 8, 52, 25, 0, time.UTC)
	if !tr.note(errDoorSaysExpired) {
		t.Fatal("a refusal a minute later did not wake the check")
	}
	if n := len(tr.wake); n != 1 {
		t.Fatalf("%d wakes pending, want them coalesced into 1", n)
	}
}

// The measured case end to end: the door refuses a DNS query with "expired certificate", and the renewal loop —
// whose next scheduled check is hours away — runs a check at once.
func TestADoorRefusingAnExpiredCertificateRunsTheRenewalCheckNow(t *testing.T) {
	saved := expiredRefusals
	expiredRefusals = newExpiredRefusalTrigger()
	defer func() { expiredRefusals = saved }()

	declarations := make(chan struct{}, 1)
	checks := make(chan struct{}, 4)
	var ran atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runCertificateRenewalLoop(ctx, 6*time.Hour, mergeWakes(declarations, expiredRefusals.wake), func() time.Duration {
		ran.Add(1)
		checks <- struct{}{}
		return 6 * time.Hour
	})

	b := newDoorRefusalBackoff("dns_proxy")
	b.refused(errDoorSaysExpired)
	select {
	case <-checks:
	case <-time.After(5 * time.Second):
		t.Fatal("an expired-certificate refusal did not bring the renewal check forward")
	}

	// A refusal for another reason does not.
	b.refused(errors.New("remote error: tls: bad certificate"))
	select {
	case <-checks:
		t.Fatal("a bad-certificate refusal ran the renewal check")
	case <-time.After(200 * time.Millisecond):
	}

	// The operator's declaration still wakes it through the merged channel.
	declarations <- struct{}{}
	select {
	case <-checks:
	case <-time.After(5 * time.Second):
		t.Fatal("the renew-before declaration no longer wakes the check")
	}
	if n := ran.Load(); n != 2 {
		t.Fatalf("%d checks ran, want 2", n)
	}
}

// The service wires it: main hands the trigger's wake channel to the renewal scheduler, and the scheduler listens
// to every notification it is given, not only the first.
func TestTheServiceHandsTheExpiredRefusalWakeToTheRenewalScheduler(t *testing.T) {
	main, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`startCertificateRenewal\([^\n]*expiredRefusals\.wake\)`)
	if !call.Match(main) {
		t.Fatal("main_windows.go does not pass expiredRefusals.wake to startCertificateRenewal")
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "certificate_renewal.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "startCertificateRenewal" {
			return true
		}
		ast.Inspect(fn.Body, func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "mergeWakes" && c.Ellipsis.IsValid() {
					found = true
				}
			}
			return true
		})
		return false
	})
	if !found {
		t.Fatal("startCertificateRenewal does not merge all of its notifications (mergeWakes(notifications...))")
	}
}
