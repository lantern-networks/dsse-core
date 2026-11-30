package enroll

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Fifteenth review of 2026-11-20, P2: what an enrolment's assignment noted — who allowed it — was kept in a table of
// the process by the device's name alone, so two requests for one name at once read each other's: the record said
// the other request's approver, and the report checked before the spend was not the one made. Each request carries
// its own, from its assignment to its record.
func TestTwoRequestsForOneNameKeepTheirOwnNotes(t *testing.T) {
	signer, caPin := newDeviceCASigner(t)
	var (
		mu       sync.Mutex
		recorded = map[string]string{} // the token each request was allowed with → what its record said
		assigned sync.WaitGroup
	)
	assigned.Add(2)
	iss := Issuer{
		Signer: signer,
		AssignContext: func(ctx context.Context, req Request) (string, string, string, bool) {
			SetRequestNote(ctx, "allowed by "+req.Eligibility.Token)
			// Both are assigned before either is recorded: the order a table by name was overwritten in.
			assigned.Done()
			done := make(chan struct{})
			go func() { assigned.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			return "acme", "", "", true
		},
		RecordWithMachineContext: func(ctx context.Context, deviceID, tenant, group, machineRef string) error {
			mu.Lock()
			defer mu.Unlock()
			recorded[RequestNote(ctx)] = deviceID
			return nil
		},
	}
	srv := httptest.NewServer(iss.Handler())
	defer srv.Close()

	var wg sync.WaitGroup
	for _, token := range []string{"first", "second"} {
		wg.Add(1)
		go func(token string) {
			defer wg.Done()
			if _, err := Run(context.Background(), srv.URL, "laptop", "acme", caPin,
				Eligibility{Mode: "token", Token: token}, http.DefaultClient); err != nil {
				t.Errorf("the enrolment allowed by %s: %v", token, err)
			}
		}(token)
	}
	wg.Wait()
	if len(recorded) != 2 || recorded["allowed by first"] != "laptop" || recorded["allowed by second"] != "laptop" {
		t.Fatalf("each request's record did not say what its own assignment noted: %v", recorded)
	}
	if RequestNote(context.Background()) != "" {
		t.Fatal("a context of no request has a note")
	}
	SetRequestNote(context.Background(), "nobody's") // a context of no request keeps nothing, and does not fail
}
