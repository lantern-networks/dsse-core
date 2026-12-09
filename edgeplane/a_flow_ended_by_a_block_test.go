package edgeplane

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// forwardedWhileWaiting builds the request the interception engine forwards for a decrypted request, makes it
// wait (as it waits on its audit record), runs during() in that wait, and then sends it upstream as the egress
// handler does. It answers how many requests the upstream received and what the sender got.
func forwardedWhileWaiting(t *testing.T, ended chan struct{}, during func(cancelRequest context.CancelFunc)) (int32, string, error) {
	t.Helper()
	var reached atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = io.WriteString(w, "carried out")
	}))
	t.Cleanup(upstream.Close)

	requestCtx, cancelRequest := context.WithCancel(context.Background())
	t.Cleanup(cancelRequest)
	decrypted := httptest.NewRequest(http.MethodPost, "https://app.example/transfer", nil).WithContext(requestCtx)
	route := NetworkExtensionRuntimeCopyTCPRoute{Host: "app.example", Port: 443, TenantID: "tenant_a"}
	if ended != nil {
		// As OpenTCPConnection does, from the context the flow was opened under.
		route.Ended = FlowEndedFromContext(WithFlowEnded(context.Background(), ended))
	}
	forward, err := BuildNetworkExtensionLabTLSForwardRequest(decrypted, route)
	if err != nil {
		t.Fatal(err)
	}
	if FlowTenantFromContext(forward.Context()) != "tenant_a" {
		t.Fatal("the forwarded request lost the values it carries")
	}

	during(cancelRequest) // the wait: the audit record is being saved

	if cause := forward.Context().Err(); cause != nil { // the egress handler's last check before sending
		return reached.Load(), "", cause
	}
	out, err := http.NewRequestWithContext(forward.Context(), http.MethodPost, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := upstream.Client().Do(out)
	if err != nil {
		return reached.Load(), "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return reached.Load(), string(body), err
}

// An administrator blocks the device while a decrypted request waits: the request does not reach its destination.
func TestARequestWaitingWhenTheDeviceIsBlockedIsNotSentUpstream(t *testing.T) {
	ended := make(chan struct{})
	reached, _, err := forwardedWhileWaiting(t, ended, func(context.CancelFunc) { close(ended) })
	if err == nil || reached != 0 {
		t.Fatalf("the destination received %d request(s) after the block (err=%v): it carried out what a blocked device asked", reached, err)
	}
}

// The control, and the reason the request's own cancellation is cut off: a device that finished sending and
// waits for its reply cancels the request's context, and the reply is still fetched.
func TestADeviceThatFinishedSendingStillHasItsRequestCarriedOut(t *testing.T) {
	for name, ended := range map[string]chan struct{}{"on a steered flow": make(chan struct{}), "with no flow end to carry": nil} {
		reached, body, err := forwardedWhileWaiting(t, ended, func(cancelRequest context.CancelFunc) { cancelRequest() })
		if err != nil || reached != 1 || body != "carried out" {
			t.Fatalf("%s: reached=%d body=%q err=%v — a half-close cancelled the request the device is waiting on", name, reached, body, err)
		}
	}
}

// A send already under way is stopped by the block too.
func TestABlockStopsARequestThatIsAlreadyOnItsWay(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	t.Cleanup(func() { close(release); upstream.Close() })
	ended := make(chan struct{})
	ctx := cutOffFromTheRequestButNotFromABlock(context.Background(), ended)
	out, _ := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL, nil)
	failed := make(chan error, 1)
	go func() { _, err := upstream.Client().Do(out); failed <- err }()
	time.Sleep(100 * time.Millisecond)
	close(ended)
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("the request completed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a request under way went on after the block")
	}
}

// The end travels from the context a flow is opened under onto the route the engine serves.
func TestTheFlowsEndIsTakenFromTheContextItIsOpenedUnder(t *testing.T) {
	ended := make(chan struct{})
	if FlowEndedFromContext(WithFlowEnded(context.Background(), ended)) != (<-chan struct{})(ended) {
		t.Fatal("the channel is not carried")
	}
	if FlowEndedFromContext(context.Background()) != nil {
		t.Fatal("a context that carries none answers one")
	}
}
