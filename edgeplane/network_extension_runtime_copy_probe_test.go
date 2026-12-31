package edgeplane

import (
	"context"
	"io"
	"testing"
)

func TestNetworkExtensionRuntimeCopyTLSInterceptionDialerProbeOnlyDropsUnmatchedWithoutRawForward(t *testing.T) {
	base := &recordingNetworkExtensionRuntimeCopyTCPDialer{}
	dialer := NetworkExtensionRuntimeCopyTLSInterceptionDialer{
		Base:                   base,
		Intercepter:            NewNetworkExtensionLabTLSInterceptionMatchOnly([]string{"*"}),
		ProbeOnlyDropUnmatched: true,
	}
	conn, err := dialer.OpenTCPConnection(context.Background(), NetworkExtensionRuntimeCopyTCPRoute{
		Host: "accounts.google.com",
		Port: 5228,
	})
	if err != nil {
		t.Fatalf("OpenTCPConnection returned error: %v", err)
	}
	defer conn.Close()
	if len(base.routes) != 0 {
		t.Fatalf("base dialer routes = %#v, want no raw forward in probe-only drop mode", base.routes)
	}
}

// recordingNetworkExtensionRuntimeCopyTCPDialer is the edgeplane-local copy of the
// cmd/edge test helper (test helpers are duplicated across the package boundary
// rather than exported).
type recordingNetworkExtensionRuntimeCopyTCPDialer struct {
	routes []NetworkExtensionRuntimeCopyTCPRoute
	conn   io.ReadWriteCloser
	err    error
}

func (dialer *recordingNetworkExtensionRuntimeCopyTCPDialer) OpenTCPConnection(ctx context.Context, route NetworkExtensionRuntimeCopyTCPRoute) (io.ReadWriteCloser, error) {
	dialer.routes = append(dialer.routes, route)
	if dialer.err != nil {
		return nil, dialer.err
	}
	return dialer.conn, nil
}
