package swg

import (
	"context"
	"net"
	"strings"
	"testing"
)

// The Edge dials outward for every steered device, and the machines of its own deployment publish, on their own
// addresses, ports that are for each other: the database's member and its Patroni API, the store, the log store, the
// control plane's own listeners. A firewall keeps those to the deployment's machines, and the Edge is one of them.
// Where those addresses are public the guard let a device's flow through to them, so a device reached what the
// firewall kept from everybody outside. A device's flow is carried to a machine of the deployment only on the ports
// the deployment serves to clients, 443 and 80.
func TestADevicesFlowIsNotCarriedToTheDeploymentsOwnMachines(t *testing.T) {
	SetInternalBlockEnabled(true)
	t.Cleanup(func() { SetInternalBlockEnabled(false); SetDeploymentNodeAddresses(nil) })
	if unread := SetDeploymentNodeAddresses([]string{"203.0.113.10", " 203.0.113.11 ", "2001:db8::10", "node-a.example.test", ""}); len(unread) != 1 || unread[0] != "node-a.example.test" {
		t.Fatalf("what was not read as an address: %v", unread)
	}
	for address, refused := range map[string]bool{
		"203.0.113.10:18008":  true, // Patroni's API
		"203.0.113.11:15433":  true, // a database member
		"203.0.113.10:12379":  true, // the store
		"[2001:db8::10]:9443": true,
		"203.0.113.10:443":    false, // the front door: the Console and the agents' door are opened through the Edge too
		"203.0.113.10:80":     false, // revocation lists
		"203.0.113.99:18008":  false, // somebody else's machine
		"[2001:db8::99]:5432": false,
	} {
		err := EgressControl("tcp", address, nil)
		if refused && (err == nil || !strings.Contains(err.Error(), "ssrf egress guard")) {
			t.Errorf("a flow to %s was let through: %v", address, err)
		}
		if !refused && err != nil {
			t.Errorf("a flow to %s was refused: %v", address, err)
		}
		host, port, _ := net.SplitHostPort(address)
		if err := CheckEgressDestinationPort(context.Background(), host, port); refused != (err != nil) {
			t.Errorf("the check made before another process dials %s: %v", address, err)
		}
	}
	// After the connection is made, for a dialer that has no hook before it.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	SetInternalBlockEnabled(false) // loopback stands in for a public address here
	plain := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	if c, err := GuardDialContext(plain)(context.Background(), "tcp", listener.Addr().String()); err != nil {
		t.Fatalf("the premise: the listener is reached: %v", err)
	} else {
		c.Close()
	}
	SetInternalBlockEnabled(true)
	if got := nodePortRefused(net.ParseIP("203.0.113.10"), 18008); !got {
		t.Fatal("the rule the connected-peer check applies does not refuse the port")
	}
	// Without the guard (a lab), nothing is refused.
	SetInternalBlockEnabled(false)
	if err := EgressControl("tcp", "203.0.113.10:18008", nil); err != nil {
		t.Fatalf("a lab with the guard off refused: %v", err)
	}
}
