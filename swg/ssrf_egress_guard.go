package swg

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

// ssrf_egress_guard.go closes the SWG forward-proxy SSRF gap: the decrypt-and-forward egress path dials a
// caller-controlled destination (the SWG target-URL request header) directly when no connector fronts
// the host. Without a guard, an operator/endpoint could pivot the Edge into internal infrastructure — most
// dangerously the cloud metadata service (169.254.169.254) — or RFC1918 / loopback. The SWG is a forward proxy
// to the public internet by design, so the guard ONLY blocks internal/link-local/loopback/metadata egress;
// public destinations are unaffected, and internal apps are reached via the connector route (not this base
// dialer). Internal apps that legitimately need direct egress should be published behind a connector instead.

// internalBlockEnabled gates the guard. Set at startup from !devMode: OFF in lab (so loopback test
// upstreams keep working), ON in production. A process-level toggle avoids threading a flag through the egress
// dialer wiring (connectorEgressDialContext is shared by several call sites).
var internalBlockEnabled atomic.Bool

// SetInternalBlockEnabled toggles the guard: ON in production, OFF in lab (so loopback test upstreams work).
func SetInternalBlockEnabled(b bool) { internalBlockEnabled.Store(b) }

// EgressControl is a net.Dialer.Control hook. It runs AFTER DNS resolution and BEFORE connect with the
// ACTUAL resolved address, so it also mitigates DNS rebinding (a hostname that resolves public on the policy
// check but internal at dial time is still blocked here). No-op when the guard is disabled.
func EgressControl(_, address string, _ syscall.RawConn) error {
	if !internalBlockEnabled.Load() {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("ssrf egress guard: malformed dial address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("ssrf egress guard: dial address %q did not resolve to an IP", host)
	}
	if IsBlockedEgressIP(ip) {
		return fmt.Errorf("ssrf egress guard: egress to internal/link-local/loopback/metadata address %s is blocked", ip)
	}
	if number, _ := strconv.Atoi(port); nodePortRefused(ip, number) {
		return errNodePortRefused(ip, number)
	}
	return nil
}

// deploymentNodes is the addresses of this deployment's own machines, as written (net.IP.String).
var deploymentNodes atomic.Pointer[map[string]bool]

// SetDeploymentNodeAddresses tells the guard the addresses of this deployment's own machines, and returns what it
// was given that is not an address.
//
// ★★★ THE EDGE IS ONE OF THE MACHINES THE FIREWALL LETS THROUGH (2026-12-30). The machines of a deployment publish
// ports for each other on their own addresses — the database's member and its Patroni API, the store, the log
// store, the control plane's own listeners — and a firewall keeps those to the deployment's machines. The Edge
// dials outward for every steered device from one of those machines. Where the addresses are private the guard
// above already refuses them; where they are public it did not, so a device's flow reached what the firewall kept
// from everybody outside, Patroni's API among it, which asks for no credential. A device's flow is carried to a
// machine of its own deployment only on the ports the deployment serves to clients: 443 (the doors and the
// Console, which an administrator on a steered device opens through the Edge) and 80 (revocation lists).
func SetDeploymentNodeAddresses(addresses []string) (unread []string) {
	nodes := map[string]bool{}
	for _, a := range addresses {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		ip := net.ParseIP(a)
		if ip == nil {
			unread = append(unread, a)
			continue
		}
		nodes[ip.String()] = true
	}
	deploymentNodes.Store(&nodes)
	return unread
}

// nodePortRefused reports whether ip is a machine of this deployment and port is not one it serves to clients.
func nodePortRefused(ip net.IP, port int) bool {
	nodes := deploymentNodes.Load()
	if nodes == nil || ip == nil || !(*nodes)[ip.String()] {
		return false
	}
	return port != 443 && port != 80
}

func errNodePortRefused(ip net.IP, port int) error {
	return fmt.Errorf("ssrf egress guard: %s is a machine of this deployment, and a device's flow is carried to it on "+
		"ports 443 and 80 only: port %d is blocked", ip, port)
}

// GuardDialContext composes the egress guard onto an ARBITRARY DialContext. The Control-hook form
// (EgressControl) only protects dialers explicitly constructed with it, and the production egress paths were
// passing plain dialers — leaving the guard as dead code on the very path it was written for. This wrapper is
// installed unconditionally at the chokepoint (connectorEgressDialContext), so a future base dialer without
// the Control hook is still covered. It enforces AFTER connect (the only point where an opaque dial func
// exposes the resolved peer address, so DNS rebinding is still caught): the connection is closed before any
// bytes are sent, so no request reaches the internal target — only TCP reachability is observable. Prefer
// Control on the dialer where possible; this is defense-in-depth, not a replacement. Same process-level gate
// as EgressControl: no-op in lab.
func GuardDialContext(base func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := base(ctx, network, addr)
		if err != nil || !internalBlockEnabled.Load() {
			return conn, err
		}
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok && IsBlockedEgressIP(tcp.IP) {
			conn.Close()
			return nil, fmt.Errorf("ssrf egress guard: egress to internal/link-local/loopback/metadata address %s is blocked", tcp.IP)
		} else if ok && nodePortRefused(tcp.IP, tcp.Port) {
			conn.Close()
			return nil, errNodePortRefused(tcp.IP, tcp.Port)
		}
		return conn, nil
	}
}

// CheckEgressDestination enforces the same internal/link-local/loopback/metadata block as EgressControl on egress
// paths where THIS process does not perform the dial — the browser-faithful egress broker re-originates in another
// process, so neither the Control hook nor the post-connect check can see the peer, and without this the decrypt-all
// egress path would carry no SSRF guard at all. Same process-level gate: no-op in lab.
//
// It is weaker than EgressControl by construction and must not be described as equivalent: the resolution performed
// here is not the one the broker will connect with, so a DNS-rebinding window remains open between this check and
// the broker's own dial. Closing it requires the guard inside the broker.
func CheckEgressDestination(ctx context.Context, host string) error {
	if !internalBlockEnabled.Load() {
		return nil
	}
	_, err := VetEgressDestination(ctx, host)
	return err
}

// CheckEgressDestinationPort is CheckEgressDestination for a caller that knows the port the other process will
// connect to: it also refuses a machine of this deployment on a port that is not served to clients
// (SetDeploymentNodeAddresses). port is a number, or "" for one that is not known.
func CheckEgressDestinationPort(ctx context.Context, host, port string) error {
	if !internalBlockEnabled.Load() {
		return nil
	}
	ips, err := VetEgressDestination(ctx, host)
	if err != nil {
		return err
	}
	number, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if nodePortRefused(ip, number) {
			return errNodePortRefused(ip, number)
		}
	}
	return nil
}

// LookupIPAddr resolves a destination name for the guard. Production uses the system resolver; a test
// replaces it to stand in for a resolver whose answers change between two lookups.
var LookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// VetEgressDestination resolves host — or parses it, when it is an address literal — and returns the
// addresses the caller may dial. With the guard enabled every address must be public, or the whole
// destination is refused.
//
// ★★★ THE CALLER DIALS THESE ADDRESSES, NOT THE NAME (2026-11-07, security review S2). The steer dialer used
// to call CheckEgressDestination and then hand the NAME to net.Dialer, which resolved it a second time. Two
// lookups are two answers: a resolver the device's user controls can answer a public address to the check
// and 169.254.169.254 — or the docker network's etcd — to the dial, and the guard has looked at a different
// address than the one the socket connected to. Returning the vetted addresses makes the check and the
// connection one event; the Control hook and GuardDialContext stay on the socket as the second line.
func VetEgressDestination(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("ssrf egress guard: empty destination host")
	}
	enabled := internalBlockEnabled.Load()
	if ip := net.ParseIP(host); ip != nil {
		if enabled && IsBlockedEgressIP(ip) {
			return nil, fmt.Errorf("ssrf egress guard: egress to internal/link-local/loopback/metadata address %s is blocked", ip)
		}
		return []net.IP{ip}, nil
	}
	addrs, err := LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("ssrf egress guard: resolve %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("ssrf egress guard: %q resolved to no addresses", host)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if enabled && IsBlockedEgressIP(a.IP) {
			return nil, fmt.Errorf("ssrf egress guard: %s resolves to internal/link-local/loopback/metadata address %s — blocked", host, a.IP)
		}
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// cgnRange is RFC6598 100.64.0.0/10 (carrier-grade NAT shared address space). Go's IsPrivate does not cover
// it, but on a cloud Edge it is internal fabric address space (e.g. AWS internal load balancers), not public
// internet — an SSRF pivot target like RFC1918.
var cgnRange = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// azureHostAddress is 168.63.129.16, the address a virtual machine on Azure reaches its host's own services at
// (DNS, health probes, the VM agent's wire server). It is a public address, so none of the ranges below hold it,
// and like 169.254.169.254 it answers only from inside the machine: a destination for the Edge itself, never
// for a device's flow.
var azureHostAddress = net.IPv4(168, 63, 129, 16)

// IsBlockedEgressIP reports whether ip is an internal target the SWG forward proxy must not reach: loopback,
// link-local (incl. 169.254.169.254 cloud metadata and fe80::/10), private (RFC1918 + ULA fc00::/7),
// carrier-grade NAT (RFC6598), Azure's host address, or the unspecified address. Public unicast is allowed (the
// forward proxy's purpose).
func IsBlockedEgressIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		azureHostAddress.Equal(ip) ||
		ip.IsLinkLocalUnicast() || // 169.254.0.0/16 (incl. metadata) + fe80::/10
		ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || // 10/8, 172.16/12, 192.168/16, fc00::/7
		cgnRange.Contains(ip) || // 100.64.0.0/10 (RFC6598)
		ip.IsUnspecified()
}
