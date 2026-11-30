package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/deploymentcrl"
	"github.com/lantern-networks/dsse-core/inspectioncrl"
)

type clientHostProbe struct {
	Name                string
	Resolved            []string
	Connected           string
	CertificateSHA256   string
	CertificateDNSNames []string
	OK                  bool
	Error               string
}

type clientHostResolver func(context.Context, string) ([]net.IPAddr, error)
type clientHostDialer func(context.Context, string, string) (net.Conn, error)

// Dial by the actual hostname, not an IP override. Check the OS resolver,
// the connected address, and the certificate presented with that name as SNI.
// A TLS success is not a claim about which application owns the response.
func probeClientHost(ctx context.Context, entry clientHostEntry, roots *x509.CertPool, resolve clientHostResolver, dial clientHostDialer) clientHostProbe {
	result := clientHostProbe{Name: entry.Name}
	fail := func(err error) clientHostProbe { result.Error = err.Error(); return result }
	addresses, err := resolve(ctx, entry.Name)
	if err != nil {
		return fail(fmt.Errorf("name resolution: %w", err))
	}
	if len(addresses) == 0 {
		return fail(fmt.Errorf("name resolved to no addresses"))
	}
	for _, addr := range addresses {
		result.Resolved = append(result.Resolved, addr.IP.String())
		if !addr.IP.Equal(entry.IP) {
			return fail(fmt.Errorf("name resolves outside the declared regional entry: %s", addr.IP))
		}
	}
	raw, err := dial(ctx, "tcp", net.JoinHostPort(entry.Name, "443"))
	if err != nil {
		return fail(fmt.Errorf("connect by hostname: %w", err))
	}
	defer raw.Close()
	connected, _, err := net.SplitHostPort(raw.RemoteAddr().String())
	if err != nil || !entry.IP.Equal(net.ParseIP(connected)) {
		return fail(fmt.Errorf("connected peer differs from the declared entry: %s", raw.RemoteAddr()))
	}
	result.Connected = raw.RemoteAddr().String()
	conn := tls.Client(raw, &tls.Config{ServerName: entry.Name, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		return fail(fmt.Errorf("verified TLS/SNI: %w", err))
	}
	peer := conn.ConnectionState().PeerCertificates[0]
	sum := sha256.Sum256(peer.Raw)
	result.CertificateSHA256 = hex.EncodeToString(sum[:])
	result.CertificateDNSNames = peer.DNSNames
	result.OK = true
	return result
}

// probeClientRevocationListHost checks the name the deployment's certificates carry for their revocation lists the
// way a device uses it: over plain HTTP on the port the plan publishes them on, by fetching the root's list and
// checking that the deployment's root signed it and that it has not lapsed.
//
// Handed to the probe for the TLS doors, this name was asked for a certificate on port 443 — where a deployment
// that publishes its lists as the shipped plans do answers nothing — so a correct deployment failed the check;
// and where something did answer on 443, the check said nothing about whether a list can be fetched.
func probeClientRevocationListHost(ctx context.Context, entry clientHostEntry, origin string, anchors []*x509.Certificate, resolve clientHostResolver, dial clientHostDialer, now time.Time) clientHostProbe {
	result := clientHostProbe{Name: entry.Name}
	fail := func(err error) clientHostProbe { result.Error = err.Error(); return result }
	addresses, err := resolve(ctx, entry.Name)
	if err != nil {
		return fail(fmt.Errorf("name resolution: %w", err))
	}
	if len(addresses) == 0 {
		return fail(fmt.Errorf("name resolved to no addresses"))
	}
	for _, addr := range addresses {
		result.Resolved = append(result.Resolved, addr.IP.String())
		if !addr.IP.Equal(entry.IP) {
			return fail(fmt.Errorf("name resolves outside the declared entry: %s", addr.IP))
		}
	}
	if len(anchors) == 0 {
		return fail(fmt.Errorf("the revocation list cannot be checked without the deployment's root: give it with -ca"))
	}
	var lastErr error
	for _, root := range anchors {
		if !root.IsCA {
			continue
		}
		points, perr := deploymentcrl.DistributionPoints([]string{origin}, root, root)
		if perr != nil || len(points) != 1 {
			lastErr = fmt.Errorf("the plan's revocation list origin %q is not usable: %v", origin, perr)
			continue
		}
		connected := ""
		client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				raw, derr := dial(ctx, network, addr)
				if derr != nil {
					return nil, derr
				}
				peer, _, serr := net.SplitHostPort(raw.RemoteAddr().String())
				if serr != nil || !entry.IP.Equal(net.ParseIP(peer)) {
					raw.Close()
					return nil, fmt.Errorf("connected peer differs from the declared entry: %s", raw.RemoteAddr())
				}
				connected = raw.RemoteAddr().String()
				return raw, nil
			}}}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, points[0], nil)
		if rerr != nil {
			lastErr = rerr
			continue
		}
		resp, gerr := client.Do(req)
		if gerr != nil {
			lastErr = fmt.Errorf("fetch the revocation list: %w", gerr)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		result.Connected = connected
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("fetch the revocation list: HTTP %d from %s", resp.StatusCode, points[0])
			continue
		}
		// The same rule the product's own revocation check applies to a list: the signature, the window it is
		// valid in — a list dated ahead of this machine's clock is refused, as a device refuses it — and its
		// shape. A check here that passed what a device refuses would send a deployment out to fail there.
		if _, verr := inspectioncrl.ParseAndValidate(body, root, now); verr != nil {
			lastErr = fmt.Errorf("the revocation list at %s is not one a device accepts: %w", points[0], verr)
			continue
		}
		result.OK = true
		return result
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no certificate authority among those given with -ca")
	}
	return fail(lastErr)
}

// probeClientNameForEveryRoleItHas checks a name for each thing the plan uses it for: as a door, its certificate
// on 443; as the name the revocation lists are read from, the list over the plan's origin; as both, both.
//
// A name used for both was checked for the list alone, so a wrong certificate on its door went unseen until a
// device reached it.
func probeClientNameForEveryRoleItHas(ctx context.Context, entry clientHostEntry, isDoor bool, listOrigin string, roots *x509.CertPool,
	anchors []*x509.Certificate, resolve clientHostResolver, dial clientHostDialer, now time.Time) clientHostProbe {
	if listOrigin == "" {
		return probeClientHost(ctx, entry, roots, resolve, dial)
	}
	list := probeClientRevocationListHost(ctx, entry, listOrigin, anchors, resolve, dial, now)
	if !isDoor {
		return list
	}
	door := probeClientHost(ctx, entry, roots, resolve, dial)
	if !door.OK {
		door.Error = "as a door on 443: " + door.Error
		if !list.OK {
			door.Error += "; as the name the revocation lists are read from: " + list.Error
		}
		return door
	}
	if !list.OK {
		door.OK = false
		door.Error = "as the name the revocation lists are read from: " + list.Error
	}
	return door
}

func runVerifyClientHosts(path, caFile string, plan *Plan, tenantLabels []string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	entries, err := parseClientHosts(string(body))
	if err != nil {
		return err
	}
	if err := plan.validateClientHostEntries(entries, tenantLabels); err != nil {
		return err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return err
	}
	var anchors []*x509.Certificate
	if caFile != "" {
		bundle, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(bundle) {
			return fmt.Errorf("client CA file contains no certificates")
		}
		for rest := bundle; len(rest) > 0; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if cert, perr := x509.ParseCertificate(block.Bytes); perr == nil && block.Type == "CERTIFICATE" {
				anchors = append(anchors, cert)
			}
		}
	}
	revocationLists := plan.deploymentCRLOriginByHost()
	doors := plan.clientTLSDoorNames(tenantLabels)
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	results := make([]clientHostProbe, 0, len(entries))
	failures := 0
	for _, entry := range entries {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		result := probeClientNameForEveryRoleItHas(ctx, entry, doors[strings.ToLower(entry.Name)], revocationLists[strings.ToLower(entry.Name)],
			roots, anchors, net.DefaultResolver.LookupIPAddr, dialer.DialContext, time.Now())
		cancel()
		if !result.OK {
			failures++
		}
		results = append(results, result)
	}
	report := map[string]any{
		"scope":                               "external OS name resolution and presented TLS certificate on port 443; for the name the revocation lists are read from, the root's signed list over the plan's HTTP origin",
		"plan_names_complete":                 true,
		"tenant_dns_labels":                   tenantLabels,
		"application_role_and_owner_verified": false,
		"agent_connections_performed":         false,
		"results":                             results, "failures": failures,
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		return err
	}
	if failures != 0 {
		return fmt.Errorf("%d client names failed resolution or verified TLS", failures)
	}
	return nil
}
