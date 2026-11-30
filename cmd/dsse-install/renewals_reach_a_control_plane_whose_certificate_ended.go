package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ★★★ A DEPLOYMENT WHOSE CERTIFICATES HAVE ALL ENDED RENEWS ITSELF (measured 2026-11-27, the lab's clocks moved
// past a whole renewal period with no look in it).
//
// The machine that signs the deployment's certificates had signed new ones for every machine, and could not hand
// them in: the control plane that leads was on another machine, serving the certificate that had ended, and the
// connection was refused. The other machines could not ask for theirs for the same reason. Every look after that
// failed the same way, so a deployment that was once late stayed stopped until somebody carried certificates by
// hand.
//
// What is exchanged does not rest on that connection. A hand-in is signed by the deployment's root over its exact
// bytes (certrenewal.SignHandIn) and the control plane checks that signature; a renewal taken up is checked against
// the certificate it replaces and the authority that issued both (certrenewal.Adoptable); nothing secret is sent
// either way. So this one exchange goes on with a control plane whose certificate has ENDED — and only ended: the
// certificate must still be the deployment's own, for the name asked for, and whole at the moment it ended. A
// certificate of another authority, for another name, or not yet valid is refused as anywhere else, and no other
// client of this program accepts an ended certificate.

// renewalExchangeClient is the client the renewal exchange uses, and nothing else. It says once, on out, when the
// control plane it reached presented a certificate that had ended.
func renewalExchangeClient(dir string, out io.Writer) (*http.Client, error) {
	pem, err := os.ReadFile(filepath.Join(dir, "deployment-anchor.pem"))
	if err != nil {
		return nil, fmt.Errorf("read the deployment anchor: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("the deployment anchor contains no certificate")
	}
	var said sync.Once
	transport := &http.Transport{}
	// The handshake is made here, where the name that was asked for is known: a connection made to an address
	// carries no server name of its own, and the certificate must be for what was asked either way.
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		raw, err := dialWithOverrides(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			// The chain and the name are verified below, by the same rules, with one difference; nothing is
			// left unverified.
			InsecureSkipVerify: true, //nolint:gosec // VerifyConnection verifies the chain and the name
			VerifyConnection: func(cs tls.ConnectionState) error {
				ended, err := verifyDeploymentPeerAllowingEnded(cs, host, pool, time.Now())
				if err != nil {
					return err
				}
				if !ended.IsZero() && out != nil {
					said.Do(func() {
						fmt.Fprintf(out, "★ the control plane's certificate ended %s; renewals are still exchanged with it — "+
							"each is checked by its own signature — so that it can take up its own\n", ended.UTC().Format(time.RFC3339))
					})
				}
				return nil
			},
		})
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return conn, nil
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// verifyDeploymentPeerAllowingEnded verifies the peer's chain to roots for name, the host that was asked for. A
// chain that fails only because the peer's own certificate has ended is verified again as of the moment before it
// ended, and accepted if it was whole then; the time it ended is returned. Any other failure is returned as it is.
func verifyDeploymentPeerAllowingEnded(cs tls.ConnectionState, name string, roots *x509.CertPool, now time.Time) (time.Time, error) {
	if strings.TrimSpace(name) == "" {
		return time.Time{}, errors.New("no name to verify the control plane's certificate for")
	}
	if len(cs.PeerCertificates) == 0 {
		return time.Time{}, errors.New("the control plane presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	opts := x509.VerifyOptions{Roots: roots, DNSName: name, Intermediates: x509.NewCertPool(), CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := leaf.Verify(opts)
	if err == nil {
		return time.Time{}, nil
	}
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !now.After(leaf.NotAfter) {
		return time.Time{}, err
	}
	opts.CurrentTime = leaf.NotAfter.Add(-time.Second)
	chains, again := leaf.Verify(opts)
	if again != nil {
		return time.Time{}, err
	}
	// The exception is for the peer's OWN certificate having ended, and for nothing above it. Verifying as of a
	// past moment also lets through a chain whose issuing authority or root has ended since — which is not a
	// control plane that is late to renew but one nothing in force vouches for. So at least one of the chains
	// that were whole then has every certificate above the peer's still in force now.
	for _, chain := range chains {
		if everyIssuerIsInForce(chain, now) {
			return leaf.NotAfter, nil
		}
	}
	return time.Time{}, fmt.Errorf("the control plane's certificate ended, and an authority above it has ended too: %w", err)
}

// everyIssuerIsInForce says whether every certificate of a verified chain other than the first is valid at now.
func everyIssuerIsInForce(chain []*x509.Certificate, now time.Time) bool {
	if len(chain) < 2 {
		return false
	}
	for _, issuer := range chain[1:] {
		if now.Before(issuer.NotBefore) || now.After(issuer.NotAfter) {
			return false
		}
	}
	return true
}
