package main

// a_connection_ends_with_the_certificate_it_presented.go — a connection this Edge keeps to the control plane is
// not used past the end of the certificate it was made with.
//
// ★★★ A YEAR AFTER IT STARTED, EVERY EDGE WAS REFUSED BY ITS CONTROL PLANE (measured 2026-11-27, three regions
// walked 410 days with their Edges running throughout). An Edge asks the control plane something every minute, so
// the connection it made on its first day is never idle long enough to be closed, and it carries the certificate
// the Edge had that day. That certificate was renewed on time, and the renewal was never presented: a certificate
// is presented when a connection is made. On the day the first one ended, the control plane — which checks the
// caller's certificate at every request, as it should — answered 403 to each Edge, on a connection that had been
// good for a year. No organization's material was renewed after that, and within twelve hours every Edge refused
// every organization. Closing the connection was enough: the next one presented the renewed certificate.
//
// So the connection is given the end of the certificate it presented. A write after that moment fails before a
// byte is sent, which the HTTP client answers by making a new connection and sending the request there; the
// request that found the connection ended is not lost.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// endsWithItsCertificate makes t's connections end with the client certificate each presented. t must reach
// only HTTPS origins directly (no proxy), which is what every transport of this Edge to the control plane does.
func endsWithItsCertificate(t *http.Transport) *http.Transport {
	base := t.TLSClientConfig
	dial := t.DialContext
	if base == nil || dial == nil {
		return t
	}
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := base.Clone()
		if cfg.ServerName == "" {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				raw.Close()
				return nil, err
			}
			cfg.ServerName = host
		}
		var ends atomic.Int64
		noteEnd := func(c *tls.Certificate) {
			if c == nil || len(c.Certificate) == 0 {
				return
			}
			leaf := c.Leaf
			if leaf == nil {
				parsed, err := x509.ParseCertificate(c.Certificate[0])
				if err != nil {
					return
				}
				leaf = parsed
			}
			ends.Store(leaf.NotAfter.Unix())
		}
		switch {
		case base.GetClientCertificate != nil:
			cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				c, err := base.GetClientCertificate(cri)
				if err == nil {
					noteEnd(c)
				}
				return c, err
			}
		case len(base.Certificates) > 0:
			// The one certificate the configuration holds is the one presented when the server asks for one.
			only := base.Certificates[0]
			cfg.Certificates = nil
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				noteEnd(&only)
				return &only, nil
			}
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return &connThatEndsWithItsCertificate{Conn: conn, ends: &ends}, nil
	}
	return t
}

// connThatEndsWithItsCertificate refuses to send once the certificate presented on it has ended. The clock is
// the one on the wall: a certificate ends by the calendar, however long this process has been running.
type connThatEndsWithItsCertificate struct {
	net.Conn
	ends *atomic.Int64
}

func (c *connThatEndsWithItsCertificate) Write(b []byte) (int, error) {
	if end := c.ends.Load(); end != 0 && time.Now().Round(0).Unix() > end {
		c.Conn.Close()
		return 0, fmt.Errorf("the certificate this connection presented ended %s; a new connection presents the one held now",
			time.Unix(end, 0).UTC().Format(time.RFC3339))
	}
	return c.Conn.Write(b)
}
