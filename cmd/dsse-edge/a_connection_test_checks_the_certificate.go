package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/internalca"
)

// ★ THE CONNECTION TEST SHOWED THE CERTIFICATE AND DID NOT SAY WHETHER IT IS TRUSTED (0.5.2). The connector completes
// the handshake without judging the certificate, because it does not hold the organization's internal CAs, and the
// screen printed the subject, the issuer and the expiry. An internal site whose CA was never added to Internal site
// certificates tested as reachable, and then did not open when the DSSE Edge inspected a connection to it, because
// the DSSE Edge checks the server's certificate when it connects to it itself (the_edge_is_a_client_to_the_private_asset.go).
//
// So the DSSE Edge now checks the chain the connector reports the way it checks the server then: against the
// platform's roots and the CAs this organization added, for the name the test connected to, at the time of the test.

// Stable reasons a certificate is trusted or not. The Console says each in the reader's words.
const (
	certificateTrustedPublic     = "trusted_public_ca"
	certificateTrustedInternalCA = "trusted_internal_ca"
	certificateUnknownAuthority  = "unknown_authority"
	certificateExpired           = "expired"
	certificateNotYetValid       = "not_yet_valid"
	certificateNameMismatch      = "name_mismatch"
	certificateInvalid           = "invalid"
	certificateChainNotReported  = "chain_not_reported"
)

// reachabilityCertificateTrust is whether the internal site's certificate is trusted, and why.
type reachabilityCertificateTrust struct {
	Trusted bool   `json:"trusted"`
	Reason  string `json:"reason"`
	// InternalCA is the name of the CA this organization added that the chain ends at, when that is what trusts it.
	InternalCA string `json:"internal_ca,omitempty"`
	// Detail is the verifier's own sentence, for whoever is asked to help.
	Detail string `json:"detail,omitempty"`
}

// organizationInternalCAList is the internal CA store's list with names, when the store has one.
type organizationInternalCAList interface {
	List(tenantID string, now time.Time) []internalca.Authority
}

// judgeReachabilityCertificate sets the result's certificate trust from the chain the connector reported, and takes
// the chain off the probe the screen receives: the screen shows the facts and the verdict, not the certificates.
// publicRoots nil means the platform's roots.
func judgeReachabilityCertificate(result *reachabilityResult, anchors organizationInternalCAPool, tenantID string, publicRoots *x509.CertPool, now time.Time) {
	if result == nil || result.Probe == nil || result.Probe.TLSCert == nil || !result.Probe.TLS.OK {
		return
	}
	probe := *result.Probe
	cert := *probe.TLSCert
	chain := cert.Chain
	cert.Chain = nil
	probe.TLSCert = &cert
	result.Probe = &probe
	host := strings.TrimSpace(probe.Host)
	if host == "" {
		host = strings.TrimSpace(result.Destination.Host)
	}
	result.CertificateTrust = certificateTrustOf(chain, host, anchors, tenantID, publicRoots, now)
}

func certificateTrustOf(chain []string, host string, anchors organizationInternalCAPool, tenantID string, publicRoots *x509.CertPool, now time.Time) *reachabilityCertificateTrust {
	certs := make([]*x509.Certificate, 0, len(chain))
	for _, encoded := range chain {
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return &reachabilityCertificateTrust{Reason: certificateInvalid, Detail: "the reported certificate could not be read: " + err.Error()}
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return &reachabilityCertificateTrust{Reason: certificateInvalid, Detail: "the reported certificate could not be read: " + err.Error()}
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		// A connector of an earlier release reports the certificate's fields and not the certificate.
		return &reachabilityCertificateTrust{Reason: certificateChainNotReported}
	}
	leaf := certs[0]
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	options := func(roots *x509.CertPool) x509.VerifyOptions {
		return x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: host, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	}
	public := publicRoots
	if public == nil {
		if system, err := x509.SystemCertPool(); err == nil && system != nil {
			public = system
		} else {
			public = x509.NewCertPool()
		}
	}
	if _, err := leaf.Verify(options(public)); err == nil {
		return &reachabilityCertificateTrust{Trusted: true, Reason: certificateTrustedPublic}
	}
	// The same pool the DSSE Edge uses for a server behind this organization's connectors: the platform's roots
	// and the CAs the organization added.
	var pemAnchors []string
	if anchors != nil {
		pemAnchors = anchors.AnchorsPEM(tenantID, now)
	}
	widened := public.Clone()
	for _, anchor := range pemAnchors {
		widened.AppendCertsFromPEM([]byte(anchor))
	}
	chains, err := leaf.Verify(options(widened))
	if err == nil {
		trust := &reachabilityCertificateTrust{Trusted: true, Reason: certificateTrustedInternalCA}
		if len(chains) > 0 && len(chains[0]) > 0 {
			trust.InternalCA = internalCANameOf(anchors, tenantID, chains[0][len(chains[0])-1], now)
		}
		return trust
	}
	return &reachabilityCertificateTrust{Reason: certificateRefusalReason(err, leaf, now), Detail: err.Error()}
}

// certificateRefusalReason names why the chain was not trusted.
func certificateRefusalReason(err error, leaf *x509.Certificate, now time.Time) string {
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		if now.Before(leaf.NotBefore) {
			return certificateNotYetValid
		}
		return certificateExpired
	case errors.As(err, &hostname):
		return certificateNameMismatch
	case errors.As(err, &unknown):
		return certificateUnknownAuthority
	default:
		return certificateInvalid
	}
}

// internalCANameOf is the name the organization gave the CA the chain ends at, or "".
func internalCANameOf(anchors organizationInternalCAPool, tenantID string, root *x509.Certificate, now time.Time) string {
	list, ok := anchors.(organizationInternalCAList)
	if !ok || root == nil {
		return ""
	}
	for _, authority := range list.List(tenantID, now) {
		block, _ := pem.Decode([]byte(authority.CertificatePEM))
		if block == nil || !bytes.Equal(block.Bytes, root.Raw) {
			continue
		}
		if name := strings.TrimSpace(authority.Name); name != "" {
			return name
		}
		return strings.TrimSpace(authority.Subject)
	}
	return ""
}
