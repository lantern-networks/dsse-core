// Package certrenewal renews the deployment's node and service certificates without moving a private key.
//
// ★★★ THE KEY STAYS; THE CERTIFICATE IS SIGNED AGAIN (B4, decided 2026-11-21). The deployment's node and service
// certificates are issued for one year by authorities whose keys only the machine that minted the deployment holds,
// and which no running process reads. Renewal keeps that: the minting machine signs the SAME public key again, with
// the same names and purposes and a later expiry, and the certificate — which is not a secret — travels to the
// machine that uses it, which takes it up only where it is its own key under the authority that issued its current
// one. So renewal can extend what was already issued, and nothing else: no new key, no new name, no new purpose.
package certrenewal

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Due says a certificate is to be renewed at now: less than a third of its lifetime remains.
func Due(cert *x509.Certificate, now time.Time) bool {
	if cert == nil {
		return false
	}
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	if lifetime <= 0 {
		return true
	}
	return cert.NotAfter.Sub(now) < lifetime/3
}

// Overdue says a certificate has been due for longer than its grace — a week, or a twelfth of its life when that is
// shorter: the renewal service looks daily, so the machine that signs the renewals has not renewed it, or this
// machine has not taken the renewal up. This is what the fleet view and the logs warn of.
func Overdue(cert *x509.Certificate, now time.Time) bool {
	if cert == nil {
		return false
	}
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	if lifetime <= 0 {
		return true
	}
	grace := 7 * 24 * time.Hour
	if lifetime/12 < grace {
		grace = lifetime / 12
	}
	return now.After(cert.NotAfter.Add(-lifetime / 3).Add(grace))
}

// PublicKeySHA256 is the hash of a certificate's public key (its SubjectPublicKeyInfo): what stays the same when a
// certificate is renewed, and so what names the holder across renewals.
func PublicKeySHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// ErrNotIssuedByThisAuthority is a certificate the authority given did not sign: renewal extends only what the
// authority already issued.
var ErrNotIssuedByThisAuthority = errors.New("the certificate was not issued by this authority")

// Resign signs current's public key again with authority's key: the same subject, names, purposes and distribution
// points, a new serial, valid from an hour before now (for clocks a little behind) until as long after now as current
// lasted — so a renewal always ends later than the certificate it renews, even one renewed the day it was issued
// (found on the 0.5.0 candidate's lab: measured from the hour before, a renewal forced at once ended earlier than its
// original, and every other machine refused it as not lasting longer). It refuses a certificate the
// authority did not issue.
func Resign(current, authority *x509.Certificate, authorityKey crypto.Signer, now time.Time) (*x509.Certificate, error) {
	if current == nil || authority == nil || authorityKey == nil {
		return nil, errors.New("a certificate, its authority and the authority's key are required")
	}
	if err := current.CheckSignatureFrom(authority); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotIssuedByThisAuthority, err)
	}
	if !bytes.Equal(current.RawIssuer, authority.RawSubject) {
		return nil, ErrNotIssuedByThisAuthority
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	lifetime := current.NotAfter.Sub(current.NotBefore)
	if lifetime <= time.Hour {
		return nil, fmt.Errorf("the certificate's lifetime %s is too short to renew", lifetime)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               current.Subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(lifetime),
		KeyUsage:              current.KeyUsage,
		ExtKeyUsage:           append([]x509.ExtKeyUsage(nil), current.ExtKeyUsage...),
		BasicConstraintsValid: current.BasicConstraintsValid,
		IsCA:                  current.IsCA,
		DNSNames:              append([]string(nil), current.DNSNames...),
		IPAddresses:           append(current.IPAddresses[:0:0], current.IPAddresses...),
		EmailAddresses:        append([]string(nil), current.EmailAddresses...),
		URIs:                  append(current.URIs[:0:0], current.URIs...),
		CRLDistributionPoints: append([]string(nil), current.CRLDistributionPoints...),
	}
	if current.IsCA {
		return nil, errors.New("an authority is not renewed this way")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, authority, current.PublicKey, authorityKey)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return x509.ParseCertificate(der)
}

// Adoptable says renewed may take current's place: the same public key, subject, names and purposes, issued by the
// authority that issued current, valid now, and lasting longer. It answers why not.
func Adoptable(current, renewed, authority *x509.Certificate, now time.Time) error {
	switch {
	case current == nil || renewed == nil || authority == nil:
		return errors.New("the current certificate, the renewed one and their authority are required")
	case !bytes.Equal(current.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo):
		return errors.New("the renewed certificate is of another key")
	case !bytes.Equal(current.RawSubject, renewed.RawSubject):
		return errors.New("the renewed certificate names another subject")
	case !sameStrings(current.DNSNames, renewed.DNSNames) || !sameIPs(current, renewed):
		return errors.New("the renewed certificate names other names or addresses")
	case !sameUsages(current.ExtKeyUsage, renewed.ExtKeyUsage) || current.KeyUsage != renewed.KeyUsage:
		return errors.New("the renewed certificate is for other purposes")
	case renewed.IsCA:
		return errors.New("the renewed certificate is an authority")
	}
	if err := current.CheckSignatureFrom(authority); err != nil {
		return fmt.Errorf("the current certificate is not this authority's: %w", err)
	}
	if err := renewed.CheckSignatureFrom(authority); err != nil {
		return fmt.Errorf("the renewed certificate is not this authority's: %w", err)
	}
	if now.Before(renewed.NotBefore) || !now.Before(renewed.NotAfter) {
		return errors.New("the renewed certificate is not valid now")
	}
	if !renewed.NotAfter.After(current.NotAfter) {
		return errors.New("the renewed certificate does not last longer than the current one")
	}
	return nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameIPs(a, b *x509.Certificate) bool {
	if len(a.IPAddresses) != len(b.IPAddresses) {
		return false
	}
	for i := range a.IPAddresses {
		if !a.IPAddresses[i].Equal(b.IPAddresses[i]) {
			return false
		}
	}
	return true
}

func sameUsages(a, b []x509.ExtKeyUsage) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
