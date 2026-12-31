package tenantca

import (
	"crypto/x509"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// The rule a certificate has to meet before anything saves it as one that other certificates are verified
// against: an organization's device CA, or an anchor in a trust set devices are given.
//
// Written once, so the places that save such a certificate cannot come to disagree. They did: the device-facing
// server checked it before saving, and a control plane without a device trust store, which is where a generated
// deployment saves registrations, checked only that the PEM parsed. A device's own certificate or an expired CA
// was written down there and carried to every DSSE Edge.

// Stable codes a refusal carries, so a screen can choose its words without reading the English.
const (
	CACodeUnreadable    = "device_ca_unreadable"
	CACodeNoCertificate = "device_ca_no_certificate"
	CACodeNotACA        = "device_ca_not_a_ca"
	CACodeExpired       = "device_ca_expired"
	CACodeNotYetValid   = "device_ca_not_yet_valid"
	// CACodeInUseElsewhere refuses a CA that already identifies another organization (CAOwnedElsewhere).
	CACodeInUseElsewhere = "device_ca_in_use_elsewhere"
	// CACodeRelatedElsewhere: the CA stands beside one another organization registered (CARelatedElsewhere).
	CACodeRelatedElsewhere = "device_ca_related_to_another_organizations"
)

// CAOwnedElsewhere refuses registering a CA that already identifies another organization. Its message does not
// name that organization: the caller may administer only its own, and another organization's identifier is not
// theirs to learn. Owner is for the server log and for an operator acting across organizations (NamingOwner).
type CAOwnedElsewhere struct {
	Owner  string
	SHA256 string
}

const caOwnedElsewhereWhy = "a CA cannot be moved to another organization, because every device already holding a " +
	"certificate under it would move with it"

func (e *CAOwnedElsewhere) Error() string {
	return "that CA already identifies another organization; " + caOwnedElsewhereWhy
}

// NamingOwner is the same refusal naming the organization, for a reader entitled to know it.
func (e *CAOwnedElsewhere) NamingOwner() string {
	return fmt.Sprintf("that CA already identifies tenant %q; %s", e.Owner, caOwnedElsewhereWhy)
}

// CARelatedElsewhere refuses registering a CA that stands directly above or below a CA another organization
// registered, or that carries the same key. A device certificate issued under either would chain to both, and a
// certificate two organizations claim proves neither: every device of the organization that came first would be
// refused. As with CAOwnedElsewhere the message does not name the other organization.
type CARelatedElsewhere struct {
	Owner         string
	SHA256        string // the CA that was offered
	RelatedSHA256 string // the CA the other organization registered
	Relation      string // how the offered CA stands to it: "issued", "was issued by", "carries the same key as"
}

const caRelatedElsewhereWhy = "a device certificate under either would then chain to two organizations and prove neither. " +
	"Register a CA that only your own organization's devices chain to"

func (e *CARelatedElsewhere) Error() string {
	return "that CA " + e.Relation + " a CA that already identifies another organization; " + caRelatedElsewhereWhy
}

// NamingOwner is the same refusal naming the organization, for a reader entitled to know it.
func (e *CARelatedElsewhere) NamingOwner() string {
	return fmt.Sprintf("that CA %s the CA %s, which identifies tenant %q; %s", e.Relation, e.RelatedSHA256, e.Owner, caRelatedElsewhereWhy)
}

// CARefusal says why a certificate was not accepted. Code is stable; the message is for a person.
type CARefusal struct {
	Code string
	// SHA256 names the certificate refused, when one could be read.
	SHA256  string
	message string
}

func (e *CARefusal) Error() string { return e.message }

// IsAuthority reports whether c can issue certificates at all: its basic constraints are present and mark it
// as a CA. It is the half of the rule that does not change with time, so it is also what decides whether an
// entry that is already stored may admit anything.
func IsAuthority(c *x509.Certificate) bool {
	return c != nil && c.BasicConstraintsValid && c.IsCA
}

// CheckCA applies the rule to one certificate as of now: it is a CA, and it is within its validity.
func CheckCA(c *x509.Certificate, now time.Time) error {
	if c == nil {
		return &CARefusal{Code: CACodeNoCertificate, message: "no certificate was supplied"}
	}
	name, fp := describeCertificate(c), CAAnchorKey(c)
	window := fmt.Sprintf("not_before=%s not_after=%s",
		c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
	switch {
	case !IsAuthority(c):
		return &CARefusal{Code: CACodeNotACA, SHA256: fp, message: fmt.Sprintf(
			"%s is not a CA certificate: it is an end-entity certificate (for example a device's or a server's "+
				"own), which cannot issue the certificates it would be trusted for", name)}
	case now.Before(c.NotBefore):
		return &CARefusal{Code: CACodeNotYetValid, SHA256: fp, message: fmt.Sprintf(
			"%s is not valid until %s, so nothing it issued can be verified against it yet (%s)",
			name, c.NotBefore.UTC().Format(time.RFC3339), window)}
	case now.After(c.NotAfter):
		return &CARefusal{Code: CACodeExpired, SHA256: fp, message: fmt.Sprintf(
			"%s expired on %s, so nothing it issued can be verified against it (%s)",
			name, c.NotAfter.UTC().Format(time.RFC3339), window)}
	}
	return nil
}

// CheckCAPEM reads every certificate in pemBytes and applies CheckCA to each. The first refusal is returned;
// nothing is accepted in part.
func CheckCAPEM(pemBytes []byte, now time.Time) ([]*x509.Certificate, error) {
	certs, err := ParseCACertsPEM(pemBytes)
	if err != nil {
		return nil, &CARefusal{Code: CACodeUnreadable, message: fmt.Sprintf("the certificate could not be read: %v", err)}
	}
	if len(certs) == 0 {
		return nil, &CARefusal{Code: CACodeNoCertificate, message: "no certificate was found: supply the CA " +
			"certificate in PEM form, beginning with -----BEGIN CERTIFICATE-----"}
	}
	for _, c := range certs {
		if err := CheckCA(c, now); err != nil {
			return nil, err
		}
	}
	return certs, nil
}

func describeCertificate(c *x509.Certificate) string {
	if cn := strings.TrimSpace(c.Subject.CommonName); cn != "" {
		return fmt.Sprintf("the certificate %q", cn)
	}
	return "the certificate with SHA-256 " + CAAnchorKey(c)
}

// leftOutNamed remembers which stored entries have been named in the log, so a registry read on every poll
// says it once per process rather than once per read.
var leftOutNamed sync.Map

// AdmittingOnly returns the certificates in certs that can admit a device, leaving out any that cannot.
//
// An entry that is already stored and is not a CA was saved by a release that did not apply the rule above.
// Refusing the whole registry for it stopped every organization's devices for one organization's entry; keeping
// it let it admit. So that entry alone is left out: it admits nothing, the organization's other CAs and every
// other organization are unaffected, and the log names it. Expiry is not judged here: an expired CA admits
// nothing at the handshake already, and it stays listed so the lapse can be seen.
func AdmittingOnly(tenantID string, certs []*x509.Certificate) []*x509.Certificate {
	return admittingOnly(tenantID, certs, nil)
}

func admittingOnly(tenantID string, certs []*x509.Certificate, excluded func(string, *x509.Certificate)) []*x509.Certificate {
	kept := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		if IsAuthority(c) {
			kept = append(kept, c)
			continue
		}
		if c == nil {
			continue
		}
		fp := CAAnchorKey(c)
		if excluded != nil {
			excluded(tenantID, c)
		}
		if _, named := leftOutNamed.LoadOrStore(tenantID+"\x1f"+fp, true); !named {
			log.Printf("WARN tenant_ca_entry_left_out tenant=%q sha256=%s subject=%q reason=%q", tenantID, fp,
				c.Subject.String(), "it is not a CA certificate, so it admits no device; this organization's other "+
					"CAs and every other organization are unaffected")
		}
	}
	return kept
}
