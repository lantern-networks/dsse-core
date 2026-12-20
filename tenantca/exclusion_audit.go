package tenantca

import (
	"crypto/x509"
	"encoding/pem"
	"log"
	"sort"
	"strings"
	"sync"
)

// A stored entry that is not a CA admits nothing: every reader of a saved registry leaves it out again
// (AdmittingOnly). It is still written back, with its certificate, into every document this registry saves
// until the audit record naming it has been written, and only then dropped. So an audit that cannot be written
// loses nothing and refuses nothing: the write goes ahead, the entry stays where it was, and the next save tries
// the record again. Keeping it cannot admit a device, because it is left out on every read.

// ExcludedRegistration names one stored entry that is left out of admission.
type ExcludedRegistration struct {
	TenantID string
	SHA256   string
}

type excludedRegistrations struct {
	// mu is never held across audit I/O: a save reads these entries while it holds the admission lock.
	mu      sync.Mutex
	pending map[ExcludedRegistration]*x509.Certificate
	record  func(tenant, fingerprint string) error
	// recording serializes audit runs without holding mu, so two saves do not write one record twice.
	recording sync.Mutex
}

func (e *excludedRegistrations) remember(tenant string, cert *x509.Certificate) {
	if cert == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		e.pending = make(map[ExcludedRegistration]*x509.Certificate)
	}
	e.pending[ExcludedRegistration{TenantID: tenant, SHA256: CAAnchorKey(cert)}] = cert
}

func (e *excludedRegistrations) adopt(from *excludedRegistrations) {
	from.mu.Lock()
	kept := make([]ExcludedRegistration, 0, len(from.pending))
	certs := make([]*x509.Certificate, 0, len(from.pending))
	for key, cert := range from.pending {
		kept, certs = append(kept, key), append(certs, cert)
	}
	from.mu.Unlock()
	for i, key := range kept {
		e.remember(key.TenantID, certs[i])
	}
}

// entries are the excluded registrations in the form a saved document holds them, so the next reader leaves
// them out exactly as this one did.
func (e *excludedRegistrations) entries() []TenantCAEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]TenantCAEntry, 0, len(e.pending))
	for key, cert := range e.pending {
		out = append(out, TenantCAEntry{
			TenantID: key.TenantID,
			CAPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].CAPEM < out[j].CAPEM
	})
	return out
}

// HasStoredExclusions reports whether this registry still keeps excluded entries whose audit is not written.
func (r *TenantCARegistry) HasStoredExclusions() bool {
	r.exclusions.mu.Lock()
	defer r.exclusions.mu.Unlock()
	return len(r.exclusions.pending) != 0
}

// StoredExclusions lists the excluded entries this registry still keeps, ordered by organization.
func (r *TenantCARegistry) StoredExclusions() []ExcludedRegistration {
	r.exclusions.mu.Lock()
	out := make([]ExcludedRegistration, 0, len(r.exclusions.pending))
	for key := range r.exclusions.pending {
		out = append(out, key)
	}
	r.exclusions.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].SHA256 < out[j].SHA256
	})
	return out
}

// SetExclusionAudit installs the recorder on the node that owns this registry.
// Config-pulling Edges only cache admission material and do not author audit events.
func (r *TenantCARegistry) SetExclusionAudit(record func(tenant, fingerprint string) error) {
	r.exclusions.mu.Lock()
	defer r.exclusions.mu.Unlock()
	r.exclusions.record = record
}

// RecordStoredExclusions writes the audit record of each excluded entry this registry keeps, and stops keeping
// the ones recorded. A record that cannot be written is logged and its entry stays in the next saved document
// for a later save to retry; it never refuses the save. The recorder must tolerate being asked again for an
// entry it already recorded, because a save can fail after its records were written.
func (r *TenantCARegistry) RecordStoredExclusions() {
	e := &r.exclusions
	e.recording.Lock()
	defer e.recording.Unlock()
	e.mu.Lock()
	record := e.record
	waiting := make([]ExcludedRegistration, 0, len(e.pending))
	for key := range e.pending {
		waiting = append(waiting, key)
	}
	e.mu.Unlock()
	if record == nil {
		return
	}
	done := make([]ExcludedRegistration, 0, len(waiting))
	for _, key := range waiting {
		if err := record(key.TenantID, key.SHA256); err != nil {
			log.Printf("WARN tenant_ca_entry_exclusion_not_recorded tenant=%q sha256=%s err=%v note=%q", key.TenantID,
				key.SHA256, err, "the entry stays in the saved registry, admitting nothing, and the next save records it")
			continue
		}
		done = append(done, key)
	}
	r.ExclusionsRecorded(done...)
}

// ExclusionsRecorded stops keeping the named entries, for a caller that wrote their audit records itself.
func (r *TenantCARegistry) ExclusionsRecorded(done ...ExcludedRegistration) {
	r.exclusions.mu.Lock()
	defer r.exclusions.mu.Unlock()
	for _, key := range done {
		delete(r.exclusions.pending, ExcludedRegistration{TenantID: key.TenantID, SHA256: strings.ToLower(key.SHA256)})
	}
}

// ForgetExclusions drops an organization's excluded entries without recording them, and reports how many went.
// It is for erasing that organization: a record written now would recreate its audit history after the erasure.
func (r *TenantCARegistry) ForgetExclusions(tenantID string) int {
	tenantID = strings.TrimSpace(tenantID)
	r.exclusions.mu.Lock()
	defer r.exclusions.mu.Unlock()
	forgotten := 0
	for key := range r.exclusions.pending {
		if key.TenantID == tenantID {
			delete(r.exclusions.pending, key)
			forgotten++
		}
	}
	return forgotten
}
