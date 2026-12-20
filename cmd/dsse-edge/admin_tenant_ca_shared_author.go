package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/tenantca"
)

type tenantCAUpdater interface {
	UpdateContext(context.Context, func([]byte) ([]byte, error)) error
}

var tenantCAAuthorMu sync.Mutex

// Pure control planes publish attribution; they do not terminate device TLS.
// Combined enforcement nodes keep the separate trust/attribution partial-write
// contract until their local trust store can participate in the same ordering.
func sharedTenantCAAuthor() (tenantCAUpdater, bool) {
	p, ok := tenantCARegistryShared.(tenantCAUpdater)
	return p, ok && edgeIsControlPlane && deviceClientCAs == nil
}

func sharedTenantCARead(reg *tenantca.TenantCARegistry) error {
	tenantCAAuthorMu.Lock()
	defer tenantCAAuthorMu.Unlock()
	raw, err := tenantCARegistryShared.Load()
	if err != nil {
		return err
	}
	if raw == nil {
		if reg.AuthoritativeLoaded() || reg.ConfigGeneration() != 0 || len(reg.Registrations()) != 0 {
			return fmt.Errorf("known tenant CA snapshot disappeared")
		}
		return nil
	}
	return reg.ReplaceAuthoritative(raw)
}

// mergeTenantCARow is the row a registry edit commits: the registry's own fields from next, and any extension
// field from the latest row, never from the local cache.
func mergeTenantCARow(raw, next []byte) ([]byte, error) {
	var fields, known map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(next, &known); err != nil {
		return nil, err
	}
	if fields == nil {
		fields = map[string]json.RawMessage{}
	}
	delete(fields, "material_managed_tenants")
	for k, v := range known {
		fields[k] = v
	}
	return json.Marshal(fields)
}

// eraseTenantFromSharedDeviceCARegistry removes everything the shared registry row holds for one organization,
// in one transaction: the CAs that admit its devices, its material ownership, and its stored entries that admit
// nothing. Those last go unrecorded, because a record written now would recreate the audit history the erasure
// removes. It returns the fingerprints of the CAs removed and how many entries went. The caller holds
// tenantCAAuthorMu.
func eraseTenantFromSharedDeviceCARegistry(ctx context.Context, p tenantCAUpdater, tenantID string) (anchors []string, removed int, err error) {
	nothingHeld := errors.New("the shared device CA registry holds nothing of this organization")
	err = p.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
		anchors, removed = nil, 0
		if raw == nil {
			return nil, nothingHeld
		}
		candidate, err := tenantca.RegistryFromSnapshot(raw)
		if err != nil {
			return nil, err
		}
		for _, fact := range candidate.Facts(time.Now()) {
			if fact.TenantID == tenantID {
				anchors = append(anchors, fact.SHA256)
			}
		}
		removed = candidate.ForgetExclusions(tenantID) + candidate.Withdraw(tenantID)
		if removed == 0 {
			return nil, nothingHeld
		}
		next, err := candidate.StoredSnapshot()
		if err != nil {
			return nil, err
		}
		return mergeTenantCARow(raw, next)
	})
	if errors.Is(err, nothingHeld) {
		return nil, 0, nil
	}
	return anchors, removed, err
}

func sharedTenantCAWrite(w http.ResponseWriter, r *http.Request, reg *tenantca.TenantCARegistry, config serverConfig, writer *logs.Writer, outbox adminAuditOutboxDeadReader, evaluator decision.Evaluator, tenant, action, pem, fingerprint string) bool {
	p, ok := sharedTenantCAAuthor()
	if !ok {
		return false
	}
	tenantCAAuthorMu.Lock()
	defer tenantCAAuthorMu.Unlock()
	status := http.StatusServiceUnavailable
	added, removed, remaining := 0, 0, 0
	var committed []byte
	// Excluded legacy entries are recorded outside the registry transaction, once per request. One whose record
	// was written is dropped from the committed row; one whose record failed stays in it, admitting nothing,
	// for a later write to record. Neither outcome refuses this write.
	var unrecorded, recorded []tenantca.ExcludedRegistration
	// The verdict that refused a withdrawal, kept so the answer carries its code and the devices it names.
	var refusedWithdrawal *interceptionWithdrawalVerdict
	recordingTried := false
	needsRecording := errors.New("legacy device CA exclusions are recorded before the registry is written")
	edit := func(raw []byte) ([]byte, error) {
		if raw == nil {
			if reg.AuthoritativeLoaded() || reg.ConfigGeneration() != 0 || len(reg.Registrations()) != 0 {
				return nil, fmt.Errorf("known tenant CA snapshot disappeared")
			}
			raw = []byte(`{"tenants":[]}`)
		}
		candidate, err := tenantca.RegistryFromSnapshot(raw)
		if err != nil {
			return nil, err
		}
		if !recordingTried {
			if unrecorded = candidate.StoredExclusions(); len(unrecorded) != 0 {
				recordingTried = true
				return nil, needsRecording
			}
		}
		candidate.ExclusionsRecorded(recorded...)
		switch action {
		case "tenant_ca_register":
			certs, e := candidate.Register(tenant, []byte(pem))
			if e != nil {
				status = http.StatusConflict
				return nil, e
			}
			added = len(certs)
		case "tenant_ca_anchor_withdraw":
			exists := false
			for _, f := range candidate.Facts(time.Now()) {
				if f.TenantID == tenant {
					if f.SHA256 == fingerprint {
						exists = true
					} else {
						remaining++
					}
				}
			}
			if !exists {
				status = http.StatusNotFound
				return nil, fmt.Errorf("CA is not registered to this organization")
			}
			current := config
			current.TenantCARegistry = candidate
			if verdict := deviceCAWithdrawalGate(current, tenant, fingerprint, remaining); !verdict.Allowed {
				status = http.StatusConflict
				refusedWithdrawal = &verdict
				return nil, fmt.Errorf("withdrawal refused: %s", verdict.Text)
			}
			candidate.WithdrawAnchor(tenant, fingerprint)
			removed = 1
		case "tenant_ca_withdraw":
			removed = candidate.Withdraw(tenant)
		default:
			return nil, fmt.Errorf("unsupported CA mutation")
		}
		next, e := candidate.StoredSnapshot()
		if e != nil {
			return nil, e
		}
		committed, e = mergeTenantCARow(raw, next)
		return committed, e
	}
	err := p.UpdateContext(r.Context(), edit)
	if errors.Is(err, needsRecording) {
		// Audit delivery can use the same database. Release the registry transaction
		// first, then check the latest row again before replacing any registrations.
		record := deviceCAExclusionRecorder(r.Context(), writer, outbox, evaluator)
		for _, entry := range unrecorded {
			if rerr := record(entry.TenantID, entry.SHA256); rerr != nil {
				logWarnf("tenant_ca_entry_exclusion_not_recorded tenant=%q sha256=%s err=%v note=%q", entry.TenantID,
					entry.SHA256, rerr, "the entry stays in the registry row, admitting nothing, and a later write records it")
				continue
			}
			recorded = append(recorded, entry)
		}
		err = p.UpdateContext(r.Context(), edit)
	}
	if err != nil {
		now := time.Now()
		a := adminTenantModelLifecycleAuditLogFor(r, adminTenantModel{TenantID: tenant}, action, evaluator, now)
		if action == "tenant_ca_register" {
			fingerprints := []string{}
			for _, cert := range parseAllCerts([]byte(pem)) {
				fingerprints = append(fingerprints, tenantca.CAAnchorKey(cert))
			}
			a.Metadata["ca_sha256"] = fingerprints
		}
		result := "error"
		a.Result = &result
		a.Metadata["applied"] = false
		a.Metadata["durable"] = false
		_ = appendAdminAudit(r.Context(), writer, outbox, a, now)
		message := "CA change was not committed; refresh and retry after storage or leadership recovers"
		if status < 500 {
			message = err.Error()
		}
		body := map[string]any{"error": message, "applied": false, "durable": false}
		if refusedWithdrawal != nil && status < 500 {
			for k, v := range deviceCAWithdrawalRefusal(*refusedWithdrawal) {
				if k != "error" {
					body[k] = v
				}
			}
		}
		var elsewhere *tenantca.CAOwnedElsewhere
		if errors.As(err, &elsewhere) {
			for k, v := range deviceCAOwnedElsewhereAnswer(r, tenant, "", elsewhere) {
				body[k] = v
			}
		}
		writeJSON(w, status, body)
		return true
	}
	if err = reg.ReplaceAuthoritative(committed); err != nil {
		now := time.Now()
		a := adminTenantModelLifecycleAuditLogFor(r, adminTenantModel{TenantID: tenant}, action, evaluator, now)
		if action == "tenant_ca_register" {
			fingerprints := []string{}
			for _, cert := range parseAllCerts([]byte(pem)) {
				fingerprints = append(fingerprints, tenantca.CAAnchorKey(cert))
			}
			a.Metadata["ca_sha256"] = fingerprints
		}
		result := "error"
		a.Result = &result
		a.Metadata["durable"] = true
		a.Metadata["local_cache_applied"] = false
		_ = appendAdminAudit(r.Context(), writer, outbox, a, now)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "partial", "durable": true, "local_cache_applied": false, "error": "CA change committed but the local view could not refresh"})
		return true
	}
	now := time.Now()
	a := adminTenantModelLifecycleAuditLogFor(r, adminTenantModel{TenantID: tenant}, action, evaluator, now)
	if action == "tenant_ca_register" {
		fingerprints := []string{}
		for _, cert := range parseAllCerts([]byte(pem)) {
			fingerprints = append(fingerprints, tenantca.CAAnchorKey(cert))
		}
		a.Metadata["ca_sha256"] = fingerprints
	}
	a.Metadata["durable"] = true
	a.Metadata["applied"] = true
	_ = appendAdminAudit(r.Context(), writer, outbox, a, now)
	reply := map[string]any{"tenant_id": tenant, "durable": true, "applies_to": "the committed control-plane configuration; Edge adoption is not confirmed by this response"}
	code := http.StatusOK
	switch action {
	case "tenant_ca_register":
		code = http.StatusCreated
		reply["ca_added"] = added
		reply["trusted"] = true
	case "tenant_ca_anchor_withdraw":
		reply["withdrawn"] = fingerprint
		reply["cas_remaining"] = remaining
		reply["still_trusted"] = false
	case "tenant_ca_withdraw":
		reply["ca_removed"] = removed
		reply["still_trusted"] = "device trust removal requires its separate operation"
	}
	writeJSON(w, code, reply)
	return true
}
