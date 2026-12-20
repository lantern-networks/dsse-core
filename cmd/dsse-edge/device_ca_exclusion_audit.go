package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// deviceCAExclusionAuditTimeout bounds one outbox write of an exclusion record. The write runs while every
// device CA change on this node waits behind it, and the registry keeps the entry for a later save when the
// write does not finish, so waiting longer buys nothing. The bound is the one control-plane state writes use.
const deviceCAExclusionAuditTimeout = cpStateBlobDBTimeout

// A registry write can fail after its audit row has been written. The tenant and
// DER fingerprint identify the same exclusion on retry, including after restart.
func deviceCAExclusionRecorder(ctx context.Context, writer *logs.Writer, outbox adminAuditOutboxDeadReader, evaluator decision.Evaluator) func(string, string) error {
	return func(tenant, fingerprint string) error {
		if writer == nil {
			return fmt.Errorf("device CA exclusion audit writer is unavailable")
		}
		const event = "tenant_ca_entry_excluded"
		id := fmt.Sprintf("audit_%s_%x", event, sha256.Sum256([]byte(tenant+"\x00"+fingerprint)))
		previous, err := writer.ReadJSONLForTenant(tenant, "audit.log.jsonl")
		if err != nil {
			// One unreadable line in this organization's history must not keep the record from being written.
			// Read as "not yet recorded": a second row on a retry is the smaller harm.
			logWarnf("tenant_ca_exclusion_audit_history_unreadable tenant=%q err=%v", tenant, err)
			previous = nil
		}
		now := time.Now().UTC()
		row := model.AuditLog{
			ID: id, TenantID: tenant, EventType: event, TargetType: stringPtr("device_ca"),
			TargetID: &fingerprint, Action: stringPtr("exclude"), Result: stringPtr("excluded"),
			Reason:    stringPtr("The stored certificate is not a certificate authority."),
			Timestamp: now.Format(time.RFC3339), EdgeRegionID: &evaluator.EdgeRegionID, EdgeClusterID: &evaluator.EdgeClusterID,
			Metadata: map[string]any{"ca_sha256": fingerprint, "reason_code": tenantca.CACodeNotACA},
		}
		found := false
		for _, old := range previous {
			if old["id"] == id {
				found = true
				if stamp, ok := old["timestamp"].(string); ok {
					row.Timestamp = stamp
				}
				break
			}
		}
		if !found {
			if err := writer.Append("audit.log.jsonl", row); err != nil {
				return err
			}
		}
		if outbox != nil {
			parent := ctx
			if parent == nil {
				parent = context.Background()
			}
			bounded, cancel := context.WithTimeout(parent, deviceCAExclusionAuditTimeout)
			defer cancel()
			return outbox.InsertAudit(bounded, row, now)
		}
		return nil
	}
}
