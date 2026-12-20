package main

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// exclusionDeadlineOutbox notes whether each exclusion record reached the outbox with a deadline.
type exclusionDeadlineOutbox struct {
	*recordingAdminAuditOutboxDeadReader
	mu        sync.Mutex
	exclusion int
	bounded   int
}

func (o *exclusionDeadlineOutbox) InsertAudit(ctx context.Context, audit model.AuditLog, now time.Time) error {
	if audit.EventType == "tenant_ca_entry_excluded" {
		_, ok := ctx.Deadline()
		o.mu.Lock()
		o.exclusion++
		if ok {
			o.bounded++
		}
		o.mu.Unlock()
	}
	return o.recordingAdminAuditOutboxDeadReader.InsertAudit(ctx, audit, now)
}

// The exclusion record is written while every device CA change on the node waits behind it, by a recorder
// installed once with no request context. An outbox write that never returned held all of them.
func TestAnExclusionRecordBoundsItsOutboxWrite(t *testing.T) {
	outbox := &exclusionDeadlineOutbox{recordingAdminAuditOutboxDeadReader: &recordingAdminAuditOutboxDeadReader{}}
	handler, registry, _, _ := tenantCARoutesForTest(t, outbox)
	entry, _ := excludedEntryFor(t, "tenant_acme")
	legacy, err := json.Marshal(tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{entry}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Adopt(legacy); err != nil {
		t.Fatal(err)
	}
	_, caPEM := tenantCATestCA(t, "Northwind Device CA")
	if res := northwindCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"ca_pem": string(caPEM)}); res.Code != http.StatusCreated {
		t.Fatalf("register: HTTP %d %s", res.Code, res.Body)
	}
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	if outbox.exclusion == 0 {
		t.Fatal("the control failed: no exclusion record reached the outbox")
	}
	if outbox.bounded != outbox.exclusion {
		t.Fatalf("%d of %d exclusion record(s) reached the outbox with no deadline", outbox.exclusion-outbox.bounded, outbox.exclusion)
	}
}
