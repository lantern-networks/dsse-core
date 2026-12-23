package main

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/revocation"
)

func deviceRemoved(ledger *enrolledinventory.Ledger, id string) (enrolledinventory.Entry, bool) {
	entry, ok := ledger.EntryFor(id)
	return entry, ok && strings.TrimSpace(entry.RemovedAt) != ""
}

// A removed device's risk no longer counts for anyone, and is not listed. Its mark stays all the same until the
// removal is lifted: an Edge is told of marks and of removals separately, and one that heard of the cleared mark first
// let a device stopped by its risk through until it heard of the removal, 4 to 6 seconds later (2026-12-23).

// endRiskOfRemoved takes the risk of a removed device off, in both places it is held. An error means the mark may
// still be saved: the removal is not lifted until this succeeds. The caller holds HoldDeviceRegistrations.
func endRiskOfRemoved(ctx context.Context, overlay *revocation.HighRiskOverlay, devices deviceRuntimeStore, removed enrolledinventory.Entry) error {
	if _, err := overlay.RemoveTenantRisksContext(ctx, "", []string{removed.Identity}); err != nil {
		return err
	}
	applier, ok := devices.(riskSignalDeviceApplier)
	if !ok {
		return nil
	}
	dev, found, err := deviceForTenant(devices, removed.TenantID, removed.Identity)
	if err == nil && found && dev.Metadata["risk_state_severity"] != nil {
		_, _, _, err = applier.ApplyRiskSignal(removed.Identity, model.RiskSignal{EntityType: "device", EntityID: removed.Identity, Severity: "none"}, time.Now())
	}
	return err
}

// riskOfRemovedKept is how long the mark of a removed device is kept when its name is not permitted again: long past
// any Edge that has not heard of the removal, and well before the inventory forgets it (90 days) and the name is free.
const riskOfRemovedKept = 30 * 24 * time.Hour

func clearRisksOfRemoved(ctx context.Context, overlay *revocation.HighRiskOverlay, devices deviceRuntimeStore, ledger *enrolledinventory.Ledger, now time.Time) error {
	defer overlay.HoldDeviceRegistrations()()
	marks, _, err := overlay.CheckedSnapshot()
	if err != nil {
		return err
	}
	for id := range marks {
		removed, ok := deviceRemoved(ledger, id)
		at, err := time.Parse(time.RFC3339, removed.RemovedAt)
		if !ok || err != nil || now.Sub(at) < riskOfRemovedKept {
			continue
		}
		if err := endRiskOfRemoved(ctx, overlay, devices, removed); err != nil {
			return err
		}
	}
	return nil
}

func keepClearingRisksOfRemoved(ctx context.Context, overlay *revocation.HighRiskOverlay, devices deviceRuntimeStore, ledger *enrolledinventory.Ledger, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		if cpLeaderElectorInstance == nil || cpLeaderElectorInstance.IsLeader() {
			if err := clearRisksOfRemoved(captureCPWriteLease(ctx), overlay, devices, ledger, time.Now()); err != nil {
				log.Printf("device_risk_of_removed: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
