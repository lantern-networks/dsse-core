package enrolledinventory

import (
	"context"
	"errors"
	"maps"
	"strings"
	"time"
)

// An OS a device reported, kept with the registration it was reported under (Entry.ReportedOS).
//
// ★★ WHAT A DEVICE SAID OF ITS OS IS TOLD BY THE REGISTRATION IT SAID IT UNDER (review R8-2 of 0.5.2). A report
// named a device and an organization only, so a report made before the device was removed and made again, or
// permitted to enrol again, read as one of the registration that stood when it was read — a history row of the
// earlier one put a device back into an allow its new registration was not in. The node that hears a report now
// names the registration its ledger holds for the device at that moment, and the report is kept only for that
// registration: a report that arrives late, of a registration that has ended, is of nothing here.

// OSReport is what a device said its OS was: for the organization, the registration and the permission to enrol
// again that the node that heard it held for the device when it said it.
type OSReport struct {
	Identity         string
	TenantID         string
	Registration     string
	ReenrolmentNonce int
	// OS is the OS as groups choose by it ("macos", "windows").
	OS string
	At time.Time
}

// of reports whether the report is of the registration e is now, of a device e's organization holds, enabled.
func (r OSReport) of(e Entry) bool {
	tenant := strings.TrimSpace(r.TenantID)
	return tenant != "" && !e.isTombstone() && e.Enabled && e.IsEndpoint() && strings.TrimSpace(e.TenantID) == tenant &&
		e.Registration == r.Registration && e.ReenrolmentNonce == r.ReenrolmentNonce
}

// DecidedOS is the OS decided for the registration e is now, in the organization tenant, and when the device
// reported it: "" when none was, or when what was decided was of another organization, registration or permission
// to enrol again.
func (e Entry) DecidedOS(tenant string) (string, time.Time) {
	tenant = strings.TrimSpace(tenant)
	if e.ReportedOS == "" || e.isTombstone() || tenant == "" || strings.TrimSpace(e.TenantID) != tenant ||
		e.ReportedOSTenant != tenant || e.ReportedOSRegistration != e.Registration || e.ReportedOSNonce != e.ReenrolmentNonce {
		return "", time.Time{}
	}
	at, _ := time.Parse(time.RFC3339Nano, e.ReportedOSAt)
	return e.ReportedOS, at
}

// ServiceWasADeviceOfThisRegistration reports whether e is a service that was a device under the registration it
// is now (Entry.ServiceWasADevice).
func (e Entry) ServiceWasADeviceOfThisRegistration() bool {
	return e.ServiceWasADevice && !e.IsEndpoint() && !e.isTombstone() && e.ServiceWasADeviceOf == e.Registration
}

// reportedOSHolds is the check of the stored OS: all of it, or none of it.
func (e Entry) reportedOSHolds() bool {
	if e.ReportedOS == "" {
		return e.ReportedOSAt == "" && e.ReportedOSTenant == "" && e.ReportedOSRegistration == "" && e.ReportedOSNonce == 0
	}
	if _, err := time.Parse(time.RFC3339Nano, e.ReportedOSAt); err != nil {
		return false
	}
	for _, c := range e.ReportedOS {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return len(e.ReportedOS) <= 32 && strings.TrimSpace(e.ReportedOSTenant) == e.ReportedOSTenant && e.ReportedOSTenant != "" &&
		(e.ReportedOSRegistration == "" || isMark(e.ReportedOSRegistration)) && e.ReportedOSNonce >= 0
}

// RecordReportedOS keeps each report that is of the registration a device is now, in the organization it is in, and
// says another OS than the one decided for that registration — or the first — unless an earlier one decided it
// later. All in one write. Returns the reports kept, which on an error are those this ledger now holds: none when
// the store refused the write; and alone, when the write changed nothing this ledger holds but their OS — so the
// version it moved stands for them alone, and nothing else was taken from the store with them.
//
// Only a ledger that does not follow a control plane decides; the caller asks.
func (l *Ledger) RecordReportedOS(ctx context.Context, reports []OSReport) (kept []OSReport, alone bool, err error) {
	if l == nil || len(reports) == 0 {
		return nil, false, nil
	}
	// What is held decides first, so that a device saying again what was decided writes nothing.
	l.mu.Lock()
	reported := map[string]Entry{}
	for _, r := range reports {
		k := NormalizeIdentity(r.Identity)
		if e, ok := l.entries[k]; ok {
			reported[k] = e
		}
	}
	wanted, _ := l.privateCopyLocked(reported, nil).recordReportedOSLocked(reports)
	l.mu.Unlock()
	if len(wanted) == 0 {
		return nil, false, nil
	}
	alone = true
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		if c != l {
			// A private copy of what the shared store holds, written whole once this returns. This ledger's lock is
			// held: what it holds is what the store held, or the store brings something else with the write.
			alone = maps.Equal(c.entries, l.entries) && maps.Equal(c.groups, l.groups)
			if kept, _ = c.recordReportedOSLocked(wanted); len(kept) == 0 {
				return errNothingToKeep
			}
			return nil
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.writtenLater {
			return ErrWrittenByALaterRelease
		}
		var before map[string]Entry
		kept, before = c.recordReportedOSLocked(wanted)
		if len(kept) == 0 {
			return nil
		}
		c.generation.Add(1)
		err := c.saveInPlaceLocked(func() {
			for k, e := range before {
				c.entries[k] = e
			}
		})
		if err != nil && refusedByTheStore(err) {
			kept = nil
		}
		return err
	})
	if errors.Is(err, errNothingToKeep) {
		return nil, false, nil
	}
	if shared && err != nil {
		kept = nil
	}
	return kept, alone && len(kept) > 0, err
}

// errNothingToKeep ends a shared write that, against what the store holds, changes nothing.
var errNothingToKeep = errors.New("no report changes what the store holds")

// recordReportedOSLocked is the change itself, on what is held. Returns the reports kept and what each entry they
// changed held before.
func (l *Ledger) recordReportedOSLocked(reports []OSReport) ([]OSReport, map[string]Entry) {
	var kept []OSReport
	before := map[string]Entry{}
	for _, r := range reports {
		k := NormalizeIdentity(r.Identity)
		e, ok := l.entries[k]
		if !ok || r.OS == "" || !r.of(e) || l.isBeingRetiredLocked(e.TenantID) {
			continue
		}
		if os, at := e.DecidedOS(r.TenantID); os == r.OS || (os != "" && r.At.Before(at)) {
			continue
		}
		if _, changed := before[k]; !changed {
			before[k] = e
		}
		e.ReportedOS, e.ReportedOSAt = r.OS, r.At.UTC().Format(time.RFC3339Nano)
		e.ReportedOSTenant, e.ReportedOSRegistration, e.ReportedOSNonce = strings.TrimSpace(e.TenantID), e.Registration, e.ReenrolmentNonce
		l.entries[k] = e
		kept = append(kept, r)
	}
	return kept, before
}
