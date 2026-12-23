package revocation

import (
	"context"
	"fmt"
	"strings"
)

// A device's risk ends when the device is removed, and at nothing less: a block, a renewed certificate or a
// permission to enrol a device again that was not removed keeps it.
//
// The marks are kept by name. What keeps the next device of a name from being given the last one's risk is an order,
// not a record of whose each mark is: the inventory remembers a removal, no device can hold the name while it does,
// and the one act that lifts it takes the mark off first, or is refused. Whoever does any of these holds
// HoldDeviceRegistrations meanwhile.

// HoldDeviceRegistrations keeps the removals of devices, their lifting and the reports of a device's risk from
// overlapping. The caller asks the inventory while it holds this, and calls release when it is done.
func (o *HighRiskOverlay) HoldDeviceRegistrations() (release func()) {
	if o == nil {
		return func() {}
	}
	o.registrationsMu.Lock()
	return o.registrationsMu.Unlock
}

// AcceptReportedDeviceRisk is the authority taking a severity an Edge raised. The caller holds
// HoldDeviceRegistrations and has found the reported registration standing. It never lowers a mark, and on a shared
// store it is saved, under the caller's write lease, before it is published.
func (o *HighRiskOverlay) AcceptReportedDeviceRisk(ctx context.Context, deviceID, severity string) (held string, changed bool, err error) {
	id := NormalizeDeviceID(deviceID)
	severity = strings.ToLower(strings.TrimSpace(severity))
	if id == "" || riskRank(severity) == 0 {
		return "", false, fmt.Errorf("invalid reported device risk")
	}
	handled, err := o.changeRiskContext(ctx, func(f *highRiskOverlayStateFile) {
		held, changed = f.Devices[id], false
		if riskRank(severity) > riskRank(held) {
			f.Devices[id] = severity
			held, changed = severity, true
		}
	})
	if !handled {
		result, err := o.RaiseDeviceRisk(id, severity)
		return result.Severity, result.Changed, err
	}
	return held, changed && err == nil, err
}
