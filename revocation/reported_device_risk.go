package revocation

import "strings"

// ReplaceSyncedKeeping replaces the device marks from the control plane's set, except that a mark this node raised
// and the control plane has not yet been seen to hold is kept, at the higher of the two severities.
func (o *HighRiskOverlay) ReplaceSyncedKeeping(devices, unreported map[string]string) {
	merged := foldDeviceMarks(devices)
	for id, severity := range foldDeviceMarks(unreported) {
		if CoversRisk(severity, merged[id]) {
			merged[id] = severity
		}
	}
	o.ReplaceSynced(merged)
}

// CoversRisk reports whether held is at least as severe as wanted.
func CoversRisk(held, wanted string) bool {
	return riskRank(strings.ToLower(strings.TrimSpace(held))) >= riskRank(strings.ToLower(strings.TrimSpace(wanted)))
}
