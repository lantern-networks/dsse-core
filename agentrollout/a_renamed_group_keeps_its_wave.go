package agentrollout

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// A wave names its device group by the group's NAME, as a device's groups are given to AssignmentFor. Renaming the
// group in the device-group registry used to leave the wave on the old name: the group's devices stopped matching
// it and fell to the default or the slowest wave, so the release reached them on a different day than the schedule
// said, and nothing told anyone. Deleting the group left the wave waiting for a group of that name, to apply again
// to whatever group was given the name next. The registry asks these two questions before it renames or deletes.

// sameWaveGroup is the relation AssignmentFor matches a device's group to a wave with.
func sameWaveGroup(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// WavesNamingGroupChecked lists, as written in the schedule, the waves of an organization's rollout schedule that
// name the device group. A store that cannot be read is an error, never "no wave names it".
func (s *AgentRolloutStore) WavesNamingGroupChecked(tenantID, group string) ([]string, error) {
	if s == nil || strings.TrimSpace(group) == "" {
		return nil, nil
	}
	plans, err := s.SnapshotChecked()
	if err != nil {
		return nil, err
	}
	return wavesNaming(plans[strings.TrimSpace(tenantID)], group), nil
}

func wavesNaming(plan AgentRolloutPlan, group string) []string {
	if plan.Waves == nil {
		return nil
	}
	var out []string
	for _, w := range plan.Waves.Waves {
		if sameWaveGroup(w.Group, group) {
			out = append(out, strings.TrimSpace(w.Group))
		}
	}
	return out
}

// RenameWaveGroupContext moves the waves of an organization's schedule that name the device group `from` onto the
// name `to`, and persists the result before returning, like every other write here. Nothing else in the plan
// changes: not the halt, not its reason, not the window. It returns the plan before and after, and how many waves
// were moved; when none name `from`, nothing is written.
//
// A schedule the rename would make invalid — `to` already has a wave of its own — is refused and nothing is
// written, because an invalid schedule reaches devices as a halted fleet.
func (s *AgentRolloutStore) RenameWaveGroupContext(ctx context.Context, tenantID, from, to string, now time.Time) (before, after AgentRolloutPlan, renamed int, err error) {
	to = strings.TrimSpace(to)
	if s == nil || strings.TrimSpace(from) == "" || to == "" {
		return AgentRolloutPlan{}, AgentRolloutPlan{}, 0, nil
	}
	// Read first, so a rename that touches no wave writes nothing.
	named, err := s.WavesNamingGroupChecked(tenantID, from)
	if err != nil || len(named) == 0 {
		return AgentRolloutPlan{}, AgentRolloutPlan{}, 0, err
	}
	key := strings.TrimSpace(tenantID)
	var invalid error
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.mutateLocked(ctx, func(candidate map[string]AgentRolloutPlan) {
		before = clonePlan(candidate[key])
		renamed = 0
		if before.Waves == nil {
			after = clonePlan(before)
			return
		}
		next := clonePlan(before)
		for i := range next.Waves.Waves {
			if sameWaveGroup(next.Waves.Waves[i].Group, from) {
				next.Waves.Waves[i].Group = to
				renamed++
			}
		}
		if renamed == 0 {
			after = clonePlan(before)
			return
		}
		if verr := next.Waves.Validate(); verr != nil {
			invalid = fmt.Errorf("wave schedule after renaming %q to %q: %w", strings.TrimSpace(from), to, verr)
			renamed = 0
			after = clonePlan(before)
			return
		}
		next.UpdatedAt = now.UTC().Format(time.RFC3339)
		candidate[key] = clonePlan(next)
		after = next
	})
	if err != nil {
		return AgentRolloutPlan{}, AgentRolloutPlan{}, 0, err
	}
	if invalid != nil {
		return before, before, 0, invalid
	}
	return before, after, renamed, nil
}
