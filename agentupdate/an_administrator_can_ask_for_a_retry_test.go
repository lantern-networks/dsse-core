package agentupdate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// an_administrator_can_ask_for_a_retry_test.go — the Console's "try again" for one device (2026-12-08, sa.lab051:
// three refusals caused by the lab's own observer poisoned a release that had nothing wrong with it, and the only
// way out was to publish another version).

func retryAt(version string, at time.Time) PlanRetry {
	return PlanRetry{Version: version, RequestedAt: at.UTC().Format(time.RFC3339)}
}

func poisonedJournal(version string) *Journal {
	j := NewJournal()
	j.Begin(version, "0.1.0", jNow)
	for i := 0; i < DefaultMaxAttempts; i++ {
		j.RecordFailure("the hold could not be placed", DefaultMaxAttempts, jNow)
	}
	j.MarkOutcomeReported()
	return j
}

func TestARetryClearsAVersionPoisonedByFailures(t *testing.T) {
	j := poisonedJournal("0.2.0")
	changed, why := j.HonourRetry(retryAt("0.2.0", jNow.Add(time.Hour)), jNow.Add(time.Hour))
	if !changed {
		t.Fatalf("a retry of a version poisoned by failures was not honoured: %s", why)
	}
	if poisoned, _ := j.IsPoisoned("0.2.0"); poisoned || j.Failures["0.2.0"] != 0 {
		t.Fatalf("the retry left the version poisoned (%v) or its failures counted (%d)", poisoned, j.Failures["0.2.0"])
	}
	// The old failure was already reported; honouring a retry must not make it look owed again.
	if j.OwesOutcomeReport() {
		t.Fatal("honouring a retry made the device report the old failure a second time")
	}
	if j.Phase == PhaseFailed {
		t.Fatal("the attempt being retried is still recorded as failed")
	}
}

func TestTheSameRetryIsHonouredOnce(t *testing.T) {
	j := poisonedJournal("0.2.0")
	req := retryAt("0.2.0", jNow.Add(time.Hour))
	if changed, _ := j.HonourRetry(req, jNow.Add(time.Hour)); !changed {
		t.Fatal("the first retry was not honoured")
	}
	// It fails three more times; the plan still carries the same request.
	for i := 0; i < DefaultMaxAttempts; i++ {
		j.RecordFailure("again", DefaultMaxAttempts, jNow.Add(2*time.Hour))
	}
	if changed, _ := j.HonourRetry(req, jNow.Add(3*time.Hour)); changed {
		t.Fatal("the same request cleared the version a second time — a version that keeps failing could never stay poisoned")
	}
	if poisoned, _ := j.IsPoisoned("0.2.0"); !poisoned {
		t.Fatal("the version is not poisoned after failing again")
	}
	if changed, _ := j.HonourRetry(retryAt("0.2.0", jNow.Add(4*time.Hour)), jNow.Add(4*time.Hour)); !changed {
		t.Fatal("a newer request was not honoured")
	}
	if changed, _ := j.HonourRetry(retryAt("0.2.0", jNow.Add(30*time.Minute)), jNow.Add(5*time.Hour)); changed {
		t.Fatal("an OLDER request than one already acted on was honoured")
	}
}

// Shin's decision, 2026-12-08: a version this device rolled back from is not undone by a retry.
func TestARetryDoesNotUndoARollback(t *testing.T) {
	j := NewJournal()
	j.Refuse("0.2.0", "rolled back to 0.1.0 on 2026-12-08 by an operator; this device will not take 0.2.0 again")
	changed, why := j.HonourRetry(retryAt("0.2.0", jNow.Add(time.Hour)), jNow.Add(time.Hour))
	if changed {
		t.Fatal("a retry undid a rollback")
	}
	if poisoned, _ := j.IsPoisoned("0.2.0"); !poisoned {
		t.Fatal("the version rolled back from is no longer refused")
	}
	if !strings.Contains(why, "new release") {
		t.Errorf("the refusal does not say what to do instead: %q", why)
	}
	// And a version that FAILED and was then rolled back from is a rollback.
	k := poisonedJournal("0.3.0")
	k.Refuse("0.3.0", "rolled back to 0.1.0 by an operator")
	if changed, _ := k.HonourRetry(retryAt("0.3.0", jNow.Add(time.Hour)), jNow.Add(time.Hour)); changed {
		t.Fatal("a retry undid a rollback of a version that had also failed")
	}
}

func TestRunActsOnTheRetryBeforeReadingThePoison(t *testing.T) {
	p := readyPlatform()
	j := poisonedJournal(goodManifest().Version)
	cfg := runCfg()
	cfg.Retry = &PlanRetry{Version: goodManifest().Version, RequestedAt: jNow.Add(time.Minute).UTC().Format(time.RFC3339)}
	rec := &recorder{}
	out, err := Run(j, goodManifest(), cfg, p, rec.save, jNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if out.Action == ActionRefused && strings.Contains(out.Reason, "poisoned") {
		t.Fatalf("Run refused a version the administrator asked to retry: %s", out.Reason)
	}
	if len(p.calls) == 0 {
		t.Fatalf("the retried version was not attempted (%s: %s)", out.Action, out.Reason)
	}
	if len(rec.phases) == 0 {
		t.Fatal("the honoured retry was not saved before the attempt went on")
	}
}

func TestARehearsalDoesNotSpendTheRetry(t *testing.T) {
	j := poisonedJournal(goodManifest().Version)
	// A retry of another version was acted on before, so the map exists — a rehearsal that shared it with the
	// caller's journal would write into it.
	j.RetriesHonoured = map[string]string{"0.0.9": jNow.UTC().Format(time.RFC3339)}
	cfg := runCfg()
	cfg.DryRun = true
	cfg.Retry = &PlanRetry{Version: goodManifest().Version, RequestedAt: jNow.Add(time.Minute).UTC().Format(time.RFC3339)}
	if _, err := Run(j, goodManifest(), cfg, readyPlatform(), (&recorder{}).save, jNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if poisoned, _ := j.IsPoisoned(goodManifest().Version); !poisoned || len(j.RetriesHonoured) != 1 {
		t.Fatalf("a dry run spent the administrator's retry (poisoned %v, honoured %v)", poisoned, j.RetriesHonoured)
	}
}

func TestAnUnsavableRetryStopsThePass(t *testing.T) {
	j := poisonedJournal(goodManifest().Version)
	cfg := runCfg()
	cfg.Retry = &PlanRetry{Version: goodManifest().Version, RequestedAt: jNow.Add(time.Minute).UTC().Format(time.RFC3339)}
	p := readyPlatform()
	_, err := Run(j, goodManifest(), cfg, p, func(*Journal) error { return errors.New("disk full") }, jNow.Add(time.Hour))
	if err == nil || len(p.calls) != 0 {
		t.Fatalf("a retry that could not be recorded was acted on (err %v, calls %v)", err, p.calls)
	}
}

func TestAPlanCarriesARetryOnlyWhenItIsWellFormed(t *testing.T) {
	good := `{"schema_version":"` + RolloutPlanSchema + `","frozen":false,"retry":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z"}}`
	p, err := DecodeRolloutPlan([]byte(good))
	if err != nil || p.Retry == nil || p.Retry.Version != "0.5.4" {
		t.Fatalf("a well-formed retry was not read: %+v %v", p.Retry, err)
	}
	for name, body := range map[string]string{
		"no version":    `{"schema_version":"` + RolloutPlanSchema + `","frozen":false,"retry":{"version":" ","requested_at":"2026-12-08T10:00:00Z"}}`,
		"bad time":      `{"schema_version":"` + RolloutPlanSchema + `","frozen":false,"retry":{"version":"0.5.4","requested_at":"yesterday"}}`,
		"unknown field": `{"schema_version":"` + RolloutPlanSchema + `","frozen":false,"retry":{"version":"0.5.4","requested_at":"2026-12-08T10:00:00Z","all":true}}`,
	} {
		if _, err := DecodeRolloutPlan([]byte(body)); err == nil {
			t.Errorf("%s: a malformed retry was accepted", name)
		}
	}
}

func TestPlanAcceptsNamesFieldsExactly(t *testing.T) {
	for accepts, want := range map[string]bool{"retry": true, "window, retry": true, "": false, "retryall": false, "noretry": false} {
		if got := PlanAccepts(accepts, PlanAcceptsRetry); got != want {
			t.Errorf("PlanAccepts(%q) = %v, want %v", accepts, got, want)
		}
	}
}

// A retry starts an install, so the plan carrying it must be one that may start this device — and it must be
// addressed to this device by name.
func TestARetryIsTakenOnlyFromAPlanThatMayStartThisDevice(t *testing.T) {
	now := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	base := func() RolloutPlan {
		return RolloutPlan{SchemaVersion: RolloutPlanSchema, DeviceIdentity: "laptop-1", TargetVersion: "0.5.4",
			GeneratedAt: now.Add(-time.Minute).Format(time.RFC3339),
			Retry:       &PlanRetry{Version: "0.5.4", RequestedAt: now.Add(-2 * time.Minute).Format(time.RFC3339)}}
	}
	exp := RolloutExpectation{Version: "0.5.4", DeviceIdentity: "laptop-1", MaxAge: time.Hour}
	if r, err := decideRollout(base(), "plan.json", now, exp, "test"); err != nil || r.Retry == nil {
		t.Fatalf("a current plan addressed to this device did not carry its retry: %+v %v", r.Retry, err)
	}
	cases := map[string]func(*RolloutPlan, *RolloutExpectation){
		"another device":         func(p *RolloutPlan, _ *RolloutExpectation) { p.DeviceIdentity = "laptop-2" },
		"names no device":        func(p *RolloutPlan, _ *RolloutExpectation) { p.DeviceIdentity = "" },
		"another release's wave": func(p *RolloutPlan, _ *RolloutExpectation) { p.TargetVersion = "0.5.3" },
		// Fourteenth review, R14-3: a retry of another release than the one offered would clear a version
		// nobody is offering and leave the offered one poisoned.
		"a retry of another release": func(p *RolloutPlan, _ *RolloutExpectation) { p.Retry.Version = "0.5.3" },
		"stale": func(p *RolloutPlan, _ *RolloutExpectation) {
			p.GeneratedAt = now.Add(-2 * time.Hour).Format(time.RFC3339)
		},
		"device unknown here":    func(_ *RolloutPlan, e *RolloutExpectation) { e.DeviceIdentity = "" },
		"neither names a device": func(p *RolloutPlan, e *RolloutExpectation) { p.DeviceIdentity, e.DeviceIdentity = "", "" },
	}
	for name, mutate := range cases {
		p, e := base(), exp
		mutate(&p, &e)
		if r, _ := decideRollout(p, "plan.json", now, e, "test"); r.Retry != nil {
			t.Errorf("%s: a plan that may not start this device handed it a retry", name)
		}
	}
}

// ★ THE SECOND STOP IS REPORTED TOO (fourteenth review, R14-11). A standing refusal is reported once per version
// and reason. After a retry, the same failure three more times wrote the same reason — so the device stopped
// trying a second time and the Console was never told. The poison reason names the retry it follows.
func TestASecondPoisoningAfterARetryIsADifferentRefusal(t *testing.T) {
	now := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	poison := func(j *Journal) {
		j.Begin("0.5.4", "0.5.3", now)
		for i := 0; i < DefaultMaxAttempts; i++ {
			j.RecordFailure("the installer failed", DefaultMaxAttempts, now)
		}
		j.Enter(PhaseIdle, now)
	}
	refusal := func(j *Journal) string {
		out, err := Run(j, Manifest{Version: "0.5.4"}, Config{}, nil, func(*Journal) error { return nil }, now)
		if err != nil || out.Action != ActionRefused {
			t.Fatalf("not refused: %+v %v", out, err)
		}
		return RefusalFingerprint("0.5.4", out.Reason)
	}
	j := NewJournal()
	poison(j)
	first := refusal(j)
	if again := refusal(j); again != first {
		t.Fatal("the same standing refusal changed between passes, so it would be reported on every pass")
	}
	if cleared, why := j.HonourRetry(PlanRetry{Version: "0.5.4", RequestedAt: now.Add(time.Minute).Format(time.RFC3339)}, now); !cleared {
		t.Fatalf("the retry was not honoured: %s", why)
	}
	poison(j)
	second := refusal(j)
	if second == first {
		t.Fatal("the stop after a retry is the same refusal as the first, so it is never reported")
	}
	if !RefusalCanBeRetried(fmt.Sprintf("0.5.4"+poisonedRefusalMarker+"%s", j.Poisoned["0.5.4"])) {
		t.Fatal("the second poisoning can no longer be retried from the Console")
	}
}
