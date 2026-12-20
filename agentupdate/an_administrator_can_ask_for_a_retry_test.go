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
	changed, why := j.HonourRetry(retryAt("0.2.0", jNow.Add(time.Hour)), "0.2.0", jNow.Add(time.Hour))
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
	if changed, _ := j.HonourRetry(req, "0.2.0", jNow.Add(time.Hour)); !changed {
		t.Fatal("the first retry was not honoured")
	}
	// It fails three more times; the plan still carries the same request.
	for i := 0; i < DefaultMaxAttempts; i++ {
		j.RecordFailure("again", DefaultMaxAttempts, jNow.Add(2*time.Hour))
	}
	if changed, _ := j.HonourRetry(req, "0.2.0", jNow.Add(3*time.Hour)); changed {
		t.Fatal("the same request cleared the version a second time — a version that keeps failing could never stay poisoned")
	}
	if poisoned, _ := j.IsPoisoned("0.2.0"); !poisoned {
		t.Fatal("the version is not poisoned after failing again")
	}
	if changed, _ := j.HonourRetry(retryAt("0.2.0", jNow.Add(4*time.Hour)), "0.2.0", jNow.Add(4*time.Hour)); !changed {
		t.Fatal("a newer request was not honoured")
	}
	if changed, _ := j.HonourRetry(retryAt("0.2.0", jNow.Add(30*time.Minute)), "0.2.0", jNow.Add(5*time.Hour)); changed {
		t.Fatal("an OLDER request than one already acted on was honoured")
	}
}

// The product decision of 2026-12-08: a version this device rolled back from is not undone by a retry.
func TestARetryDoesNotUndoARollback(t *testing.T) {
	j := NewJournal()
	j.Refuse("0.2.0", "rolled back to 0.1.0 on 2026-12-08 by an operator; this device will not take 0.2.0 again")
	changed, why := j.HonourRetry(retryAt("0.2.0", jNow.Add(time.Hour)), "0.2.0", jNow.Add(time.Hour))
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
	if changed, _ := k.HonourRetry(retryAt("0.3.0", jNow.Add(time.Hour)), "0.3.0", jNow.Add(time.Hour)); changed {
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

// ★ ONE RELEASE, A BUILD IDENTIFIER PER PLATFORM (fifteenth review, R14-3). The Windows and macOS artifacts of
// 0.5.2 carry different build identifiers. This Windows device failed its own build three times; the request it
// is handed names the macOS build of the same release. It used to accept the request, clear the macOS label it had
// never failed, spend the request, and go on refusing the Windows build.
func TestARetryInAnotherPlatformsWordsClearsThisDevicesOwnBuild(t *testing.T) {
	const windowsBuild, macOSBuild = "0.5.2+0123abcd", "0.5.2+20261210093000"
	m := goodManifest()
	m.Version = windowsBuild

	// The journal on its own: accepted for the release, and what it clears is the label this device recorded.
	j := poisonedJournal(windowsBuild)
	if changed, why := j.HonourRetry(retryAt(macOSBuild, jNow.Add(time.Hour)), windowsBuild, jNow.Add(time.Hour)); !changed {
		t.Fatalf("a retry naming another platform's build of the offered release was not honoured: %s", why)
	}
	if poisoned, why := j.IsPoisoned(windowsBuild); poisoned || j.Failures[windowsBuild] != 0 {
		t.Fatalf("the retry left this device's own build refused (%q) or its failures counted (%d)", why, j.Failures[windowsBuild])
	}
	if _, spent := j.RetriesHonoured[windowsBuild]; !spent {
		t.Fatalf("the request was not recorded against the build it cleared: %v", j.RetriesHonoured)
	}
	// Another release is still not this one, in any build's words.
	k := poisonedJournal(windowsBuild)
	if changed, _ := k.HonourRetry(retryAt("0.5.3+0123abcd", jNow.Add(time.Hour)), windowsBuild, jNow.Add(time.Hour)); changed {
		t.Fatal("a retry of another release cleared the offered one")
	}

	// And through Run, the way the updater meets it: the plan's request in the macOS label, the Windows manifest.
	p := readyPlatform()
	r := poisonedJournal(windowsBuild)
	cfg := runCfg()
	cfg.Retry = &PlanRetry{Version: macOSBuild, RequestedAt: jNow.Add(time.Minute).UTC().Format(time.RFC3339)}
	out, err := Run(r, m, cfg, p, (&recorder{}).save, jNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if out.Action == ActionRefused {
		t.Fatalf("the Windows build is still refused after the administrator's retry: %s", out.Reason)
	}
	if len(p.calls) == 0 {
		t.Fatalf("the retried build was not attempted (%s: %s)", out.Action, out.Reason)
	}
}

// A version this device rolled back from stays refused, also when the rollback recorded it under the build the
// device was running and the manifest offers the release in other words.
func TestARetryDoesNotUndoARollbackRecordedUnderAnotherBuild(t *testing.T) {
	const runningBuild, offered = "0.2.0+0123abcd", "0.2.0"
	j := NewJournal()
	j.Refuse(runningBuild, "rolled back to 0.1.0 by an operator")
	if changed, _ := j.HonourRetry(retryAt(offered, jNow.Add(time.Hour)), offered, jNow.Add(time.Hour)); changed {
		t.Fatal("a retry was recorded as honoured for a release this device rolled back from")
	}
	cfg := runCfg()
	cfg.Retry = &PlanRetry{Version: offered, RequestedAt: jNow.Add(2 * time.Hour).UTC().Format(time.RFC3339)}
	p := readyPlatform()
	out, err := Run(j, goodManifest(), cfg, p, (&recorder{}).save, jNow.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if out.Action != ActionRefused || len(p.calls) != 0 {
		t.Fatalf("the release rolled back from was attempted after a retry (%s: %s, calls %v)", out.Action, out.Reason, p.calls)
	}
	if poisoned, why := j.IsPoisoned(offered); !poisoned || strings.HasPrefix(why, poisonedByFailuresPrefix) {
		t.Fatalf("the rollback's refusal did not survive the retry: poisoned=%v why=%q", poisoned, why)
	}
	if len(j.RetriesHonoured) != 0 {
		t.Fatalf("a retry that changed nothing was recorded as acted on: %v", j.RetriesHonoured)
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
	if cleared, why := j.HonourRetry(PlanRetry{Version: "0.5.4", RequestedAt: now.Add(time.Minute).Format(time.RFC3339)}, "0.5.4", now); !cleared {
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
