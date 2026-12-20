package agentupdate

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// preflightRecord is what a refusing installer left behind, as the platform reads it.
type preflightRecord struct {
	version, code string
	at            time.Time
}

// preflightRefusingPlatform is a platform whose installer can refuse before changing anything and say so. It applies the
// same binding the macOS platform does (the release, and a time no earlier than since), so what these tests
// prove is that the runner asks with the right target and the right since — and what it does with the answer.
type preflightRefusingPlatform struct {
	*fakePlatform
	record *preflightRecord
	// refuseEveryInstall makes every launched installer refuse, as a Mac that needs a restart does, at clock.
	refuseEveryInstall bool
	clock              time.Time

	asked    []string
	events   *[]string
	clearErr error
}

func (r *preflightRefusingPlatform) Execute(m Manifest) error {
	err := r.fakePlatform.Execute(m)
	if err == nil && r.refuseEveryInstall {
		r.record = &preflightRecord{version: m.Version, code: "pending_system_extensions", at: r.clock}
	}
	return err
}

func (r *preflightRefusingPlatform) PreflightRefusal(target string, since time.Time) (string, bool) {
	r.asked = append(r.asked, target+"@"+since.UTC().Format(time.RFC3339))
	if r.record == nil || !SameVersion(r.record.version, target) || r.record.at.Before(since) {
		return "", false
	}
	return r.record.code, true
}

func (r *preflightRefusingPlatform) ClearPreflightRefusal() error {
	if r.events != nil {
		*r.events = append(*r.events, "clear")
	}
	if r.clearErr != nil {
		return r.clearErr
	}
	r.record = nil
	return nil
}

var _ PreflightRefusals = (*preflightRefusingPlatform)(nil)

func newRefusingPlatform(events *[]string) *preflightRefusingPlatform {
	p := &preflightRefusingPlatform{fakePlatform: readyPlatform(), events: events}
	p.disarmWant = false // a Mac never takes steering down for an install
	return p
}

// executingSince is an attempt at the offered version that was recorded at started and handed to the installer at
// handedOver, and has not been heard from since.
func executingSince(started, handedOver time.Time) *Journal {
	j := NewJournal()
	j.Begin(goodManifest().Version, "0.1.0", started)
	j.Enter(PhaseExecuting, handedOver)
	return j
}

func savingInto(events *[]string) func(*Journal) error {
	return func(j *Journal) error { *events = append(*events, "save:"+string(j.Phase)); return nil }
}

// An installer that refused before changing anything, for a condition of the device, is not counted against the
// release: the attempt is failed, the reason says why, and the record is removed only once the journal holds it.
func TestAnInstallerThatRefusedBeforeChangingAnythingIsNotCounted(t *testing.T) {
	v := goodManifest().Version
	var events []string
	p := newRefusingPlatform(&events)
	handedOver := jNow.Add(-time.Hour)
	p.record = &preflightRecord{version: v, code: "pending_system_extensions", at: handedOver.Add(5 * time.Second)}
	j := executingSince(handedOver.Add(-2*time.Hour), handedOver)

	out, err := Run(j, goodManifest(), runCfg(), p, savingInto(&events), jNow)
	if err != nil {
		t.Fatal(err)
	}
	if j.Failures[v] != 0 || j.Phase != PhaseFailed {
		t.Fatalf("failures=%d phase=%s, want 0 and failed", j.Failures[v], j.Phase)
	}
	if poisoned, _ := j.IsPoisoned(v); poisoned {
		t.Fatal("a refusal for a condition of the device poisoned the release")
	}
	for _, want := range []string{"refused before changing anything", "pending_system_extensions", "NOT counted"} {
		if !strings.Contains(out.Reason, want) {
			t.Fatalf("the outcome does not say %q: %q", want, out.Reason)
		}
	}
	for _, wrong := range []string{"Counted against", "NETWORK must be checked"} {
		if strings.Contains(out.Reason, wrong) {
			t.Fatalf("the outcome says %q of an installer that changed nothing: %q", wrong, out.Reason)
		}
	}
	// --status prints the last failure, and the outcome the Console receives is built from it.
	if !strings.Contains(j.LastFailureReason, "pending_system_extensions") || !j.OwesOutcomeReport() {
		t.Fatalf("last failure %q, owes a report=%v: the Console would not hear why", j.LastFailureReason, j.OwesOutcomeReport())
	}
	// Asked about THIS attempt: its release, and the moment its installer was handed over.
	if want := []string{v + "@" + handedOver.UTC().Format(time.RFC3339)}; strings.Join(p.asked, ",") != strings.Join(want, ",") {
		t.Fatalf("asked %v, want %v", p.asked, want)
	}
	if strings.Join(events, ",") != "save:failed,clear" {
		t.Fatalf("events %v: the record must be removed after the journal is saved", events)
	}
}

// A Mac that needs a restart refuses every install; the release is tried again each time and never poisoned.
func TestInstallersThatRefuseBeforeChangingAnythingNeverPoison(t *testing.T) {
	v := goodManifest().Version
	p := newRefusingPlatform(nil)
	p.refuseEveryInstall = true
	j := NewJournal()
	for i := 0; i < 7; i++ {
		p.clock = jNow.Add(time.Duration(i) * 30 * time.Minute)
		if _, err := Run(j, goodManifest(), runCfg(), p, func(*Journal) error { return nil }, p.clock); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	if poisoned, why := j.IsPoisoned(v); poisoned || j.Failures[v] != 0 {
		t.Fatalf("poisoned=%v (%s) failures=%d after installers that refused for a condition of the device",
			poisoned, why, j.Failures[v])
	}
	if n := strings.Count(strings.Join(p.calls, ","), "execute"); n != 4 {
		t.Fatalf("execute ran %d times, want 4: every other pass closes the attempt, the next tries again", n)
	}

	// For contrast, the same platform with an installer that ran, refused nothing and did not land: counted, and
	// the third poisons — exactly as on a platform that keeps no record at all.
	q := newRefusingPlatform(nil)
	k := NewJournal()
	for i := 0; i < 7; i++ {
		if _, err := Run(k, goodManifest(), runCfg(), q, func(*Journal) error { return nil },
			jNow.Add(time.Duration(i)*30*time.Minute)); err != nil {
			t.Fatalf("contrast pass %d: %v", i, err)
		}
	}
	if poisoned, why := k.IsPoisoned(v); !poisoned || !strings.HasPrefix(why, poisonedByFailuresPrefix) {
		t.Fatalf("an installer that did not land and left no refusal was not counted: poisoned=%v %q", poisoned, why)
	}
}

// A record that cannot be bound to this attempt excuses nothing: another release's, one older than the moment the
// installer was handed over (though younger than when the attempt was recorded), and any record at all when the
// journal cannot say when its installer began. Each is still removed once the journal is saved.
func TestARecordThatIsNotThisAttemptsDoesNotExcuseIt(t *testing.T) {
	v := goodManifest().Version
	started, handedOver := jNow.Add(-3*time.Hour), jNow.Add(-time.Hour)
	noStart := executingSince(started, handedOver)
	noStart.AttemptStartedAt, noStart.InFlightSince = "", ""
	cases := []struct {
		name   string
		j      *Journal
		record preflightRecord
		asked  bool
	}{
		{"another release", executingSince(started, handedOver),
			preflightRecord{"0.3.0", "pending_system_extensions", handedOver.Add(time.Second)}, true},
		{"older than the hand-over", executingSince(started, handedOver),
			preflightRecord{v, "pf_main_ruleset", handedOver.Add(-time.Hour)}, true},
		{"a journal with no start", noStart,
			preflightRecord{v, "pf_main_ruleset", handedOver.Add(time.Second)}, false},
	}
	for _, c := range cases {
		var events []string
		p := newRefusingPlatform(&events)
		rec := c.record
		p.record = &rec
		out, err := Run(c.j, goodManifest(), runCfg(), p, savingInto(&events), jNow)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.j.Failures[v] != 1 || !strings.Contains(out.Reason, "Counted against") {
			t.Fatalf("%s: failures=%d reason=%q, want counted", c.name, c.j.Failures[v], out.Reason)
		}
		if (len(p.asked) > 0) != c.asked {
			t.Fatalf("%s: asked %v", c.name, p.asked)
		}
		if strings.Join(events, ",") != "save:failed,clear" {
			t.Fatalf("%s: events %v, want the record removed after the save", c.name, events)
		}
	}
}

// The record is not removed when the journal could not be saved — the next pass judges the same attempt and needs
// it — nor by a rehearsal, which changes nothing. A removal that fails is said.
func TestTheRecordIsRemovedOnlyOnceTheJournalHoldsTheDecision(t *testing.T) {
	v := goodManifest().Version
	handedOver := jNow.Add(-time.Hour)
	fresh := func() *preflightRefusingPlatform {
		p := newRefusingPlatform(nil)
		p.record = &preflightRecord{v, "pending_system_extensions", handedOver}
		return p
	}

	p := fresh()
	if _, err := Run(executingSince(handedOver, handedOver), goodManifest(), runCfg(), p,
		func(*Journal) error { return errors.New("disk full") }, jNow); err == nil {
		t.Fatal("a journal that could not be saved was not reported")
	}
	if p.record == nil {
		t.Fatal("the record was removed although the journal never recorded what it decided")
	}

	p = fresh()
	cfg := runCfg()
	cfg.DryRun = true
	if _, err := Run(executingSince(handedOver, handedOver), goodManifest(), cfg, p, func(*Journal) error { return nil }, jNow); err != nil {
		t.Fatal(err)
	}
	if p.record == nil {
		t.Fatal("a rehearsal removed the installer's record")
	}

	p = fresh()
	p.clearErr = errors.New("operation not permitted")
	out, err := Run(executingSince(handedOver, handedOver), goodManifest(), runCfg(), p, func(*Journal) error { return nil }, jNow)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Reason, "could not be removed (operation not permitted)") {
		t.Fatalf("a record that could not be removed is not said: %q", out.Reason)
	}
}

// A platform that keeps no record (Windows) is not one: nothing about its interrupted attempts changes.
func TestAPlatformWithoutRefusalRecordsIsNotAsked(t *testing.T) {
	if _, ok := Platform(readyPlatform()).(PreflightRefusals); ok {
		t.Fatal("the Windows-shaped fake keeps refusal records; the counted path would no longer be tested without them")
	}
	if got := installerRefusedBeforeChangingAnything(executingSince(jNow, jNow), readyPlatform()); got != "" {
		t.Fatalf("a platform without the interface excused an attempt: %q", got)
	}
	if err := clearPreflightRefusal(readyPlatform()); err != nil {
		t.Fatal(err)
	}
}
