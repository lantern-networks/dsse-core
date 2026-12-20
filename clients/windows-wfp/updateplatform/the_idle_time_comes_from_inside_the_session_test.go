package updateplatform

import (
	"testing"
	"time"
)

// ★ 0.5.2 B8: the reporter's line is read strictly, and only fills in the sessions the terminal-services API left
// unknown.

func TestTheReportersLineIsReadStrictly(t *testing.T) {
	up := 2 * time.Hour
	for _, c := range []struct {
		out  string
		want time.Duration
		ok   bool
	}{
		{"dsse-last-input idle_ms=1500\n", 1500 * time.Millisecond, true},
		{"dsse-last-input idle_ms=0\r\n", 0, true},
		{"dsse-last-input idle_ms=7200000\n", 2 * time.Hour, true},
		{"dsse-last-input idle_ms=7200001\n", 0, false}, // longer than the machine has been up
		{"dsse-last-input idle_ms=-1\n", 0, false},
		{"dsse-last-input idle_ms=99999999999\n", 0, false},
		{"dsse-last-input idle_ms=12 session=5\n", 0, false}, // the line never names a session
		{"dsse-last-input idle_ms=1\ndsse-last-input idle_ms=2\n", 0, false},
		{"idle_ms=1500\n", 0, false},
		{"", 0, false},
	} {
		got, ok := parseLastInput(c.out, up)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: %v %v, want %v %v", c.out, got, ok, c.want, c.ok)
		}
	}
	if got, ok := parseLastInput(formatLastInput(4321), up); !ok || got != 4321*time.Millisecond {
		t.Fatalf("the reporter's own line: %v %v", got, ok)
	}
}

func TestTheReporterFillsOnlyTheUnknownSessions(t *testing.T) {
	asked := map[uint32]int{}
	report := func(id uint32) (time.Duration, bool) {
		asked[id]++
		switch id {
		case 2:
			return 3 * time.Minute, true
		default:
			return 0, false // no reporter answered in that session
		}
	}
	readings := []sessionReading{
		{SessionID: 1, User: "a", IdleFor: time.Minute, IdleKnown: true},
		{SessionID: 2, User: "b"},
	}
	got := withReporterIdle(readings, report)
	if asked[1] != 0 {
		t.Error("a session the terminal-services API answered for was asked again")
	}
	if !got[1].IdleKnown || got[1].IdleFor != 3*time.Minute {
		t.Fatalf("session 2: %+v", got[1])
	}
	if idle, ok := foldIdle(got); !ok || idle != time.Minute {
		t.Fatalf("the device: %v %v, want the most recent input (1m)", idle, ok)
	}

	// A session whose reporter gives nothing keeps the device unknown: nothing is made up for it.
	got = withReporterIdle([]sessionReading{{SessionID: 2, User: "b"}, {SessionID: 3, User: "c"}}, report)
	if got[1].IdleKnown {
		t.Fatalf("session 3 was given an idle time: %+v", got[1])
	}
	if _, ok := foldIdle(got); ok {
		t.Fatal("one session without a reading must leave the device's idle time unknown")
	}
}
