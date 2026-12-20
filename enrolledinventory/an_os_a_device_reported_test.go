package enrolledinventory

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The OS decided for a registration is kept in the ledger's store, read back by the next process, and is the
// entry's only for that registration: a permission to enrol again, a removal and another organization's report
// leave the device with none. It is not sent to Edges. Both forms of store: a file, and one shared under a lock.
func TestAnOSIsKeptForTheRegistrationItWasReportedUnder(t *testing.T) {
	for _, form := range []string{"a file", "a shared store"} {
		t.Run(form, func(t *testing.T) {
			open := func() *Ledger { t.Helper(); return NewLedger() }
			shared := &erasureContextStore{}
			path := filepath.Join(t.TempDir(), "ledger.json")
			attach := func(l *Ledger) {
				t.Helper()
				if form == "a file" {
					l.SetStatePath(path)
				} else if err := l.SetPersisterChecked(shared); err != nil {
					t.Fatal(err)
				}
			}
			l := open()
			attach(l)
			if _, err := l.EnrollGroup("pc-1", "org", "", "", "2026-12-20T00:00:00Z"); err != nil {
				t.Fatal(err)
			}
			e, _ := l.EntryFor("pc-1")
			report := OSReport{Identity: "PC-1", TenantID: "org", Registration: e.Registration, ReenrolmentNonce: e.ReenrolmentNonce,
				OS: "macos", At: time.Now()}
			for _, wrong := range []OSReport{
				func() OSReport { r := report; r.TenantID = "other"; return r }(),
				func() OSReport { r := report; r.ReenrolmentNonce++; return r }(),
				func() OSReport { r := report; r.Registration = "0123456789abcdef"; return r }(),
			} {
				if kept, _, err := l.RecordReportedOS(context.Background(), []OSReport{wrong}); err != nil || len(kept) != 0 {
					t.Fatalf("a report of another organization or registration was kept: %v %v", kept, err)
				}
			}
			kept, alone, err := l.RecordReportedOS(context.Background(), []OSReport{report})
			if err != nil || len(kept) != 1 || !alone {
				t.Fatalf("the report was not kept: %v %v %v", kept, alone, err)
			}
			if kept, _, _ := l.RecordReportedOS(context.Background(), []OSReport{report}); len(kept) != 0 {
				t.Fatal("the same OS said again was written again")
			}
			older := report
			older.OS, older.At = "windows", report.At.Add(-time.Minute)
			if kept, _, _ := l.RecordReportedOS(context.Background(), []OSReport{older}); len(kept) != 0 {
				t.Fatal("an earlier report decided over a later one")
			}

			next := open()
			attach(next)
			e, _ = next.EntryFor("pc-1")
			if os, _ := e.DecidedOS("org"); os != "macos" {
				t.Fatalf("the next process reads %q", os)
			}
			if os, _ := e.DecidedOS("other"); os != "" {
				t.Fatalf("another organization reads %q", os)
			}
			for _, sent := range next.ForTheBundle() {
				if sent.ReportedOS != "" || sent.ReportedOSAt != "" || sent.ReportedOSTenant != "" {
					t.Fatalf("an Edge is sent the decided OS: %+v", sent)
				}
			}
			if _, _, err := next.AllowReenrolment("pc-1", "org", "2026-12-20T00:01:00Z"); err != nil {
				t.Fatal(err)
			}
			e, _ = next.EntryFor("pc-1")
			if os, _ := e.DecidedOS("org"); os != "" {
				t.Fatalf("permitted to enrol again, the device is still %q", os)
			}
		})
	}
}

// A device declared a service is said to have been a device, of its registration; declared a device again, or
// removed, it is not. A service already, declared one again, is not said to have been a device. Neither is sent to
// Edges.
func TestAServiceIsToldToHaveBeenADevice(t *testing.T) {
	l := NewLedger()
	if _, err := l.EnrollGroup("pc-1", "org", "", "", "2026-12-20T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	l.entries["gateway"] = Entry{Identity: "gateway", Enabled: true, TenantID: "org", Kind: KindService, Registration: "0123456789abcdef"}
	if _, _, err := l.SetKind("gateway", KindService, "t"); err != nil {
		t.Fatal(err)
	}
	e, _, err := l.SetKind("pc-1", KindService, "t")
	if err != nil || !e.ServiceWasADeviceOfThisRegistration() {
		t.Fatalf("a device declared a service: %+v %v", e, err)
	}
	for _, sent := range l.ForTheBundle() {
		if sent.ServiceWasADevice || sent.ServiceWasADeviceOf != "" {
			t.Fatalf("an Edge is sent that a service was a device: %+v", sent)
		}
	}
	if e, _, _ = l.SetKind("pc-1", KindEndpoint, "t"); e.ServiceWasADevice {
		t.Fatalf("declared a device again: %+v", e)
	}
	if e, _, _ = l.SetKind("pc-1", KindService, "t"); !e.ServiceWasADeviceOfThisRegistration() {
		t.Fatalf("declared a service again: %+v", e)
	}
	if e, err = l.RemoveChecked("pc-1", "2026-12-20T00:02:00Z"); err != nil || e.ServiceWasADevice {
		t.Fatalf("removed: %+v %v", e, err)
	}
	if e, _ := l.EntryFor("gateway"); e.ServiceWasADevice {
		t.Fatal("a service declared again, which was one already, is said to have been a device")
	}
	if err := entryHolds("pc-2", Entry{Identity: "pc-2", Enabled: true, ReportedOS: "macos"}); err == nil {
		t.Fatal("an OS with no registration or time is stored")
	}
}
