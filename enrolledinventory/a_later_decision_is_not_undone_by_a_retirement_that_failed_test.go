package enrolledinventory

import (
	"context"
	"errors"
	"testing"
)

// Seventh review. A retirement failed here; another control plane then retired the organization, and an
// administrator permitted one of its devices to enrol again. This control plane went on refusing the device the
// store admitted, answered the organization's changes with "being retired; retry", and the retry it advised
// retired the device again everywhere. A device the store holds otherwise than the failed retirement read it was
// decided about since, elsewhere, and is followed — at the next whole reading of the store, whether a reload or
// a write.
func TestALaterDecisionElsewhereIsNotUndoneByARetirementThatFailedHere(t *testing.T) {
	for _, asRows := range []bool{true, false} {
		for _, viaReload := range []bool{true, false} {
			db, open := sharedLedgers(t, asRows)
			ctx := context.Background()
			a := open()
			enrolOnRows(t, a, "existing", "target")
			enrolOnRows(t, a, "kept", "target")
			enrolOnRows(t, a, "other", "other")
			b := open()
			db.failNext = 1
			if _, err := a.RetireTenantContext(ctx, "target", rowsNow); err == nil {
				t.Fatal("the premise: the retirement failed here")
			}
			if !a.IsRefused("existing") || !a.IsRefused("kept") {
				t.Fatalf("rows=%v: the premise: what the retirement read is refused", asRows)
			}
			if _, err := b.RetireTenantContext(ctx, "target", rowsNow); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.AllowReenrolmentContext(ctx, "existing", "target", "2026-01-03T03:04:05Z"); err != nil {
				t.Fatal(err)
			}
			fresh := open()
			if viaReload {
				if _, err := a.ReloadFromStore(); err != nil {
					t.Fatal(err)
				}
			} else if _, _, err := a.SetKindContext(ctx, "other", "other", "service", rowsNow); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"existing", "kept"} {
				if a.IsAdmitted(id) != fresh.IsAdmitted(id) || a.IsRefused(id) != fresh.IsRefused(id) {
					t.Errorf("rows=%v reload=%v: %s is admitted=%v here and %v by a control plane that reads the store", asRows, viaReload, id, a.IsAdmitted(id), fresh.IsAdmitted(id))
				}
			}
			if _, err := a.SetEnabledContext(ctx, "existing", "target", false, rowsNow); errors.Is(err, ErrOrganizationBeingRetired) {
				t.Errorf("rows=%v reload=%v: the organization is still answered as being retired here", asRows, viaReload)
			}
			if len(a.retiring) != 0 {
				t.Errorf("rows=%v reload=%v: the organization is still noted as being retired", asRows, viaReload)
			}
		}
	}
}

// Seventh review, P3: a device removed before the retirement failed was answered 404 by a ledger kept in the
// database and 409 by one kept in a file. Every form answers its organization 409 first, and another
// organization as always.
func TestARemovedDeviceOfAnOrganizationBeingRetiredIsAnsweredAlikeInEveryForm(t *testing.T) {
	ctx := context.Background()
	forms := map[string]func() (*Ledger, func()){
		"rows": func() (*Ledger, func()) {
			db, open := sharedLedgers(t, true)
			return open(), func() { db.failNext = 1 }
		},
		"snapshot": func() (*Ledger, func()) {
			db, open := sharedLedgers(t, false)
			return open(), func() { db.failNext = 1 }
		},
		"file": func() (*Ledger, func()) {
			file := &fileForTest{}
			l := NewLedger()
			if err := l.SetPersisterChecked(file); err != nil {
				t.Fatal(err)
			}
			return l, func() { file.failNext = 1 }
		},
	}
	for form, make := range forms {
		l, failNext := make()
		enrolOnRows(t, l, "alive", "target")
		enrolOnRows(t, l, "removed", "target")
		if _, err := l.RemoveCheckedContext(ctx, "removed", "target", rowsNow); err != nil {
			t.Fatal(err)
		}
		failNext()
		if _, err := l.RetireTenantContext(ctx, "target", rowsNow); err == nil {
			t.Fatal("the premise: the retirement failed")
		}
		if _, err := l.SetEnabledContext(ctx, "removed", "target", true, rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Errorf("%s: the organization's own administrator was answered %v", form, err)
		}
		if _, err := l.SetEnabledContext(ctx, "removed", "other", true, rowsNow); !errors.Is(err, ErrIdentityNotFound) {
			t.Errorf("%s: another organization's administrator was answered %v", form, err)
		}
	}
}

// A retry that fails again was asked for later than the first: it retires what the store holds then — a device
// registered elsewhere in between included — and that is what is refused here until it is written.
func TestARetryThatFailsAgainRetiresWhatTheStoreHeldThen(t *testing.T) {
	for _, asRows := range []bool{true, false} {
		db, open := sharedLedgers(t, asRows)
		ctx := context.Background()
		a := open()
		enrolOnRows(t, a, "first", "target")
		b := open()
		db.failNext = 1
		if _, err := a.RetireTenantContext(ctx, "target", rowsNow); err == nil {
			t.Fatal("the premise: the retirement failed")
		}
		enrolOnRows(t, b, "between", "target")
		if _, err := a.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		if !a.IsAdmitted("between") {
			t.Fatalf("rows=%v: the premise: a device registered elsewhere after the failure is followed", asRows)
		}
		db.failNext = 1
		if _, err := a.RetireTenantContext(ctx, "target", rowsNow); err == nil {
			t.Fatal("the premise: the retry failed")
		}
		for _, id := range []string{"first", "between"} {
			if !a.IsRefused(id) {
				t.Errorf("rows=%v: %s, read by the retry, is not refused", asRows, id)
			}
		}
		if _, err := a.RetireTenantContext(ctx, "target", rowsNow); err != nil {
			t.Fatal(err)
		}
		if fresh := open(); fresh.IsAdmitted("first") || fresh.IsAdmitted("between") {
			t.Errorf("rows=%v: the retirement written left a device admitted", asRows)
		}
	}
}

// A ledger kept in place reads its own entries for a retry, and there the devices kept are already shown as
// retired. A retry that fails again there keeps what the first noted: otherwise the organization would stop
// being retired, and an ordinary change could enable what the administrator asked to retire.
func TestARetryThatFailsAgainInPlaceKeepsWhatItNoted(t *testing.T) {
	ctx := context.Background()
	file := &fileForTest{}
	l := NewLedger()
	if err := l.SetPersisterChecked(file); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, l, "device", "target")
	for i := 0; i < 2; i++ {
		file.failNext = 1
		if _, err := l.RetireTenantContext(ctx, "target", rowsNow); err == nil {
			t.Fatal("the premise: the retirement failed")
		}
	}
	if _, err := l.SetEnabledContext(ctx, "device", "target", true, rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
		t.Fatalf("after a retry failed again, enabling a device of the organization answered %v", err)
	}
	if !l.IsRefused("device") {
		t.Fatal("the device is not refused")
	}
}
