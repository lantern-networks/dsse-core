package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The view of the fleet is read by the names the control plane answers with: a formed view ends the wait at once,
// and one that is still forming, or holds no Edge yet, is asked for again.
func TestTheWaitForTheFleetEndsWhenTheViewHasFormed(t *testing.T) {
	answers := []string{
		`{"fleet_view_formed":false,"edges":[{"edge_id":"a"}]}`,
		`{"fleet_view_formed":true,"edges":[]}`,
		`{"fleet_view_formed":true,"edges":[{"edge_id":"a"}]}`,
	}
	for want := 1; want <= 2; want++ {
		calls := 0
		from := answers[len(answers)-want:]
		client := &http.Client{Transport: readinessTransport(func(*http.Request) (*http.Response, error) {
			body := from[min(calls, len(from)-1)]
			calls++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		waitForTheFleetViewToForm(client, "https://fixture.invalid", "", 8*time.Second)
		if calls != want {
			t.Errorf("the view had formed on answer %d, and it was asked %d times", want, calls)
		}
	}
	calls := 0
	client := &http.Client{Transport: readinessTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(answers[0]))}, nil
	})}
	waitForTheFleetViewToForm(client, "https://fixture.invalid", "", 2*time.Second)
	if calls < 2 {
		t.Errorf("a view that had not formed was accepted after %d answer(s)", calls)
	}
}

// -up asks the closing check again while the deployment it started comes up, runs nothing else again, and in the
// end names every check that did not pass.
func TestUpAsksTheClosingCheckAgain(t *testing.T) {
	steps := []upStep{{Kind: upRun, Machine: "a", Shell: "dsse-install -verify -dir /d"}}
	long := strings.Repeat("  ok    something\n", 40)
	for _, passesOn := range []int{1, 3, 4} {
		asked, slept := 0, time.Duration(0)
		r := (&recordedUp{}).runner(false)
		r.sleep = func(_ context.Context, d time.Duration) { slept += d }
		r.run = func(_ context.Context, _, _ string, out io.Writer) error {
			if asked++; asked >= passesOn {
				return nil
			}
			fmt.Fprintf(out, "  FAIL  the first one\n%s  FAIL  the last one\n", long)
			return errors.New("exit status 1")
		}
		var log, out bytes.Buffer
		stopped, err := executeUp(context.Background(), steps, upInput{}, "/d", t.TempDir(), "", loadUpProgress(filepath.Join(t.TempDir(), "p.json")), r, &log, &out)
		if passesOn <= upgradeVerifyAttempts {
			if err != nil || stopped != -1 || asked != passesOn || slept != time.Duration(passesOn-1)*verifyAgainAfter {
				t.Errorf("passes on %d: stopped %d, %v, asked %d, slept %s", passesOn, stopped, err, asked, slept)
			}
			if passesOn > 1 && !strings.Contains(out.String(), "not ready yet: the first one") {
				t.Errorf("the person is not told what is awaited:\n%s", out.String())
			}
			continue
		}
		if err == nil || stopped != 0 || asked != upgradeVerifyAttempts {
			t.Fatalf("a check that never passes: stopped %d, %v, asked %d", stopped, err, asked)
		}
		if !strings.Contains(err.Error(), "the first one") || !strings.Contains(err.Error(), "the last one") {
			t.Errorf("the failed checks are not named: %v", err)
		}
		if strings.Count(log.String(), "FAIL  the first one") != upgradeVerifyAttempts {
			t.Error("the log does not hold every attempt")
		}
	}
}

func TestWhatDidNotPassNamesEveryFailedCheck(t *testing.T) {
	got := whatDidNotPass("  FAIL  one\n" + strings.Repeat("  ok    x\n", 40) + "  FAIL  two\n")
	if got != "  FAIL  one\n  FAIL  two" {
		t.Errorf("got %q", got)
	}
	if got := whatDidNotPass("connection refused"); !strings.Contains(got, "connection refused") {
		t.Errorf("an unfinished check says nothing: %q", got)
	}
}
