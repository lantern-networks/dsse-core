package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	oldService = "ghcr.io/example/dsse-service@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	newDigest  = "2222222222222222222222222222222222222222222222222222222222222222"
)

func upgradeManifest(t *testing.T, dir string, postgresMajor int) string {
	t.Helper()
	body := `{"container_images":{"image_revision_label":"source-newrevision000000","postgres_major":` + fmt.Sprint(postgresMajor) + `,"images":{
 "service_image":"ghcr.io/example/dsse-service@sha256:` + newDigest + `",
 "console_image":"ghcr.io/example/dsse-console@sha256:` + newDigest + `",
 "data_layer.etcd_image":"ghcr.io/example/dsse-etcd@sha256:` + newDigest + `",
 "data_layer.postgres_image":"ghcr.io/example/dsse-postgres@sha256:` + newDigest + `",
 "data_layer.postgres_tools_image":"ghcr.io/example/dsse-postgres-tools@sha256:` + newDigest + `",
 "data_layer.haproxy_image":"ghcr.io/example/dsse-haproxy@sha256:` + newDigest + `"}}}`
	path := filepath.Join(dir, "release-manifest.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// installedMachine is a deployment directory as an older release left it: settings with a secret beside the
// images, and a generated compose file.
func installedMachine(t *testing.T, withDatabase bool) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "region-a")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := "# the images this machine runs\nDSSE_IMAGE='" + oldService + "'\nDSSE_CONSOLE_IMAGE='old-console'\nDSSE_IMAGE_REVISION='source-oldrevision000000'\nDSSE_DEPLOYMENT_FORM='1'\nADMIN_TOKEN='keep-this-secret'\nFLEET_SECRET='the-fleets-secret'\n"
	if withDatabase {
		env += "DSSE_ETCD_IMAGE='old-etcd'\nDSSE_POSTGRES_IMAGE='old-postgres'\nDSSE_PSQL_IMAGE='old-psql'\nDSSE_POSTGRES_MAJOR='18'\n"
	}
	for name, body := range map[string]string{"deployment.env": env, composeFileName(): "services:\n  old: {}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type recordedUpgrade struct {
	// failDerived makes the regeneration of this deployment's files fail, as a full disk would.
	failDerived bool
	composed    []string
	envAtPull   string
	failPull    bool
	failUp      bool
	derivedRan  int
	// verifyFailures is how many times the closing check fails before it passes.
	verifyFailures, verified, waitedForControlPlane int
}

func (r *recordedUpgrade) deps(newCompose string) upgradeDeps {
	return upgradeDeps{
		compose: func(_ context.Context, dir string, _ io.Writer, args ...string) error {
			r.composed = append(r.composed, strings.Join(args, " "))
			if slices.Contains(args, "pull") {
				body, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
				r.envAtPull = string(body)
				if r.failPull {
					return errors.New("registry unreachable")
				}
			}
			if r.failUp && strings.Contains(strings.Join(args, " "), " up -d") {
				return errors.New("a container did not start")
			}
			return nil
		},
		project: func(context.Context, string) (string, error) { return "dsse", nil },
		derived: func(dir string) error {
			r.derivedRan++
			if r.failDerived {
				return errors.New("no space left on device")
			}
			if newCompose == "" {
				return nil
			}
			return os.WriteFile(filepath.Join(dir, composeFileName()), []byte(newCompose), 0o600)
		},
		settled: func(context.Context, string, string) error { return nil },
		verify: func(context.Context, string, string) (string, error) {
			r.verified++
			if r.verified <= r.verifyFailures {
				return "4 checks failed", errors.New("exit status 1")
			}
			return "dsse-install -verify: 50 checks passed; 1 not checked.", nil
		},
		answering: func(context.Context, string, string) error { r.waitedForControlPlane++; return nil },
		pause:     func(context.Context, time.Duration) {},
		now:       func() time.Time { return time.Date(2026, 11, 13, 4, 0, 0, 0, time.UTC) },
	}
}

func TestUpgradeMovesTheImagesAndKeepsEverythingElse(t *testing.T) {
	dir := installedMachine(t, true)
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute},
		rec.deps("services:\n  new: {}\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	env, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
	for _, key := range []string{"DSSE_IMAGE", "DSSE_CONSOLE_IMAGE", "DSSE_ETCD_IMAGE", "DSSE_POSTGRES_IMAGE", "DSSE_PSQL_IMAGE"} {
		if !strings.HasSuffix(env[key], "@sha256:"+newDigest) {
			t.Errorf("%s was not moved to the release: %q", key, env[key])
		}
	}
	if env["DSSE_IMAGE_REVISION"] != "source-newrevision000000" || env["ADMIN_TOKEN"] != "keep-this-secret" {
		t.Errorf("revision %q, secret %q", env["DSSE_IMAGE_REVISION"], env["ADMIN_TOKEN"])
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
	if !strings.Contains(string(raw), "# the images this machine runs") {
		t.Error("the comments of deployment.env were lost")
	}
	// Pull comes before up, and it already reads the new settings.
	if len(rec.composed) != 2 || !strings.HasSuffix(rec.composed[0], "pull --policy missing --quiet") || !strings.Contains(rec.composed[1], "up -d") {
		t.Fatalf("compose ran: %q", rec.composed)
	}
	if !strings.Contains(rec.envAtPull, newDigest) {
		t.Error("the images were fetched before the new settings were written")
	}
	keptEnv, err := os.ReadFile(filepath.Join(dir, "upgrade-kept", "20261113T040000Z-from-oldrevision0", "deployment.env"))
	if err != nil || !strings.Contains(string(keptEnv), oldService) {
		t.Errorf("the previous settings were not kept: %v", err)
	}
	if info, err := os.Stat(filepath.Join(dir, "upgrade-kept", "20261113T040000Z-from-oldrevision0")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the kept copy holds secrets and must be private: %v", err)
	}
}

// A machine 0.5.0 installed names no HAProxy image (its compose file carried a default), and this release's
// compose file requires one on every machine. The upgrade gives it the release's, before the images are fetched,
// with or without a database (the 12-09 acceptance: every upgrade from 0.5.0 stopped at its first machine).
func TestUpgradeFrom050GivesEveryMachineTheEntrysImage(t *testing.T) {
	for _, withDatabase := range []bool{true, false} {
		dir := installedMachine(t, withDatabase)
		if env, _ := readEnvFile(filepath.Join(dir, "deployment.env")); env["DSSE_HAPROXY_IMAGE"] != "" {
			t.Fatal("the fixture is not a machine 0.5.0 installed")
		}
		rec := &recordedUpgrade{}
		var out, errOut bytes.Buffer
		if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code != 0 {
			t.Fatalf("database=%v: exit %d: %s", withDatabase, code, errOut.String())
		}
		env, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
		if !strings.HasSuffix(env["DSSE_HAPROXY_IMAGE"], "dsse-haproxy@sha256:"+newDigest) {
			t.Errorf("database=%v: the entry's image was not written: %q", withDatabase, env["DSSE_HAPROXY_IMAGE"])
		}
		if !strings.Contains(rec.envAtPull, "DSSE_HAPROXY_IMAGE='ghcr.io/example/dsse-haproxy@sha256:"+newDigest) {
			t.Errorf("database=%v: the images were fetched before the entry's image was named", withDatabase)
		}
	}
}

func TestUpgradeGivesAMachineWithoutADatabaseNoDatabaseImage(t *testing.T) {
	dir := installedMachine(t, false)
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	env, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
	if _, has := env["DSSE_POSTGRES_IMAGE"]; has {
		t.Error("a machine that named no database image was given one")
	}
}

func TestUpgradeToTheReleaseAlreadyRunningRestartsNothing(t *testing.T) {
	dir := installedMachine(t, true)
	manifest := upgradeManifest(t, t.TempDir(), 19)
	first := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute}, first.deps(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	second := &recordedUpgrade{}
	out.Reset()
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute}, second.deps(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if len(second.composed) != 0 {
		t.Fatalf("a machine already on the release was touched: %q", second.composed)
	}
	if !strings.Contains(out.String(), "nothing was restarted") {
		t.Errorf("it did not say so: %s", out.String())
	}
	if kept, _ := filepath.Glob(filepath.Join(dir, "upgrade-kept", "*")); len(kept) != 1 {
		t.Errorf("the second run left a kept copy of nothing: %v", kept)
	}
}

func TestUpgradeThatCannotFetchPutsTheFilesBack(t *testing.T) {
	dir := installedMachine(t, true)
	before, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
	composeBefore, _ := os.ReadFile(filepath.Join(dir, composeFileName()))
	rec := &recordedUpgrade{failPull: true}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps("services:\n  new: {}\n"), &out, &errOut); code == 0 {
		t.Fatal("a failed fetch was reported as an upgrade")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
	composeAfter, _ := os.ReadFile(filepath.Join(dir, composeFileName()))
	if !bytes.Equal(before, after) || !bytes.Equal(composeBefore, composeAfter) {
		t.Error("the previous files were not put back")
	}
	if len(rec.composed) != 1 {
		t.Errorf("the services were replaced without their images: %q", rec.composed)
	}
	if !strings.Contains(errOut.String(), "nothing that is running was changed") {
		t.Errorf("it did not say so: %s", errOut.String())
	}
}

func TestUpgradeRefusesAPostgresMajorItCannotMove(t *testing.T) {
	for _, c := range []struct {
		data     string
		manifest int
	}{{"17", 19}, {"18", 20}, {"18", 18}} {
		dir := installedMachine(t, true)
		path := filepath.Join(dir, "deployment.env")
		if err := replaceEnvValue(path, "DSSE_POSTGRES_MAJOR", c.data); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(path)
		rec := &recordedUpgrade{}
		if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), c.manifest), Timeout: time.Minute}, rec.deps(""), io.Discard, io.Discard); code == 0 {
			t.Fatalf("data %s to %d was accepted", c.data, c.manifest)
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) || len(rec.composed) != 0 || rec.derivedRan != 0 {
			t.Error("something was changed before the refusal")
		}
	}
}

func TestUpgradeRefusesADirectoryThatHoldsNoDeployment(t *testing.T) {
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: t.TempDir(), Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code == 0 {
		t.Fatal("an empty directory was upgraded")
	}
	if !strings.Contains(errOut.String(), "-up installs one") {
		t.Errorf("it did not point at -up: %s", errOut.String())
	}
}

func TestUpgradeRecordsTheReleaseInThePlans(t *testing.T) {
	dir := installedMachine(t, true)
	plan := `{"deployment":"example.test","service_image":"` + oldService + `","data_layer":{"etcd_image":"old","postgres_major":18}}`
	for _, p := range []string{filepath.Join(dir, installPlanFile), dir + ".plan.json"} {
		if err := os.WriteFile(p, []byte(plan), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, p := range []string{filepath.Join(dir, installPlanFile), dir + ".plan.json"} {
		raw, _ := os.ReadFile(p)
		if strings.Contains(string(raw), oldService) || strings.Count(string(raw), newDigest) != 6 || !strings.Contains(string(raw), `"deployment": "example.test"`) {
			t.Errorf("%s does not record the release beside what it already said: %s", p, raw)
		}
	}
}

func TestComposeProjectIsTheOneRunningFromThisDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, composeFileName())
	if err := os.WriteFile(path, []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listing := `[{"Name":"other","Status":"running(2)","ConfigFiles":"/somewhere/else/docker-compose.yml"},{"Name":"dsse-region-b","Status":"running(8)","ConfigFiles":"` + path + `"}]`
	got, err := composeProjectFor([]byte(listing), path)
	if err != nil || got != "dsse-region-b" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := composeProjectFor([]byte(`[]`), path); err != nil || got != "" {
		t.Fatalf("nothing running: got %q, %v", got, err)
	}
}

func TestAServiceThatRanOnceAndFailedIsNotSettled(t *testing.T) {
	if waiting, _, err := composeServicesNotRunning([]byte(`[{"Service":"init","State":"exited","ExitCode":1}]`)); err != nil || len(waiting) != 1 {
		t.Errorf("a failed one-time service was read as finished: %v %v", waiting, err)
	}
}

func TestComposeServicesNotRunningReadsBothForms(t *testing.T) {
	array := `[{"Service":"a","State":"running","Health":""},{"Service":"b","State":"restarting","Health":""},{"Service":"init","State":"exited","Health":"","ExitCode":0}]`
	lines := "{\"Service\":\"a\",\"State\":\"running\",\"Health\":\"healthy\"}\n{\"Service\":\"c\",\"State\":\"running\",\"Health\":\"starting\"}\n"
	if waiting, total, err := composeServicesNotRunning([]byte(array)); err != nil || total != 3 || len(waiting) != 1 || !strings.HasPrefix(waiting[0], "b ") {
		t.Errorf("array form: %v %d %v", waiting, total, err)
	}
	if waiting, total, err := composeServicesNotRunning([]byte(lines)); err != nil || total != 2 || len(waiting) != 1 || !strings.HasPrefix(waiting[0], "c ") {
		t.Errorf("line form: %v %d %v", waiting, total, err)
	}
}

// oneMachineDeployment is an installed machine that also holds its plan: one machine, which is its own last.
func oneMachineDeployment(t *testing.T) string {
	t.Helper()
	dir := installedMachine(t, true)
	raw, err := os.ReadFile("../../docs/plans/single-region.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, installPlanFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := LoadPlan(filepath.Join(dir, installPlanFile))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
	env = append(env, []byte("DSSE_NODE_NAME='"+plan.foundingRegion().controlPlane().Name+"'\n")...)
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"), env, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestUpgradeOfOneMachineChecksTheDeploymentOnceItAnswers(t *testing.T) {
	dir := oneMachineDeployment(t)
	rec := &recordedUpgrade{verifyFailures: 1} // the first check lands while the deployment is still coming up
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	if _, err := LoadPlan(filepath.Join(dir, installPlanFile)); err != nil {
		t.Fatalf("the plan no longer loads after the upgrade: %v", err)
	}
	if local, err := localInstallMachine(dir); err != nil || local == "" {
		t.Fatalf("local machine %q %v", local, err)
	}
	if rec.waitedForControlPlane != 1 || rec.verified != 2 {
		t.Errorf("waited for the control plane %d time(s), checked %d time(s)", rec.waitedForControlPlane, rec.verified)
	}
	if !strings.Contains(out.String(), "asking again (check 2 of 3)") || strings.Contains(out.String(), "check 3 of 3") {
		t.Errorf("the output does not say why the upgrade is still waiting: %s", out.String())
	}
	if !strings.Contains(out.String(), "50 checks passed") {
		t.Errorf("the result of the check was not shown: %s", out.String())
	}
}

func TestUpgradeWhoseCheckKeepsFailingFails(t *testing.T) {
	dir := oneMachineDeployment(t)
	rec := &recordedUpgrade{verifyFailures: 99}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code == 0 {
		t.Fatal("a deployment whose check never passed was reported as upgraded and checked")
	}
	if rec.verified != upgradeVerifyAttempts {
		t.Errorf("checked %d time(s)", rec.verified)
	}
}

// Review finding (2026-11-14): an upgrade failed while replacing the services, the same command again failed
// while fetching, and that second failure removed the record of the unfinished upgrade. The third run found
// the new release's files and healthy (old) services, and said the machine already ran the new release.
func TestAnUpgradeThatFailsTwiceIsStillUnfinished(t *testing.T) {
	dir := installedMachine(t, true)
	manifest := upgradeManifest(t, t.TempDir(), 19)
	run := func(rec *recordedUpgrade) (int, string) {
		var out, errOut bytes.Buffer
		code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute}, rec.deps("services:\n  new: {}\n"), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	unfinished := func() bool { _, err := os.Stat(filepath.Join(dir, upgradeUnfinishedFile)); return err == nil }

	if code, _ := run(&recordedUpgrade{failUp: true}); code == 0 || !unfinished() {
		t.Fatalf("first run: exit %d, unfinished record present %t", code, unfinished())
	}
	code, said := run(&recordedUpgrade{failPull: true})
	if code == 0 {
		t.Fatal("second run: a failed fetch was reported as an upgrade")
	}
	if !unfinished() {
		t.Fatal("second run: the record of the unfinished upgrade was removed although nothing was finished or restored")
	}
	if strings.Contains(said, "previous files were put back") || !strings.Contains(said, "still unfinished") {
		t.Fatalf("second run said: %s", said)
	}
	third := &recordedUpgrade{}
	code, said = run(third)
	if code != 0 {
		t.Fatalf("third run: exit %d: %s", code, said)
	}
	replaced := false
	for _, c := range third.composed {
		if strings.Contains(c, " up -d") {
			replaced = true
		}
	}
	// (This machine holds no plan, so the closing check is printed for the operator rather than run here.)
	if !replaced || strings.Contains(said, "already runs release") {
		t.Fatalf("third run reported success without replacing the services: %q\n%s", third.composed, said)
	}
	if unfinished() {
		t.Fatal("the record outlived a completed upgrade")
	}
}

// Second review (2026-11-14): the first fix kept the record only when the second failure was the fetch. A
// second run that fails earlier — while regenerating the files — still removed it, and the third run reported
// the release as running without replacing a service.
func TestAnUpgradeThatFailsAgainAtAnyStepIsStillUnfinished(t *testing.T) {
	for name, second := range map[string]*recordedUpgrade{
		"regenerating the files": {failDerived: true},
		"fetching the images":    {failPull: true},
		"replacing the services": {failUp: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := installedMachine(t, true)
			manifest := upgradeManifest(t, t.TempDir(), 19)
			run := func(rec *recordedUpgrade) (int, string) {
				var out, errOut bytes.Buffer
				code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute}, rec.deps("services:\n  new: {}\n"), &out, &errOut)
				return code, out.String() + errOut.String()
			}
			unfinished := func() bool { _, err := os.Stat(filepath.Join(dir, upgradeUnfinishedFile)); return err == nil }
			if code, _ := run(&recordedUpgrade{failUp: true}); code == 0 || !unfinished() {
				t.Fatalf("first run: exit %d, unfinished record present %t", code, unfinished())
			}
			recordBefore, _ := os.ReadFile(filepath.Join(dir, upgradeUnfinishedFile))
			code, said := run(second)
			if code == 0 {
				t.Fatalf("second run reported success: %s", said)
			}
			if !unfinished() {
				t.Fatalf("second run removed the record of the unfinished upgrade: %s", said)
			}
			if recordAfter, _ := os.ReadFile(filepath.Join(dir, upgradeUnfinishedFile)); !bytes.Equal(recordBefore, recordAfter) {
				t.Fatalf("the record no longer says what the first run kept:\n%s\n%s", recordBefore, recordAfter)
			}
			if strings.Contains(said, "previous files were put back") {
				t.Fatalf("second run claimed the previous release's files were put back: %s", said)
			}
			third := &recordedUpgrade{}
			code, said = run(third)
			replaced := false
			for _, c := range third.composed {
				if strings.Contains(c, " up -d") {
					replaced = true
				}
			}
			if code != 0 || !replaced || strings.Contains(said, "already runs release") {
				t.Fatalf("third run: exit %d, services replaced %t: %s", code, replaced, said)
			}
			if unfinished() {
				t.Fatal("the record outlived a completed upgrade")
			}
		})
	}
}

// A machine an earlier release installed names no deployment form. -upgrade says so, apologises, points at a
// fresh installation, and changes nothing: no copy kept, no file written, no image fetched.
func TestUpgradeRefusesAMachineAReleaseBefore050Installed(t *testing.T) {
	dir := installedMachine(t, true)
	envPath := filepath.Join(dir, "deployment.env")
	withForm, _ := os.ReadFile(envPath)
	older := strings.Replace(string(withForm), "DSSE_DEPLOYMENT_FORM='1'\n", "", 1)
	if older == string(withForm) {
		t.Fatal("the fixture names no deployment form to take away")
	}
	if err := os.WriteFile(envPath, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps("services:\n  new: {}\n"), &out, &errOut); code == 0 {
		t.Fatal("a machine an earlier release installed was upgraded")
	}
	for _, want := range []string{"sorry", "before 0.5.0", "Nothing was changed", "-up"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("the refusal does not say %q: %s", want, errOut.String())
		}
	}
	after, _ := os.ReadFile(envPath)
	if string(after) != older || len(rec.composed) != 0 || rec.derivedRan != 0 {
		t.Error("something was changed before the refusal")
	}
	if _, err := os.Stat(filepath.Join(dir, "upgrade-kept")); !os.IsNotExist(err) {
		t.Error("a copy was kept for an upgrade that was refused")
	}
}

// A deployment without the fleet's credential — one made before it, still holding the value EDGE_CP_TOKEN did — is
// refused before anything is changed, and told to write it where the directory is carried from (fifteenth review
// of 2026-11-20): this release's start scripts give the Edges that and nothing else.
func TestUpgradeRefusesADeploymentWithoutTheFleetSecret(t *testing.T) {
	dir := installedMachine(t, true)
	envPath := filepath.Join(dir, "deployment.env")
	body, _ := os.ReadFile(envPath)
	before := strings.Replace(string(body), "FLEET_SECRET='the-fleets-secret'\n", "EDGE_CP_TOKEN='minted-before'\n", 1)
	if before == string(body) {
		t.Fatal("the fixture has no fleet secret to take away")
	}
	if err := os.WriteFile(envPath, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps("services:\n  new: {}\n"), &out, &errOut); code == 0 {
		t.Fatal("a deployment without the fleet's secret was upgraded")
	}
	for _, want := range []string{"FLEET_SECRET", "-new-fleet-secret", "Nothing was changed"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("the refusal does not say %q: %s", want, errOut.String())
		}
	}
	after, _ := os.ReadFile(envPath)
	if string(after) != before || len(rec.composed) != 0 || rec.derivedRan != 0 {
		t.Error("something was changed before the refusal")
	}
	if _, err := os.Stat(filepath.Join(dir, "upgrade-kept")); !os.IsNotExist(err) {
		t.Error("a copy was kept for an upgrade that was refused")
	}
}

// A form this installer does not know is refused in the same way, before anything is changed.
func TestUpgradeRefusesADeploymentFormItDoesNotKnow(t *testing.T) {
	for _, form := range []string{"2", "0", "rows"} {
		dir := installedMachine(t, true)
		envPath := filepath.Join(dir, "deployment.env")
		body, _ := os.ReadFile(envPath)
		other := strings.Replace(string(body), "DSSE_DEPLOYMENT_FORM='1'", "DSSE_DEPLOYMENT_FORM='"+form+"'", 1)
		if other == string(body) {
			t.Fatal("the fixture names no deployment form to change")
		}
		if err := os.WriteFile(envPath, []byte(other), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := &recordedUpgrade{}
		var out, errOut bytes.Buffer
		if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, rec.deps("services:\n  new: {}\n"), &out, &errOut); code == 0 {
			t.Fatalf("form %q was upgraded", form)
		}
		if !strings.Contains(errOut.String(), "Nothing was changed") {
			t.Errorf("form %q: the refusal does not say nothing was changed: %s", form, errOut.String())
		}
		after, _ := os.ReadFile(envPath)
		if string(after) != other || len(rec.composed) != 0 || rec.derivedRan != 0 {
			t.Errorf("form %q: something was changed before the refusal", form)
		}
		if _, err := os.Stat(filepath.Join(dir, "upgrade-kept")); !os.IsNotExist(err) {
			t.Errorf("form %q: a copy was kept for an upgrade that was refused", form)
		}
	}
}

// Eighteenth review of 2026-11-20, P1-5: a plan's carry wrote this installer's form into every machine it packed, so a
// deployment of an earlier form — or of one this installer does not know — was carried as this one's and passed
// -upgrade's check; and a deployment made with -host named no form, and was refused as an earlier release's. The form
// is written where a deployment is made, and every carry — by a plan's machine, or without a plan — keeps it as it is.
func TestTheFormIsWrittenWhereTheDeploymentIsMadeAndCarriedAsItIs(t *testing.T) {
	plans, _ := filepath.Glob(filepath.Join("..", "..", "docs", "plans", "*.json"))
	var plan *Plan
	for _, path := range plans {
		if p, err := LoadPlan(path); err == nil && len(p.MachineNames()) > 0 {
			plan = p
			break
		}
	}
	if plan == nil {
		t.Fatal("no published plan to carry a machine of")
	}
	for _, m := range plan.MachineNames() {
		if env, err := plan.MachineEnvironment(m); err != nil || env[deploymentFormKey] != "" {
			t.Fatalf("a plan's machine says the deployment's form: %q %v", env[deploymentFormKey], err)
		}
	}
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Form Review", 10, false); err != nil {
		t.Fatal(err)
	}
	made, err := readEnvFile(filepath.Join(dir, "deployment.env"))
	if err != nil || unquotedEnv(made[deploymentFormKey]) != thisInstallersDeploymentForm {
		t.Fatalf("a deployment made with -host does not name its form: %q %v", made[deploymentFormKey], err)
	}
	path := filepath.Join(dir, "deployment.env")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{thisInstallersDeploymentForm, "", "9"} {
		body := strings.Replace(string(original), deploymentFormKey+"='"+thisInstallersDeploymentForm+"'\n", "", 1)
		if form != "" {
			body += deploymentFormKey + "='" + form + "'\n"
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		carried := map[string]string{}
		withoutPlan := filepath.Join(t.TempDir(), "carry.tar.gz")
		if _, _, err := carryDeploymentFor(dir, withoutPlan, foundingShape, "", nil); err != nil {
			t.Fatal(err)
		}
		env, err := readEnvFile(filepath.Join(unpackCarry(t, withoutPlan), "deployment.env"))
		if err != nil {
			t.Fatal(err)
		}
		carried["without a plan"] = unquotedEnv(env[deploymentFormKey])
		machine := plan.MachineNames()[0]
		byPlan := filepath.Join(t.TempDir(), "carry.tar.gz")
		if err := carryPlanMachine(plan, dir, byPlan, machine); err != nil {
			t.Fatal(err)
		}
		env, err = readEnvFile(filepath.Join(unpackCarry(t, byPlan), "deployment.env"))
		if err != nil {
			t.Fatal(err)
		}
		carried["by a plan's machine"] = unquotedEnv(env[deploymentFormKey])
		for how, got := range carried {
			if got != form {
				t.Errorf("a deployment of form %q carried %s names form %q", form, how, got)
			}
		}
	}
}

func TestTheFirstFailedCheckIsNamedWhileAnUpgradeWaits(t *testing.T) {
	tail := "  ok    the database answers\n  FAIL  every Edge is being configured — one has not reported\n  FAIL  another\n"
	if got := firstFailedCheck(tail); got != "every Edge is being configured — one has not reported" {
		t.Errorf("named %q", got)
	}
	if got := firstFailedCheck("connection refused"); got != "the check did not finish" {
		t.Errorf("without a failed check: %q", got)
	}
}
