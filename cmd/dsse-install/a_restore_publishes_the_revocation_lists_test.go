package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 2026-12-06, a lab restored onto new machines: every certificate the deployment issues names where its revocation
// list is published, the publisher lives outside the deployment's directory, and the backup does not carry it.
// Windows, which checks revocation, refused every inspected site until the order's step was run again by hand.

func restoreAThreeRegionBackup(t *testing.T, fake *restoreFake) (string, string, int) {
	t.Helper()
	f, into := backupForRestoreTest(t)
	plan, err := os.ReadFile("../../docs/plans/three-regions.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, installPlanFile), plan, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.out); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	stdout.Reset()
	code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, fake.deps(), &stdout, &stderr)
	return stdout.String(), stderr.String() + "\nINTO=" + into, code
}

func TestARestoreOfADeploymentThatPublishesRevocationListsPublishesThemOnceItIsUp(t *testing.T) {
	fake := &restoreFake{}
	out, errs, code := restoreAThreeRegionBackup(t, fake)
	if code != 0 {
		t.Fatalf("%s", errs)
	}
	if fake.published != 1 {
		t.Fatalf("the revocation lists were published %d time(s), want once", fake.published)
	}
	up, published := -1, -1
	for i, call := range fake.calls {
		if strings.HasSuffix(call, " up -d") {
			up = i
		}
		if call == "PUBLISH revocation lists" {
			published = i
		}
	}
	if up < 0 || published < up {
		t.Fatalf("published before the deployment was started (its image carries the publisher): %v", fake.calls)
	}
	at := strings.Index(out, "publish this deployment's revocation lists")
	join := strings.Index(out, "Join them the way they first joined")
	if at < 0 || join < at {
		t.Fatalf("the lists are not published before the other machines are told to join (their preflight reads them):\n%s", out)
	}
	if !strings.Contains(out, "the revocation lists") || !strings.Contains(out, "skipping the steps that make authorities, the") {
		t.Fatalf("the join guidance does not say the revocation-list step is already done:\n%s", out)
	}
}

func TestARestoreWhoseRevocationListsCannotBePublishedSaysWhatToRunAndWhatComesNext(t *testing.T) {
	fake := &restoreFake{publishErr: errors.New("exit status 1")}
	out, errs, code := restoreAThreeRegionBackup(t, fake)
	if code == 0 {
		t.Fatalf("a restore whose revocation lists are not published answered success:\n%s", out)
	}
	into := errs[strings.Index(errs, "INTO=")+len("INTO="):]
	for _, want := range []string{deploymentCRLStepCommand(into), "Windows", "sudo: a password is required", "Join them the way they first joined"} {
		if !strings.Contains(errs, want) {
			t.Fatalf("the refusal does not say %q:\n%s", want, errs)
		}
	}
}

func TestARestoreWithoutRevocationListsPublishesNone(t *testing.T) {
	f, into := backupForRestoreTest(t) // no plan: a deployment of one machine made without one
	fake := &restoreFake{}
	var stdout, stderr bytes.Buffer
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, fake.deps(), &stdout, &stderr); code != 0 {
		t.Fatalf("%s", stderr.String())
	}
	if fake.published != 0 {
		t.Fatal("revocation lists were published for a deployment that declares none")
	}
}

func TestTheRestoredServicesAreWrittenForTheDirectoryTheDeploymentIsNowIn(t *testing.T) {
	made := filepath.Join(t.TempDir(), "made")
	if err := os.Mkdir(made, 0o700); err != nil {
		t.Fatal(err)
	}
	origins := []string{"http://crl-a.example.test", "http://crl-b.example.test"}
	if err := runWithDeploymentCRL(made, "lab.example.test", "DSSE Test", 2, false, origins); err != nil {
		t.Fatal(err)
	}
	// The deployment put back somewhere else: the copy the backup brought names the old directory.
	into := filepath.Join(t.TempDir(), "restored")
	if err := os.CopyFS(into, os.DirFS(made)); err != nil {
		t.Fatal(err)
	}
	var ran []string
	plan := &Plan{DeploymentCRLOrigins: origins}
	err := publishRestoredRevocationLists(context.Background(), into, plan, io.Discard,
		func(_ context.Context, dir, script string, _ io.Writer) error {
			ran = append(ran, dir+"|"+script)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(ran) != 1 || ran[0] != into+"|"+deploymentCRLStepCommand(into) {
		t.Fatalf("ran %v, want the order's step for %s", ran, into)
	}
	script, err := os.ReadFile(filepath.Join(into, "install-deployment-crl-services.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), into) || strings.Contains(string(script), made+"/") {
		t.Fatal("the services were not written again for the directory the deployment is now in")
	}
}
