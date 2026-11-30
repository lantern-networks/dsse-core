package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ★★★ 2026-11-26: deployments made from the published plans issued certificates naming nowhere to ask whether they
// were revoked, and nothing said so. A plan says one or the other before anything is made; the published plans
// publish; one machine publishes by default; the names devices need include where; -verify fails a deployment
// whose certificates name nowhere and whose plan did not say so.

func TestAPlanSaysWhetherItPublishesRevocationLists(t *testing.T) {
	neither := &Plan{Deployment: "example.test"}
	if err := neither.requireRevocationListDecision(); err == nil || !strings.Contains(err.Error(), "deployment_crl_origins") ||
		!strings.Contains(err.Error(), "deployment_crl_not_published") {
		t.Fatalf("a plan that says nothing: %v", err)
	}
	both := &Plan{Deployment: "example.test", DeploymentCRLOrigins: []string{"http://crl.example.test"}, DeploymentCRLNotPublished: true}
	if err := both.requireRevocationListDecision(); err == nil {
		t.Fatal("a plan that says both was accepted")
	}
	if err := (&Plan{DeploymentCRLOrigins: []string{"http://crl.example.test"}}).requireRevocationListDecision(); err != nil {
		t.Fatalf("a plan that publishes: %v", err)
	}
	if err := (&Plan{DeploymentCRLNotPublished: true}).requireRevocationListDecision(); err != nil {
		t.Fatalf("a plan that says it publishes none: %v", err)
	}
	// Every published plan publishes, and its founding machine accepts the lists itself.
	for name, p := range samplePlans(t) {
		if err := p.requireRevocationListDecision(); err != nil || len(p.DeploymentCRLOrigins) == 0 || p.DeploymentCRLHTTPListen == "" {
			t.Fatalf("%s does not publish its revocation lists: %v", name, err)
		}
	}
}

// The decision is asked for where a deployment is made — by -up before anything is created, and where the installer
// mints from a plan — and only there: an existing deployment's other commands are not refused for it.
func TestTheDecisionIsAskedForWhereADeploymentIsMade(t *testing.T) {
	for file, before := range map[string]string{"up.go": "exec.Command(\"docker\", \"compose\", \"version\")", "main.go": "runWithDeploymentCRL("} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		call := strings.Index(src, ".requireRevocationListDecision()")
		at := strings.Index(src, before)
		if call < 0 || at < 0 || call > at {
			t.Fatalf("%s does not ask for the decision before %s (asked at %d, %d)", file, before, call, at)
		}
	}
}

func TestOneMachinePublishesItsRevocationListsByDefault(t *testing.T) {
	doc, err := oneMachinePlanDocument(upInput{Deployment: "dsse.example.com", Address: "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := planFromDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.DeploymentCRLOrigins) != 1 || p.DeploymentCRLOrigins[0] != "http://crl.dsse.example.com" || p.DeploymentCRLHTTPListen != "0.0.0.0:80" {
		t.Fatalf("one machine: origins %v, listen %q", p.DeploymentCRLOrigins, p.DeploymentCRLHTTPListen)
	}
	found := false
	for _, n := range planNamesClientsUse(p) {
		if n.Name == "crl.dsse.example.com" {
			found = n.Address == "10.0.0.5"
		}
	}
	if !found {
		t.Fatal("the names a device needs do not send crl.dsse.example.com to the machine that publishes the lists")
	}
	doc, err = oneMachinePlanDocument(upInput{Deployment: "dsse.example.com", Address: "10.0.0.5", NoRevocationLists: true})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err = planFromDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !p.DeploymentCRLNotPublished || len(p.DeploymentCRLOrigins) != 0 || p.requireRevocationListDecision() != nil {
		t.Fatalf("-no-revocation-lists: not published %v, origins %v", p.DeploymentCRLNotPublished, p.DeploymentCRLOrigins)
	}
	env, err := p.MachineEnvironment(p.foundingRegion().controlPlane().Name)
	if err != nil {
		t.Fatal(err)
	}
	if env[deploymentCRLNotPublishedEnv] != "1" {
		t.Fatal("a deployment that publishes none does not say so where -verify reads it")
	}
}

// A name the operator's own front end serves is the operator's to point; only where the founding machine accepts
// the lists itself is the name sent to it.
func TestTheRevocationListNameGoesWhereTheListsAre(t *testing.T) {
	p := samplePlans(t)["three-regions.json"]
	founding := p.foundingRegion().controlPlane()
	for _, n := range planNamesClientsUse(p) {
		if n.Name == "crl.example.test" {
			if n.Address != strings.TrimSpace(founding.Addresses[0]) {
				t.Fatalf("crl.example.test points at %s, not the founding machine", n.Address)
			}
			p.DeploymentCRLHTTPListen = ""
			for _, m := range planNamesClientsUse(p) {
				if m.Name == "crl.example.test" {
					t.Fatal("a name the operator's front end serves was pointed at the founding machine")
				}
			}
			return
		}
	}
	t.Fatal("the names a device needs do not include where the revocation lists are")
}

func certificateForTest(t *testing.T, dir, file string, crl []string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "example.test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(1, 0, 0), CRLDistributionPoints: crl}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyFailsCertificatesThatNameNoRevocationList(t *testing.T) {
	named := t.TempDir()
	certificateForTest(t, named, "management.crt", []string{"http://crl.example.test/a.crl"})
	certificateForTest(t, named, "transport.crt", []string{"http://crl.example.test/b.crl"})
	if got := verifyTheCertificatesNameARevocationList(named, nil); len(got) != 1 || !got[0].ok || !strings.Contains(got[0].note, "crl.example.test") {
		t.Fatalf("certificates that name their lists: %+v", got)
	}
	none := t.TempDir()
	certificateForTest(t, none, "management.crt", nil)
	certificateForTest(t, none, "transport.crt", nil)
	if got := verifyTheCertificatesNameARevocationList(none, map[string]string{}); len(got) != 1 || got[0].ok ||
		!strings.Contains(got[0].note, "deployment_crl_origins") {
		t.Fatalf("certificates that name nowhere, and a plan that said nothing: %+v", got)
	}
	if got := verifyTheCertificatesNameARevocationList(none, map[string]string{deploymentCRLNotPublishedEnv: "1"}); len(got) != 1 || !got[0].ok ||
		!strings.Contains(got[0].note, "publishes no revocation lists") {
		t.Fatalf("a deployment whose plan said it publishes none: %+v", got)
	}
	half := t.TempDir()
	certificateForTest(t, half, "management.crt", []string{"http://crl.example.test/a.crl"})
	certificateForTest(t, half, "transport.crt", nil)
	if got := verifyTheCertificatesNameARevocationList(half, map[string]string{deploymentCRLNotPublishedEnv: "1"}); len(got) != 1 || got[0].ok {
		t.Fatalf("one certificate without its list passed: %+v", got)
	}
	if got := verifyTheCertificatesNameARevocationList(t.TempDir(), nil); len(got) != 1 || got[0].ok {
		t.Fatalf("certificates that cannot be read passed: %+v", got)
	}
}

// The walk asks the question: the call site, not only the helper.
func TestTheWalkAsksWhetherTheCertificatesNameARevocationList(t *testing.T) {
	raw, err := os.ReadFile("verify.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	fn := src[strings.Index(src, "func verifyDeployment("):]
	if end := strings.Index(fn, "\n}\n"); end > 0 {
		fn = fn[:end]
	}
	if !strings.Contains(fn, "verifyTheCertificatesNameARevocationList(dir, env)") {
		t.Fatal("verifyDeployment does not ask whether the deployment's certificates name a revocation list")
	}
}

// Made from the published plan, the deployment's certificates name where the lists are — and -verify's question
// is answered "yes" on what is really made, not on a certificate this test wrote.
func TestTheCertificatesMadeFromThePublishedPlanNameTheirLists(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	for _, file := range []string{"management.crt", "transport.crt", "console-server.crt"} {
		cert, err := readCertificate(filepath.Join(source, file))
		if err != nil {
			t.Fatal(err)
		}
		ok := false
		for _, u := range cert.CRLDistributionPoints {
			ok = ok || strings.HasPrefix(u, "http://crl.example.test/")
		}
		if !ok {
			t.Fatalf("%s names %v, not the plan's origin", file, cert.CRLDistributionPoints)
		}
	}
	env, err := readEnvFile(filepath.Join(source, "deployment.env"))
	if err != nil {
		t.Fatal(err)
	}
	if got := verifyTheCertificatesNameARevocationList(source, env); len(got) != 1 || !got[0].ok {
		t.Fatalf("-verify on a deployment made from the published plan: %+v", got)
	}
}

// A renewal keeps naming where the lists are: a certificate signed again a year on is asked about at the same place.
func TestARenewedCertificateNamesTheSameRevocationList(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	before := map[string][]string{}
	for _, file := range []string{"management.crt", "transport.crt", "console-server.crt"} {
		cert, err := readCertificate(filepath.Join(source, file))
		if err != nil {
			t.Fatal(err)
		}
		before[file] = cert.CRLDistributionPoints
	}
	if _, _, _, err := renewWhatThisMachineSigns(source, time.Now().UTC().Add(time.Minute), true, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	for file, was := range before {
		cert, err := readCertificate(filepath.Join(source, file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(cert.CRLDistributionPoints, ",") != strings.Join(was, ",") || len(was) == 0 {
			t.Fatalf("%s: renewed naming %v, was %v", file, cert.CRLDistributionPoints, was)
		}
	}
}
