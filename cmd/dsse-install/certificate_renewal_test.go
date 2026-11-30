package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"github.com/lantern-networks/dsse-core/deploymentcrl"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/certrenewal"
)

// B4 (2026-11-21): on the machine that minted the deployment, every certificate it issued — its own, and what it
// issued for the other machines — is signed again for the same key and handed in; another machine takes up the
// renewal of each certificate it holds, keeping the one it replaces, and the services that read the file are the ones
// replaced.
func TestTheMintingMachineRenewsAndEveryMachineTakesItUp(t *testing.T) {
	planPath := "../../docs/plans/three-regions.json"
	if _, err := os.Stat(planPath); err != nil {
		plans, _ := filepath.Glob("../../docs/plans/*.json")
		planPath = plans[0]
	}
	source := filepath.Join(t.TempDir(), "source")
	plan := installFromPlan(t, planPath, source)
	founding := plan.foundingRegion().controlPlane().Name
	var other string
	for _, name := range plan.MachineNames() {
		if name != founding {
			other = name
			break
		}
	}
	if other == "" {
		t.Skip("the plan has one machine")
	}
	archive := filepath.Join(t.TempDir(), "node.tar.gz")
	if err := carryPlanMachine(plan, source, archive, other); err != nil {
		t.Fatal(err)
	}
	machine := unpackCarry(t, archive)
	if entries, _ := os.ReadDir(filepath.Join(source, authorityDirName, issuedLedgerDirName, other)); len(entries) == 0 {
		t.Fatalf("nothing issued for %s was kept on the minting machine", other)
	}
	before := heldLeafCertificates(machine, renewalScanSkip, authoritiesHeldIn(machine))
	if len(before) == 0 {
		t.Fatal("the carried machine holds no certificate of the deployment")
	}

	// The minting machine, a minute after the install (a forced renewal, -renew-certificates-now): the renewal still
	// lasts longer, and the other machines take it up (found on the 0.5.0 candidate's lab, where it ended earlier).
	now := time.Now().UTC().Add(time.Minute)
	// ★ AS THE RENEWAL SERVICE SEES IT: authority/ read only, the record of what was issued writable (the same lab:
	// keeping a replaced copy under authority/ failed the whole look).
	authority := filepath.Join(source, authorityDirName)
	if err := os.Chmod(authority, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(authority, 0o755) })
	var out bytes.Buffer
	changed, handIn, _, err := renewWhatThisMachineSigns(source, now, true, &out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) == 0 || len(handIn) <= len(changed) {
		t.Fatalf("renewed %d of its own and handed in %d", len(changed), len(handIn))
	}
	if entries, _ := os.ReadDir(filepath.Join(source, certificatesBeforeRenewalDir)); len(entries) == 0 {
		t.Fatal("the certificates a renewal replaced were not kept")
	}

	// The control plane, as a map of what was handed in.
	held := map[string]string{}
	for _, chain := range handIn {
		certs := certificatesInPEM([]byte(chain))
		held[certrenewal.PublicKeySHA256(certs[0])] = chain
	}
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain, ok := held[strings.TrimPrefix(r.URL.Path, "/deployment-certificates/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"chain_pem": chain})
	}))
	defer cp.Close()

	inodes := map[string]os.FileInfo{}
	for _, b := range before {
		info, err := os.Stat(filepath.Join(machine, b.rel))
		if err != nil {
			t.Fatal(err)
		}
		inodes[b.rel] = info
	}
	taken, err := takeUpRenewals(context.Background(), cp.Client(), cp.URL, machine, now, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// ★ Written where they are: the services bind each file, and a binding follows the inode.
	for rel, was := range inodes {
		if info, err := os.Stat(filepath.Join(machine, rel)); err != nil || !os.SameFile(was, info) {
			t.Fatalf("%s was replaced by another file, which the services' bindings never see", rel)
		}
	}
	if len(taken) != len(before) {
		t.Fatalf("took up %d of the %d certificates the machine holds: %v", len(taken), len(before), taken)
	}
	for _, h := range heldLeafCertificates(machine, renewalScanSkip, authoritiesHeldIn(machine)) {
		var was heldCertificate
		for _, b := range before {
			if b.rel == h.rel {
				was = b
			}
		}
		if certrenewal.PublicKeySHA256(h.leaf) != certrenewal.PublicKeySHA256(was.leaf) || !h.leaf.NotAfter.After(was.leaf.NotAfter) {
			t.Fatalf("%s is not its own key, later", h.rel)
		}
		if h.withIssuer != was.withIssuer {
			t.Fatalf("%s changed its form", h.rel)
		}
	}
	files := map[string]bool{}
	for _, rel := range taken {
		files[filepath.ToSlash(rel)] = true
	}
	if services := servicesMounting(machine, files); len(services) == 0 {
		t.Fatal("no service reads the renewed certificates")
	}
	// A control plane that answers every key with another key's renewal has nothing taken up: a renewal is taken
	// only for the key it was asked for, from the same authority.
	var someChain string
	for _, chain := range held {
		someChain = chain
		break
	}
	wrong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"chain_pem": someChain})
	}))
	defer wrong.Close()
	fresh := unpackCarry(t, archive)
	if took, err := takeUpRenewals(context.Background(), wrong.Client(), wrong.URL, fresh, now, io.Discard); err != nil || len(took) > 1 {
		t.Fatalf("renewals for other keys were taken up: %v (%v)", took, err)
	}
	for _, h := range heldLeafCertificates(fresh, renewalScanSkip, authoritiesHeldIn(fresh)) {
		for _, b := range before {
			if b.rel == h.rel && certrenewal.PublicKeySHA256(h.leaf) != certrenewal.PublicKeySHA256(b.leaf) {
				t.Fatalf("%s now holds another key's certificate", h.rel)
			}
		}
	}
	// The same renewals again change nothing.
	if again, err := takeUpRenewals(context.Background(), cp.Client(), cp.URL, machine, now, io.Discard); err != nil || len(again) != 0 {
		t.Fatalf("taking the same renewals up again changed %v (%v)", again, err)
	}
}

// B4 (2026-11-21): every machine of every published plan runs the renewal service, which binds the certificates its
// services read and nothing else of the directory; only the machine that minted the deployment signs, sees the
// authority read only, and hands the renewals in.
func TestEveryMachineRunsItsCertificateRenewal(t *testing.T) {
	plans, _ := filepath.Glob("../../docs/plans/*.json")
	for _, planPath := range plans {
		t.Run(filepath.Base(planPath), func(t *testing.T) {
			source := filepath.Join(t.TempDir(), "source")
			plan := installFromPlan(t, planPath, source)
			founding := plan.foundingRegion().controlPlane().Name
			for _, name := range plan.MachineNames() {
				t.Run(name, func(t *testing.T) {
					dir := source
					if name != founding {
						archive := filepath.Join(t.TempDir(), "node.tar.gz")
						if err := carryPlanMachine(plan, source, archive, name); err != nil {
							t.Fatal(err)
						}
						dir = unpackCarry(t, archive)
					}
					raw, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
					if err != nil {
						t.Fatal(err)
					}
					compose := string(raw)
					at := strings.Index(compose, "\n  dsse-certificate-renewal:\n")
					if at < 0 {
						t.Fatal("no certificate renewal service")
					}
					block := compose[at+1:]
					if next := regexp.MustCompile(`(?m)^(  [a-zA-Z0-9_-]+:|[a-z]+:)`).FindStringIndex(block[len("  dsse-certificate-renewal:\n"):]); next != nil {
						block = block[:len("  dsse-certificate-renewal:\n")+next[0]]
					}
					// And the machine itself says so, for when its compose file is rendered there again (-upgrade).
					if signsCertificateRenewals(dir) != (name == founding) {
						t.Fatalf("%s says it signs the renewals: %v", name, signsCertificateRenewals(dir))
					}
					// ★ THE LEADER, THROUGH THE DOOR (the 0.5.0 candidate's lab: the control plane on its own machine
					// was a standby and refused the hand-in). The admin name, and the name resolvable in the container.
					cp := regexp.MustCompile(`"-control-plane", "\$\{DSSE_CERTIFICATE_RENEWAL_CONTROL_PLANE:-https://([^}"]+)\}"`).FindStringSubmatch(block)
					if cp == nil || !strings.HasPrefix(cp[1], "admin.") {
						t.Fatalf("%s's renewal service does not address the control plane that leads: %v", name, cp)
					}
					if strings.Count(block, cp[1]) < 2 && !strings.Contains(block, "DSSE_HOST_ALIAS_1") {
						t.Fatalf("%s's renewal service names %s, which nothing resolves in its container", name, cp[1])
					}
					if strings.Contains(compose, "\n  dsse-edge:\n") && !strings.Contains(block, cp[1]+":${DSSE_FRONT_DOOR_A") &&
						!strings.Contains(block, `"`+cp[1]+`"`) {
						t.Fatalf("%s has a door, and its renewal service does not reach %s there", name, cp[1])
					}
					// ★ AND ASKS FOR RENEWALS AT THE DATA PLANE (the same lab: the admin plane answered every take-up 404).
					au := regexp.MustCompile(`"-renewal-authority", "\$\{DSSE_CERTIFICATE_RENEWAL_AUTHORITY:-https://([^}"]+)\}"`).FindStringSubmatch(block)
					if au == nil || !strings.HasPrefix(au[1], "authority.") {
						t.Fatalf("%s's renewal service does not ask the data plane for renewals: %v", name, au)
					}
					// ★★★ AND EVERY CONTROL PLANE CAN CHECK THE ROOT'S SIGNATURE ON A HAND-IN (2026-11-26): it reads the
					// deployment's root at -deployment-certificate-hand-in-root's default. A control plane without it
					// refuses every hand-in, and the renewals stop as they did when the operator's token expired.
					cps := regexp.MustCompile(`(?m)^  (dsse-control-plane[a-z0-9-]*):\n`).FindAllStringSubmatchIndex(compose, -1)
					if name == founding && len(cps) == 0 {
						t.Fatalf("%s mints the deployment and runs no control plane", name)
					}
					for _, at := range cps {
						svc := compose[at[0]+1:]
						if next := regexp.MustCompile(`(?m)^(  [a-zA-Z0-9_-]+:|[a-z]+:)`).FindStringIndex(svc[at[3]-at[0]:]); next != nil {
							svc = svc[:at[3]-at[0]+next[0]]
						}
						if !strings.Contains(svc, `- "./deployment-anchor.pem:/deployment/deployment-anchor.pem:ro"`) {
							t.Fatalf("%s: %s does not carry the deployment's root where it checks a hand-in", name, compose[at[2]:at[3]])
						}
					}
					if strings.Contains(compose, "\n  dsse-edge:\n") && !strings.Contains(block, au[1]+":${DSSE_FRONT_DOOR_A") &&
						!strings.Contains(block, `"`+au[1]+`"`) {
						t.Fatalf("%s has a door, and its renewal service does not reach %s there", name, au[1])
					}
					// ★ AND THE DATABASE'S PRIVATE COPY, where the database runs (the same lab).
					if strings.Contains(compose, `"postgres-tls:/private"`) != strings.Contains(block, `"postgres-tls:/run/dsse-postgres-tls"`) ||
						strings.Contains(compose, `"postgres-tls:/private"`) != strings.Contains(block, `"-renewal-postgres-tls"`) {
						t.Fatalf("%s: the renewal service does not reach the database's copy of its certificates", name)
					}
					signs := strings.Contains(block, "/deployment/"+authorityDirName+":ro")
					if signs != (name == founding) {
						t.Fatalf("signs=%v on %s (minting machine %s)", signs, name, founding)
					}
					// ★★★ No machine's renewal service is given the operator's token: it lasts ninety days, and the
					// first renewals are due some 243 days after the deployment was made (measured 2026-11-26).
					if strings.Contains(block, "-admin-token-file") || strings.Contains(block, "operator-api-token") {
						t.Fatalf("%s: the renewal service is given the operator's token, which expires before the renewals are due", name)
					}
					if strings.Contains(block, `"./:/deployment`) || strings.Contains(block, "ports:") {
						t.Fatal("the renewal service binds the whole directory or listens")
					}
					rw := 0
					for _, m := range composeFileMount.FindAllStringSubmatch(block, -1) {
						line := m[0]
						if strings.HasSuffix(strings.TrimSpace(line), `:ro"`) || strings.Contains(line, certificatesBeforeRenewalDir) || strings.Contains(line, issuedLedgerDirName) {
							continue
						}
						rw++
						body, err := os.ReadFile(filepath.Join(dir, m[1]))
						if err != nil {
							t.Fatalf("%s binds %s, which is not there", name, m[1])
						}
						certs := certificatesInPEM(body)
						if strings.Contains(string(body), "PRIVATE KEY") || len(certs) == 0 || certs[0].IsCA {
							t.Fatalf("%s may write %s, which is not a certificate it renews", name, m[1])
						}
					}
					if rw == 0 {
						t.Fatalf("%s renews none of its certificates", name)
					}
					// ★ EVERY CERTIFICATE ANY SERVICE READS IS ONE THE RENEWAL SERVICE BINDS (found on the 0.5.0 candidate's
					// lab: the authentication rollout's certificates were bound into the services after the renewal service
					// was written, and so were never renewed).
					bound := map[string]bool{}
					for _, m := range composeFileMount.FindAllStringSubmatch(block, -1) {
						if !strings.HasSuffix(strings.TrimSpace(m[0]), `:ro"`) {
							bound[m[1]] = true
						}
					}
					for _, m := range composeFileMount.FindAllStringSubmatch(compose, -1) {
						body, err := os.ReadFile(filepath.Join(dir, m[1]))
						if err != nil || strings.Contains(string(body), "PRIVATE KEY") {
							continue
						}
						if certs := certificatesInPEM(body); len(certs) > 0 && !certs[0].IsCA && !bound[m[1]] {
							t.Fatalf("%s: a service reads %s, which the renewal service does not renew", name, m[1])
						}
					}
				})
			}
		})
	}
}

// B4 (2026-11-21): the renewal service's daily look, on a machine whose database reads a renewed certificate, takes
// the renewal up and asks the database's Patroni to read it; on the minting machine, without the deployment root's
// key that signs the hand-in, it says it cannot hand the renewals in rather than renewing in silence.
func TestTheRenewalServiceAsksTheDatabaseToReadItsRenewal(t *testing.T) {
	planPath := "../../docs/plans/three-regions.json"
	source := filepath.Join(t.TempDir(), "source")
	plan := installFromPlan(t, planPath, source)
	founding := plan.foundingRegion().controlPlane().Name
	var machine string
	for _, name := range plan.MachineNames() {
		if name == founding {
			continue
		}
		archive := filepath.Join(t.TempDir(), name+".tar.gz")
		if err := carryPlanMachine(plan, source, archive, name); err != nil {
			t.Fatal(err)
		}
		dir := unpackCarry(t, archive)
		if _, err := os.Stat(filepath.Join(dir, databaseServerFile)); err == nil {
			machine = dir
			break
		}
	}
	if machine == "" {
		t.Fatal("no carried machine of the three-region plan runs a database")
	}
	now := time.Now().UTC().Add(24 * time.Hour)
	// The hand-in is signed with the deployment root's key; a minting machine that cannot read it says so.
	rootKey := authorityPathForReading(source, "root.key")
	if err := os.Rename(rootKey, rootKey+".away"); err != nil {
		t.Fatal(err)
	}
	if err := renewalServiceLook(context.Background(), source, "https://unused.invalid", "", "", "", now, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "the deployment's root key") {
		t.Fatalf("the minting machine without the root's key: %v", err)
	}
	if err := os.Rename(rootKey+".away", rootKey); err != nil {
		t.Fatal(err)
	}
	_, handIn, _, err := renewWhatThisMachineSigns(source, now, true, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]string{}
	for _, chain := range handIn {
		certs := certificatesInPEM([]byte(chain))
		held[certrenewal.PublicKeySHA256(certs[0])] = chain
	}
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain, ok := held[strings.TrimPrefix(r.URL.Path, "/deployment-certificates/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"chain_pem": chain})
	}))
	defer cp.Close()
	reloads, refuse := 0, true
	patroni := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/reload" {
			reloads++
		}
		if refuse {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer patroni.Close()
	// ★ The database's private copy (the postgres-tls volume), as dsse-postgres-tls-init made it at start: the look
	// rewrites it, in place, before it asks the database to read it (the 0.5.0 candidate's lab).
	tls := t.TempDir()
	copies := map[string]os.FileInfo{}
	for _, name := range []string{databaseServerFile, storeClientFile} {
		body, err := os.ReadFile(filepath.Join(machine, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tls, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		copies[name], _ = os.Stat(filepath.Join(tls, name))
	}
	look := func() error {
		return renewalServiceLook(context.Background(), machine, cp.URL, cp.URL, patroni.URL, tls, now, io.Discard)
	}
	// The database cannot be asked at first: the look says so, and the next look asks again.
	if err := look(); err == nil || reloads != 1 {
		t.Fatalf("a database that could not be asked: %d asks, %v", reloads, err)
	}
	refuse = false
	if err := look(); err != nil || reloads != 2 {
		t.Fatalf("the next look did not ask the database again: %d asks, %v", reloads, err)
	}
	for name, was := range copies {
		want, _ := os.ReadFile(filepath.Join(machine, name))
		got, _ := os.ReadFile(filepath.Join(tls, name))
		info, _ := os.Stat(filepath.Join(tls, name))
		if !bytes.Equal(got, want) || !os.SameFile(was, info) {
			t.Fatalf("the database's copy of %s was not rewritten in place before it was asked to read it", name)
		}
	}
	if err := look(); err != nil || reloads != 2 {
		t.Fatalf("a look with nothing renewed asked the database again (%d, %v)", reloads, err)
	}
}

// B4 (2026-11-21): a machine packed without a plan, from the minting machine's own directory (which holds the
// authorities and says nothing about who signs), is rendered with a renewal service that does not sign.
func TestAMachinePackedWithoutAPlanDoesNotSign(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	if !signsCertificateRenewals(dir) {
		t.Fatal("the minting machine does not sign")
	}
	dest := filepath.Join(t.TempDir(), "cp-b.tar.gz")
	if _, _, err := carryDeploymentFor(dir, dest, machineShape{holds: regionShapeStateBearing}, "", nil); err != nil {
		t.Fatalf("carry: %v", err)
	}
	compose := fileFromTarball(t, dest, "docker-compose.yml")
	if !strings.Contains(compose, "\n  dsse-certificate-renewal:\n") {
		t.Fatal("the packed machine runs no renewal service")
	}
	if strings.Contains(compose, "/deployment/"+authorityDirName) || strings.Contains(compose, "-admin-token-file") {
		t.Fatal("the packed machine's renewal service signs, with the authority of the machine that packed it")
	}
}

// B4 (2026-11-21): the minting machine hands every certificate it issued to a control plane that reads at most
// 1 MiB a request; a large deployment's renewals arrive whole, in several requests, none refused.
func TestRenewalsAreHandedInInBatchesTheControlPlaneReads(t *testing.T) {
	chain := strings.Repeat("A", 2500)
	chains := make([]string, 1200) // some 3 MB: a deployment of well over a hundred machines
	for i := range chains {
		chains[i] = chain
	}
	signer := testHandInSigner(t)
	received, requests := 0, 0
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Renewals []string `json:"renewals"`
		}
		if !readSignedHandIn(signer.root, r, &body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received += len(body.Renewals)
	}))
	defer cp.Close()
	if err := handInRenewals(context.Background(), cp.Client(), cp.URL, signer, chains, nil); err != nil {
		t.Fatal(err)
	}
	if received != len(chains) || requests < 2 {
		t.Fatalf("%d of %d renewals arrived in %d request(s)", received, len(chains), requests)
	}
}

// Found on the 0.5.0 candidate's lab: one certificate that cannot be renewed does not stop the others — the rest are
// renewed and handed in, and the look says which one failed.
func TestOneCertificateThatCannotBeRenewedDoesNotStopTheOthers(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	stuck := filepath.Join(dir, "console-server.crt")
	if err := os.Chmod(stuck, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stuck, 0o644) })
	changed, handIn, _, err := renewWhatThisMachineSigns(dir, time.Now().UTC().Add(time.Minute), true, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "console-server.crt") {
		t.Fatalf("the certificate that could not be written was not named: %v", err)
	}
	if len(changed) < 3 || len(handIn) <= len(changed) {
		t.Fatalf("the other certificates were not renewed and handed in: changed %v, %d handed in", changed, len(handIn))
	}
	for _, rel := range changed {
		if rel == "console-server.crt" {
			t.Fatal("the certificate that could not be written is counted as renewed")
		}
	}
}

// Found on the 0.5.0 candidate's lab: a hand-in the control plane refuses (a standby answers 503) does not stop the
// look — this machine's database is still asked to read its renewed certificate, and the look ends in error.
func TestARefusedHandInStillAsksTheDatabase(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
	}))
	defer cp.Close()
	reloads := 0
	patroni := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/reload" {
			reloads++
		}
	}))
	defer patroni.Close()
	tls := t.TempDir()
	for _, name := range []string{databaseServerFile, storeClientFile} {
		body, _ := os.ReadFile(filepath.Join(source, name))
		if err := os.WriteFile(filepath.Join(tls, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	err := renewAndTakeUp(context.Background(), source, cp.URL, patroni.URL, tls, time.Now().UTC().Add(time.Minute), true, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("a refused hand-in was not reported: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("the database was asked %d times after a refused hand-in, want 1", reloads)
	}
}

// The 0.5.0 candidate's lab: the admin plane does not answer GET /deployment-certificates/{key}; renewals are asked
// for at the data plane, which an operator's one-shot run finds from the admin address it was given.
func TestRenewalsAreAskedForAtTheDataPlane(t *testing.T) {
	for in, want := range map[string]string{
		"https://admin.example.test":       "https://authority.example.test",
		"https://admin.region-a.example.t": "https://authority.region-a.example.t",
		"https://10.0.0.5:9443":            "https://10.0.0.5:9443",
	} {
		if got := renewalAuthorityFor(in, ""); got != want {
			t.Fatalf("%s: asked for renewals at %s, want %s", in, got, want)
		}
	}
	if got := renewalAuthorityFor("https://admin.example.test", "https://authority.elsewhere.test"); got != "https://authority.elsewhere.test" {
		t.Fatalf("an explicit data plane was not used: %s", got)
	}
}

// 0.5.0 candidate review: a certificate the deployment revoked is not signed again for its key — not
// renewed, not handed in — and its key is withdrawn from the control plane with the hand-in, so no machine takes up a
// renewal of it made before the revocation.
func TestARevokedKeyIsNotRenewed(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	raw, err := os.ReadFile(filepath.Join(source, "management.crt"))
	if err != nil {
		t.Fatal(err)
	}
	revoked := certificatesInPEM(raw)[0]
	now := time.Now().UTC()
	revokeForTest(t, source, revoked, now)
	key := certrenewal.PublicKeySHA256(revoked)
	changed, handIn, withdrawn, err := renewWhatThisMachineSigns(source, now.Add(time.Minute), true, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range changed {
		if rel == "management.crt" {
			t.Fatal("the revoked certificate was renewed")
		}
	}
	for _, chain := range handIn {
		if certrenewal.PublicKeySHA256(certificatesInPEM([]byte(chain))[0]) == key {
			t.Fatal("a certificate of the revoked key was handed in")
		}
	}
	if len(withdrawn) != 1 || withdrawn[0] != key {
		t.Fatalf("withdrawn %v, want the revoked key alone", withdrawn)
	}
	if len(changed) == 0 {
		t.Fatal("the certificates of other keys were not renewed")
	}
	// The withdrawal travels with the hand-in.
	var got struct {
		Renewals  []string `json:"renewals"`
		Withdrawn []string `json:"withdrawn"`
	}
	root, err := deploymentRootOf(source)
	if err != nil {
		t.Fatal(err)
	}
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !readSignedHandIn(root, r, &got) {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer cp.Close()
	if err := handInRenewals(context.Background(), cp.Client(), cp.URL, mustHandInSigner(t, source), handIn, withdrawn); err != nil {
		t.Fatal(err)
	}
	if len(got.Withdrawn) != 1 || got.Withdrawn[0] != key {
		t.Fatalf("the control plane was told to withdraw %v", got.Withdrawn)
	}
}

// 0.5.0 candidate review: a second package made for a machine (prepared, not applied) carries keys of its
// own; the certificate of the key the running machine uses is still kept and renewed beside the new one.
func TestASecondPackageDoesNotStopTheRunningKeysRenewal(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	plan := installFromPlan(t, "../../docs/plans/three-regions.json", source)
	founding := plan.foundingRegion().controlPlane().Name
	var other string
	for _, name := range plan.MachineNames() {
		if name != founding {
			other = name
			break
		}
	}
	running := filepath.Join(t.TempDir(), "running.tar.gz")
	spare := filepath.Join(t.TempDir(), "spare.tar.gz")
	if err := carryPlanMachine(plan, source, running, other); err != nil {
		t.Fatal(err)
	}
	if err := carryPlanMachine(plan, source, spare, other); err != nil {
		t.Fatal(err)
	}
	keyOf := func(archive string) string {
		machine := unpackCarry(t, archive)
		raw, err := os.ReadFile(filepath.Join(machine, databaseServerFile))
		if err != nil {
			t.Fatal(err)
		}
		return certrenewal.PublicKeySHA256(certificatesInPEM(raw)[0])
	}
	runningKey, spareKey := keyOf(running), keyOf(spare)
	if runningKey == spareKey {
		t.Skip("the two packages carry the same database key; nothing to tell apart")
	}
	_, handIn, _, err := renewWhatThisMachineSigns(source, time.Now().UTC().Add(time.Minute), true, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	handed := map[string]bool{}
	for _, chain := range handIn {
		handed[certrenewal.PublicKeySHA256(certificatesInPEM([]byte(chain))[0])] = true
	}
	if !handed[runningKey] {
		t.Fatal("the running machine's database certificate was not renewed after a second package was made")
	}
	if !handed[spareKey] {
		t.Fatal("the second package's database certificate was not renewed")
	}
}

// revokeForTest records cert as revoked (key compromise) in the deployment's revocation ledger, under the
// deployment authority that signed it.
func revokeForTest(t *testing.T, source string, cert *x509.Certificate, now time.Time) {
	t.Helper()
	anchor, _ := os.ReadFile(filepath.Join(source, "deployment-anchor.pem"))
	root := certificatesInPEM(anchor)[0]
	for _, a := range signingAuthoritiesOf(source) {
		if cert.CheckSignatureFrom(a.cert) != nil {
			continue
		}
		if err := deploymentcrl.Refresh(filepath.Join(source, authorityDirName), filepath.Join(source, "deployment-crl"), root,
			[]deploymentcrl.Issuer{{Certificate: a.cert, Key: a.key}},
			[]deploymentcrl.Revocation{{Issuer: a.cert, Certificate: cert, Reason: 1}}, now); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("no authority of the deployment signed the certificate")
}

// 0.5.0 candidate review: a revocation names the key, so a certificate of that key under a serial the
// revocation does not name — the renewal made before it — is not renewed either.
func TestACertificateOfARevokedKeyIsNotRenewedUnderAnotherSerial(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	raw, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	original := certificatesInPEM(raw)[0]
	now := time.Now().UTC()
	if _, _, _, err := renewWhatThisMachineSigns(source, now.Add(time.Minute), true, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(source, "management.crt"))
	renewed := certificatesInPEM(raw)[0]
	if renewed.SerialNumber.Cmp(original.SerialNumber) == 0 {
		t.Fatal("the first renewal did not happen")
	}
	revokeForTest(t, source, original, now.Add(2*time.Minute)) // the old serial alone
	changed, _, withdrawn, err := renewWhatThisMachineSigns(source, now.Add(3*time.Minute), true, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range changed {
		if rel == "management.crt" {
			t.Fatal("a certificate of a revoked key was renewed because its own serial was not the one revoked")
		}
	}
	if len(withdrawn) != 1 || withdrawn[0] != certrenewal.PublicKeySHA256(original) {
		t.Fatalf("withdrawn %v", withdrawn)
	}
}

// 0.5.0 candidate review: a look with nothing due still tells the control plane which keys were revoked,
// and does not hand in the revoked key's certificate (each look hands in the certificates it holds); withdrawals
// travel even with no certificate to hand in.
func TestAWithdrawalIsHandedInWhenNothingIsDue(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	raw, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	revoked := certificatesInPEM(raw)[0]
	now := time.Now().UTC()
	revokeForTest(t, source, revoked, now)
	var got struct {
		Renewals  []string `json:"renewals"`
		Withdrawn []string `json:"withdrawn"`
	}
	puts := 0
	root, err := deploymentRootOf(source)
	if err != nil {
		t.Fatal(err)
	}
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			if !readSignedHandIn(root, r, &got) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			puts++
			return
		}
		http.NotFound(w, r)
	}))
	defer cp.Close()
	if err := renewAndTakeUp(context.Background(), source, cp.URL, "", "", now.Add(time.Minute), false, io.Discard); err != nil {
		t.Fatal(err)
	}
	key := certrenewal.PublicKeySHA256(revoked)
	if puts != 1 || len(got.Withdrawn) != 1 || got.Withdrawn[0] != key {
		t.Fatalf("hand-ins %d, withdrawn %v; want one hand-in withdrawing the revoked key", puts, got.Withdrawn)
	}
	for _, chain := range got.Renewals {
		if certrenewal.PublicKeySHA256(certificatesInPEM([]byte(chain))[0]) == key {
			t.Fatal("the revoked key's certificate was handed in")
		}
	}
	got.Withdrawn, got.Renewals, puts = nil, nil, 0
	if err := handInRenewals(context.Background(), cp.Client(), cp.URL, mustHandInSigner(t, source), nil, []string{key}); err != nil {
		t.Fatal(err)
	}
	if puts != 1 || len(got.Withdrawn) != 1 {
		t.Fatalf("a withdrawal with no certificate to hand in: %d hand-ins, withdrawn %v", puts, got.Withdrawn)
	}
}

// 0.5.0 candidate re-review, P1: the machine that signs signs nothing when it cannot read what decides whether it
// may — the deployment's root, what the deployment revoked, its issuance record — and it writes nothing.
func TestARenewalSignsNothingItCannotCheck(t *testing.T) {
	for _, c := range []struct {
		name   string
		break_ func(t *testing.T, source string)
		says   string // the cause the operator is told
	}{
		{"no deployment root", func(t *testing.T, source string) {
			if err := os.Remove(filepath.Join(source, "deployment-anchor.pem")); err != nil {
				t.Fatal(err)
			}
		}, "deployment anchor"},
		{"a ledger that cannot be read", func(t *testing.T, source string) {
			if err := os.WriteFile(filepath.Join(source, authorityDirName, "deployment-crl-ledger.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "what the deployment revoked"},
		{"an issuance record that cannot be read", func(t *testing.T, source string) {
			if err := os.WriteFile(filepath.Join(source, authorityDirName, issuedLedgerDirName, ".issued-serials.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "issuance record"},
		{"an issuance record that cannot be written", func(t *testing.T, source string) {
			if os.Geteuid() == 0 {
				t.Skip("root writes a read-only directory")
			}
			// The lock and the record can be read; the directory takes no new file, so the record cannot be replaced.
			issued := filepath.Join(source, authorityDirName, issuedLedgerDirName)
			l, err := deploymentcrl.LockIssuance(issued, nil)
			if err != nil {
				t.Fatal(err)
			}
			l.Unlock()
			if err := os.Chmod(issued, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(issued, 0o700) })
		}, "record what was signed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			source := filepath.Join(t.TempDir(), "source")
			installFromPlan(t, "../../docs/plans/three-regions.json", source)
			if err := os.MkdirAll(filepath.Join(source, authorityDirName, issuedLedgerDirName), 0o700); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(filepath.Join(source, "management.crt"))
			c.break_(t, source)
			delivered := false
			changed, _, _, err := renewWhatThisMachineSigns(source, time.Now().UTC().Add(time.Minute), true, io.Discard,
				func([]string, []string) error { delivered = true; return nil })
			if err == nil {
				t.Fatal("the look signed although it could not check")
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Fatalf("the look did not say the cause (%q): %v", c.says, err)
			}
			after, _ := os.ReadFile(filepath.Join(source, "management.crt"))
			if len(changed) != 0 || !bytes.Equal(before, after) || delivered {
				t.Fatalf("the look wrote or handed in a renewal although it could not check (changed %v, delivered %v)", changed, delivered)
			}
		})
	}
}

// 0.5.0 candidate re-review, P1: the look records the serial it signs and the serials it holds, before it writes.
func TestTheLookRecordsWhatItSignsAndHolds(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	raw, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	original := certificatesInPEM(raw)[0]
	if _, _, _, err := renewWhatThisMachineSigns(source, time.Now().UTC().Add(time.Minute), true, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(source, "management.crt"))
	renewed := certificatesInPEM(raw)[0]
	root, err := deploymentRootOf(source)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := deploymentcrl.LockIssuance(filepath.Join(source, authorityDirName, issuedLedgerDirName), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()
	record, err := deploymentcrl.ReadIssuance(lock, root)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, r := range record {
		have[r.Serial] = true
	}
	if !have[original.SerialNumber.String()] || !have[renewed.SerialNumber.String()] {
		t.Fatalf("the record holds %d serial(s) and not both the certificate held and its renewal", len(record))
	}
}

// 0.5.0 candidate re-review, P1: a revocation decided while the look waits for the issuance lock is read by the look
// once it has the lock — the key is not signed again, and is withdrawn.
func TestARevocationDecidedWhileTheLookWaitsIsHeeded(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	raw, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	target := certificatesInPEM(raw)[0]
	lock, err := deploymentcrl.LockIssuance(filepath.Join(source, authorityDirName, issuedLedgerDirName), nil)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		changed, withdrawn []string
		err                error
	}
	done := make(chan result, 1)
	now := time.Now().UTC()
	go func() {
		changed, _, withdrawn, err := renewWhatThisMachineSigns(source, now.Add(time.Minute), true, io.Discard, nil)
		done <- result{changed, withdrawn, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("the look did not wait for the issuance lock: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	revokeForTest(t, source, target, now) // the revocation, holding the lock
	lock.Unlock()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, rel := range r.changed {
		if rel == "management.crt" {
			t.Fatal("the look signed a key revoked while it waited")
		}
	}
	if len(r.withdrawn) != 1 || r.withdrawn[0] != certrenewal.PublicKeySHA256(target) {
		t.Fatalf("withdrawn %v", r.withdrawn)
	}
}

// 0.5.0 candidate re-review, P1: the hand-in runs while the issuance lock is held, so a revocation waits for it.
func TestTheHandInRunsUnderTheIssuanceLock(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	issued := filepath.Join(source, authorityDirName, issuedLedgerDirName)
	heldDuringHandIn := false
	deliver := func([]string, []string) error {
		got := make(chan struct{})
		go func() {
			l, err := deploymentcrl.LockIssuance(issued, nil)
			if err == nil {
				l.Unlock()
			}
			close(got)
		}()
		select {
		case <-got:
		case <-time.After(300 * time.Millisecond):
			heldDuringHandIn = true
		}
		return nil
	}
	if _, _, _, err := renewWhatThisMachineSigns(source, time.Now().UTC().Add(time.Minute), true, io.Discard, deliver); err != nil {
		t.Fatal(err)
	}
	if !heldDuringHandIn {
		t.Fatal("another took the issuance lock while the look handed in")
	}
}

// 0.5.0 candidate re-review, P1: the keys withdrawn come from what was revoked, not from what is still held — a
// revoked certificate removed from this machine afterwards keeps its key withdrawn.
func TestAWithdrawalOutlivesTheRevokedFile(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	raw, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	target := certificatesInPEM(raw)[0]
	revokeForTest(t, source, target, time.Now().UTC())
	for _, name := range []string{"management.crt", "management.key"} {
		if err := os.Remove(filepath.Join(source, name)); err != nil {
			t.Fatal(err)
		}
	}
	_, _, withdrawn, err := renewWhatThisMachineSigns(source, time.Now().UTC().Add(time.Minute), true, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(withdrawn) != 1 || withdrawn[0] != certrenewal.PublicKeySHA256(target) {
		t.Fatalf("withdrawn %v after the revoked certificate was removed", withdrawn)
	}
}

// 0.5.0 candidate, third review: every deployment is minted with its revocation ledger — this plan publishes no
// revocation lists — and a minting machine whose ledger is then missing (restored without it) signs nothing, writes
// nothing and hands nothing in.
func TestAMintingMachineWithoutItsLedgerSignsNothing(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	ledger := filepath.Join(source, authorityDirName, "deployment-crl-ledger.json")
	if _, err := os.Stat(ledger); err != nil {
		t.Fatalf("the deployment was minted without its revocation ledger: %v", err)
	}
	if _, _, _, err := renewWhatThisMachineSigns(source, time.Now().UTC(), false, io.Discard, nil); err != nil {
		t.Fatalf("a deployment just minted cannot run its renewal: %v", err)
	}
	if err := os.Remove(ledger); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	puts := 0
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts++
		}
		http.NotFound(w, r)
	}))
	defer cp.Close()
	err := renewAndTakeUp(context.Background(), source, cp.URL, "", "", time.Now().UTC().Add(time.Minute), true, io.Discard)
	if !errors.Is(err, deploymentcrl.ErrLedgerMissing) {
		t.Fatalf("the look without its ledger answered %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(source, "management.crt"))
	if !bytes.Equal(before, after) || puts != 0 {
		t.Fatalf("the look without its ledger wrote a renewal or handed in (%d hand-ins)", puts)
	}
	if _, err := os.Stat(ledger); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the look made a ledger in place of the missing one")
	}
}

// readSignedHandIn reads a hand-in as a control plane does (cmd/dsse-edge/deployment_certificate_renewals.go): a PUT
// to the data plane's /deployment-certificates, signed by the deployment's root over the exact body. It says whether
// the request was one; it runs in the server's goroutine, so it reports rather than failing the test.
func readSignedHandIn(root *x509.Certificate, r *http.Request, into any) bool {
	if r.Method != http.MethodPut || r.URL.Path != "/deployment-certificates" {
		return false
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return false
	}
	if certrenewal.VerifyHandIn([]*x509.Certificate{root}, raw, r.Header.Get(certrenewal.HandInSignatureHeader)) != nil {
		return false
	}
	return json.Unmarshal(raw, into) == nil
}

// mustHandInSigner is the minting machine's own signer: the deployment's root and its key under authority/.
func mustHandInSigner(t *testing.T, dir string) handInSigner {
	t.Helper()
	signer, err := handInSignerOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// testHandInSigner is a root of the test's own, for a hand-in with no deployment behind it.
func testHandInSigner(t *testing.T) handInSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return handInSigner{root: root, key: key}
}

// ★★★ EVERY CONTROL-PLANE SERVICE THE INSTALLER CAN RENDER CARRIES THE DEPLOYMENT'S ROOT (2026-11-26). A control plane
// checks the minting machine's hand-in against it (-deployment-certificate-hand-in-root's default), and any of them
// may lead. The published plans render only some of the shapes — a region's warm standby is in none of them — so
// this reads every control-plane service in the templates themselves.
func TestEveryControlPlaneTemplateCarriesTheDeploymentsRoot(t *testing.T) {
	raw, err := os.ReadFile("compose.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	header := regexp.MustCompile("(?m)(?:^|`)  ([a-z][a-z0-9-]*):\n")
	headers := header.FindAllStringSubmatchIndex(src, -1)
	seen := 0
	for i, h := range headers {
		name := src[h[2]:h[3]]
		if !strings.HasPrefix(name, "dsse-control-plane") {
			continue
		}
		seen++
		end := len(src)
		if i+1 < len(headers) {
			end = headers[i+1][0]
		}
		block := src[h[1]:end]
		if tick := strings.Index(block, "`"); tick >= 0 {
			block = block[:tick]
		}
		if !strings.Contains(block, `- "./deployment-anchor.pem:/deployment/deployment-anchor.pem:ro"`) {
			t.Fatalf("the %s template at byte %d does not carry the deployment's root where it checks a hand-in", name, h[0])
		}
	}
	if seen < 2 {
		t.Fatalf("found %d control-plane templates; the pair and the warm standby are two, so this check asserts nothing", seen)
	}
}
