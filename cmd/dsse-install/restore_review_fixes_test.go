package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// A backup of a deployment whose control plane does not close what a restore brings back would, restored, serve
// the sessions and tokens revoked since. -backup refuses it, and writes nothing.
func TestABackupOfAnImageThatDoesNotCloseARestoreIsRefused(t *testing.T) {
	f := newBackupFixture(t)
	if err := os.WriteFile(filepath.Join(f.dir, "deployment.env"), []byte("PG_PASSWORD=x\nDSSE_IMAGE=dsse:0.5.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code == 0 {
		t.Fatal("a deployment whose control plane does not close a restore was backed up")
	}
	if !strings.Contains(stderr.String(), "does not close what a restore brings back") {
		t.Fatalf("refused without saying why: %s", stderr.String())
	}
	if _, err := os.Stat(f.out); !os.IsNotExist(err) {
		t.Fatal("a refused backup left a file")
	}
	if f.dumped != nil {
		t.Fatal("the database was dumped for a backup that was refused")
	}
}

// -dir may be a link to the deployment: what is backed up is where it leads. A file the deployment holds only
// as a link is not followed, and a backup without deployment.env or the authorities is refused rather than
// written with nothing in it. A key or backup that leads into the deployment through a link is refused too.
func TestABackupReadsTheDeploymentWhereItIsAndRefusesOneMissingItsKeys(t *testing.T) {
	f := newBackupFixture(t)
	link := filepath.Join(t.TempDir(), "the-deployment")
	if err := os.Symlink(f.dir, link); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: link, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatalf("a deployment named through a link was not backed up: %s", stderr.String())
	}
	entries := readBackupForTest(t, f.out, f.key)
	if _, ok := entries["files/deployment.env"]; !ok {
		t.Fatalf("the backup through a link holds no deployment.env: %v", len(entries))
	}

	// A key that looks outside but leads inside.
	inside := filepath.Join(f.dir, "the-key-inside")
	if err := os.Rename(f.keyPath, inside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, f.keyPath); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "another.backup")
	stderr.Reset()
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: other}, f.deps("PGDMP", nil), &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "inside the deployment") {
		t.Fatalf("a key leading into the deployment through a link was used: %s", stderr.String())
	}

	// deployment.env only as a link: not followed, so not in the backup, so refused.
	g := newBackupFixture(t)
	real := filepath.Join(t.TempDir(), "deployment.env")
	if err := os.Rename(filepath.Join(g.dir, "deployment.env"), real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(g.dir, "deployment.env")); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := runBackup(backupInput{Dir: g.dir, KeyFile: g.keyPath, Out: g.out}, g.deps("PGDMP", nil), &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "holds no deployment.env") {
		t.Fatalf("a backup without deployment.env was written: %s", stderr.String())
	}
	if _, err := os.Stat(g.out); !os.IsNotExist(err) {
		t.Fatal("a refused backup left a file")
	}
}

// A backup holds the private half of every authority the deployment has, where the installer reads it: the
// root's always, each other's once its certificate is there. Issued certificates alone are not enough — a
// deployment restored from them could not add a machine or renew a certificate.
func TestABackupMustHoldTheKeysThatIssue(t *testing.T) {
	// Every case holds the update pin and its key unless it is about them: the pin is required of every backup
	// (fourteenth review, R14-6).
	update := []string{"agent-update-signing.pub", "authority/agent-update-signing.key"}
	noUpdate := []string{"deployment.env", "authority/root.key", "authority/deployment-crl-ledger.json", "authority/issued/b/node.crt", "root.crt"}
	// Exactly as long as it holds, so each case's append makes its own copy rather than sharing one array.
	base := make([]string, 0, len(noUpdate)+len(update))
	base = append(append(base, noUpdate...), update...)
	for _, tc := range []struct {
		name    string
		files   []string
		missing string
		token   bool
	}{
		{"the root and its key", base, "", false},
		{"the root key left where an earlier installer put it", append([]string{"deployment.env", "root.key", "root.crt", "authority/deployment-crl-ledger.json"}, update...), "", false},
		{"issued certificates, no root key", append([]string{"deployment.env", "authority/deployment-crl-ledger.json", "authority/issued/b/node.crt", "root.crt"}, update...), "authority/root.key", false},
		{"no revocation ledger", append([]string{"deployment.env", "authority/root.key", "root.crt"}, update...), "authority/deployment-crl-ledger.json", false},
		{"the store's authority without its key", append(base, "store-ca.pem"), "authority/store-ca-key.pem", false},
		{"the store's key where nothing reads it", append(base, "store-ca.pem", "store-ca-key.pem"), "authority/store-ca-key.pem", false},
		{"the store's authority with its key", append(base, "store-ca.pem", "authority/store-ca-key.pem"), "", false},
		{"the database's authority without its key", append(base, "database-ca.pem"), "authority/database-ca-key.pem", false},
		{"the database's authority with its key", append(base, "database-ca.pem", "authority/database-ca-key.pem"), "", false},
		{"the interception root without its key", append(base, "lantern_dsse_interception_root_ca.pem"), "lantern_dsse_interception_root_ca.key.pem", false},
		{"the interception key where nothing reads it", append(base, "lantern_dsse_interception_root_ca.pem",
			"authority/lantern_dsse_interception_root_ca.key.pem"), "lantern_dsse_interception_root_ca.key.pem", false},
		{"the interception root with its key", append(base, "lantern_dsse_interception_root_ca.pem", "lantern_dsse_interception_root_ca.key.pem"), "", false},
		{"the device key where nothing reads it", append(base, "device-ca.crt", "authority/device-ca.key"), "device-ca.key", false},
		{"the transport authority without its key", append(base, "transport-ca.crt"), "authority/transport-ca.key", false},
		{"the transport authority with its key", append(base, "transport-ca.crt", "authority/transport-ca.key"), "", false},
		{"the device authority without its key", append(base, "device-ca.crt"), "device-ca.key", false},
		{"the bundle signer without its key", append(base, "bundle-signing.pub"), "authority/bundle-signing.key", false},
		{"the management authority without its key", append(base, "management-ca.crt"), "authority/management-ca.key", false},
		{"the Console's authority without its key", append(base, "console-server-ca.crt"), "authority/console-server-ca.key", false},
		{"no settings", base[1:], "deployment.env", false},
		{"the policy signer without its key", append(base, "agent-policy-signing.pub"), "agent-policy-signing.key", false},
		{"the policy signing key where nothing reads it", append(base, "agent-policy-signing.pub", "authority/agent-policy-signing.key"),
			"agent-policy-signing.key", false},
		{"the policy signer with its key", append(base, "agent-policy-signing.pub", "agent-policy-signing.key"), "", false},
		{"the update signer without its key", append(noUpdate, "agent-update-signing.pub"), "authority/agent-update-signing.key", false},
		{"the update signing key in a token the control plane signs with", append(noUpdate, "agent-update-signing.pub"), "", true},
		{"the update signer with its key", append(noUpdate, "agent-update-signing.pub", "authority/agent-update-signing.key"), "", false},
		{"no update pin", noUpdate, "agent-update-signing.pub,authority/agent-update-signing.key", false},
		{"no update pin, the key in a token", noUpdate, "agent-update-signing.pub", true},
		{"the update key without its pin", append(noUpdate, "authority/agent-update-signing.key"), "agent-update-signing.pub", false},
		{"a token holds only the update key", append(noUpdate, "agent-update-signing.pub", "agent-policy-signing.pub"), "agent-policy-signing.key", true},
	} {
		got := strings.Join(missingDeploymentFiles(tc.files, tc.token), ",")
		if got != tc.missing {
			t.Errorf("%s: missing %q, want %q", tc.name, got, tc.missing)
		}
	}

	// A deployment the installer makes holds every one where this looks for it.
	minted := t.TempDir()
	if err := run(minted, "the-deployment.example", "Example", 3, false); err != nil {
		t.Fatalf("mint: %v", err)
	}
	files, _, err := deploymentFilesForBackup(minted)
	if err != nil {
		t.Fatal(err)
	}
	if missing := missingDeploymentFiles(files, false); len(missing) != 0 {
		t.Fatalf("a deployment the installer made reads as missing %v", missing)
	}
	for _, public := range []string{"root.crt", "transport-ca.crt", "device-ca.crt", "management-ca.crt", "bundle-signing.pub",
		"store-ca.pem", "database-ca.pem", "lantern_dsse_interception_root_ca.pem", "authority/deployment-crl-ledger.json",
		"agent-policy-signing.pub", "agent-update-signing.pub"} {
		if !slices.Contains(files, public) {
			t.Fatalf("the minted deployment has no %s, so its key was not asked for", public)
		}
	}

	// And -backup refuses one, writing nothing.
	f := newBackupFixture(t)
	if err := os.Remove(filepath.Join(f.dir, "authority", "root.key")); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code == 0 ||
		!strings.Contains(stderr.String(), "holds no authority/root.key") {
		t.Fatalf("a backup without the root key was written: %s", stderr.String())
	}
	if _, err := os.Stat(f.out); !os.IsNotExist(err) {
		t.Fatal("a refused backup left a file")
	}

	// The update-signing key is asked for unless the control plane signs releases with a token that holds it.
	g := newBackupFixture(t)
	if err := os.Remove(filepath.Join(g.dir, authorityDirName, agentUpdateSigningKeyFile)); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runBackup(backupInput{Dir: g.dir, KeyFile: g.keyPath, Out: g.out}, g.deps("PGDMP", nil), &stdout, &stderr); code == 0 ||
		!strings.Contains(stderr.String(), "holds no authority/agent-update-signing.key") {
		t.Fatalf("a backup without the update-signing key, and no token holding it, was written: %s", stderr.String())
	}
	if err := os.WriteFile(filepath.Join(g.dir, "start-control-plane.sh"),
		[]byte("exec dsse-edge -control-plane -agent-update-hsm-agent-socket=/run/dsse-hsm.sock\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := runBackup(backupInput{Dir: g.dir, KeyFile: g.keyPath, Out: g.out}, g.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatalf("a backup whose control plane signs releases with a token was refused: %s", stderr.String())
	}
}

// A backup whose image does not close a restore is not started: nothing is asked of Docker beyond whether its
// volumes are there, and what was written is taken out again so the restore can be run again into the same place.
func TestARestoreOfAnImageThatDoesNotCloseItStartsNothingAndLeavesNothing(t *testing.T) {
	f, into := backupForRestoreTest(t)
	fake := &restoreFake{}
	deps := fake.deps()
	deps.capabilities = func(context.Context, string, string, bool) (string, error) {
		return "flag provided but not defined: -capabilities\n", errors.New("exit status 2")
	}
	var stdout, stderr bytes.Buffer
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, deps, &stdout, &stderr); code == 0 {
		t.Fatal("a backup whose control plane does not close a restore was restored")
	}
	for _, call := range fake.calls {
		if !strings.HasPrefix(call, "volume ls") && !isComposeConfig(strings.Fields(call)) {
			t.Fatalf("Docker was asked to %q for a restore that was refused", call)
		}
	}
	if entries, _ := os.ReadDir(into); len(entries) != 0 {
		t.Fatalf("a refused restore left %d entries behind", len(entries))
	}
	// And the same place takes the restore once the image is one that closes it.
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, (&restoreFake{}).deps(), &stdout, &stderr); code != 0 {
		t.Fatalf("the restore could not be run again into the same place: %s", stderr.String())
	}
}

// The installer's two credentials are made again the way -bootstrap-admin made them: with the first
// administrator's session, from the sign-in -bootstrap-admin recorded (in the backup, as of the same moment).
func TestTheInstallersCredentialsAreMadeAgainWithTheFirstAdministratorsSession(t *testing.T) {
	recorded := "dsse-install: ops@example.test is this deployment's first administrator.\n\n" +
		"  password        p4ss-w0rd\n  second factor   JBSWY3DPEHPK3PXP\n  recovery codes  a b c\n"
	admin, ok := firstAdministratorFrom(recorded)
	if !ok || admin.Email != "ops@example.test" || admin.Password != "p4ss-w0rd" || admin.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("read %+v, %v", admin, ok)
	}
	if _, ok := firstAdministratorFrom("dsse-install: ops@example.test is this deployment's first administrator.\n\n  second factor   X\n"); ok {
		t.Fatal("a capture without the password (the operator chose it) read as a sign-in")
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "authority"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan, err := os.ReadFile("../../docs/plans/single-region.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, installPlanFile), plan, 0o600); err != nil {
		t.Fatal(err)
	}

	// No capture: said how to make them by hand, and nothing written.
	steps := remintSteps{pause: func(context.Context, time.Duration) {}}
	if err := remintInstallerCredentials(context.Background(), dir, steps); err == nil || !strings.Contains(err.Error(), "deployment-operator") {
		t.Fatalf("no capture, no way forward said: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, adminCredentialsFile), []byte(recorded), 0o600); err != nil {
		t.Fatal(err)
	}
	attempts, paused := 0, 0
	steps = remintSteps{
		signIn: func(cpAdmin, email, password, totpSecret string) (adminSession, error) {
			attempts++
			if email != "ops@example.test" || password != "p4ss-w0rd" || totpSecret != "JBSWY3DPEHPK3PXP" || !strings.HasPrefix(cpAdmin, "https://") {
				t.Fatalf("signed in as %q/%q/%q at %q", email, password, totpSecret, cpAdmin)
			}
			if attempts == 1 {
				// The first stage of the restore marked this thirty seconds' code as used.
				return adminSession{}, errors.New("the second factor was refused at sign-in -> 401")
			}
			return adminSession{ID: "s", CSRF: "c"}, nil
		},
		operatorToken: func(_ string, s adminSession) (string, error) {
			if s.ID != "s" {
				t.Fatal("the operator token was not made with the session")
			}
			return "operator-token", nil
		},
		readToken: func(_ string, s adminSession) (string, error) { return "read-token", nil },
		serves:    func(string, string, []string, []string) (bool, error) { return false, nil },
		pause:     func(context.Context, time.Duration) { paused++ },
	}
	if err := remintInstallerCredentials(context.Background(), dir, steps); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || paused != 1 {
		t.Fatalf("a refused second factor was not tried again after the next code: %d attempts, %d pauses", attempts, paused)
	}
	for path, want := range map[string]string{privateTokenDestination(dir): "operator-token\n", privateInstallReadTokenDestination(dir): "read-token\n"} {
		got, err := os.ReadFile(path)
		info, _ := os.Stat(path)
		if err != nil || string(got) != want || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %q %v", path, got, err)
		}
	}

	// A wrong password is not tried again.
	attempts = 0
	steps.signIn = func(string, string, string, string) (adminSession, error) {
		attempts++
		return adminSession{}, errors.New("the account was created but cannot sign in -> 401")
	}
	if err := remintInstallerCredentials(context.Background(), dir, steps); err == nil || attempts != 1 {
		t.Fatalf("a refused password: %v after %d attempts", err, attempts)
	}
}

// Run again after it stopped part way, the step uses what it already made and the control plane still accepts,
// and makes only the rest: an operator token made twice would leave the first valid, held by no file.
func TestTheInstallersCredentialsAreNotMadeTwice(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "authority"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan, err := os.ReadFile("../../docs/plans/single-region.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, installPlanFile), plan, 0o600); err != nil {
		t.Fatal(err)
	}
	recorded := "dsse-install: ops@example.test is this deployment's first administrator.\n\n  password        p4ss-w0rd\n  second factor   JBSWY3DPEHPK3PXP\n"
	if err := os.WriteFile(filepath.Join(dir, adminCredentialsFile), []byte(recorded), 0o600); err != nil {
		t.Fatal(err)
	}
	// The control plane, answering for each token it made as it answers for the installer's (testdata).
	answers := controlPlaneTokenAnswers(t)
	accepted := map[string]string{} // token -> which of the installer's tokens it is
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		which, ok := accepted[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(answers[which].Session)
	}))
	defer server.Close()
	made := map[string]int{}
	readFails := true
	signIns := 0
	steps := remintSteps{
		signIn: func(string, string, string, string) (adminSession, error) {
			signIns++
			return adminSession{ID: "s"}, nil
		},
		operatorToken: func(string, adminSession) (string, error) {
			made["operator"]++
			token := fmt.Sprintf("operator-%d", made["operator"])
			accepted[token] = "operator"
			return token, nil
		},
		readToken: func(string, adminSession) (string, error) {
			if readFails {
				return "", errors.New("create installation read credential refused (HTTP 503)")
			}
			made["read"]++
			token := fmt.Sprintf("read-%d", made["read"])
			accepted[token] = "read"
			return token, nil
		},
		serves: func(_, token string, roles, scopes []string) (bool, error) {
			return savedTokenServes(server.Client(), server.URL, token, roles, scopes)
		},
		pause: func(context.Context, time.Duration) {},
	}
	// A token the backup brought back, revoked by the first stage: not accepted, so made again.
	if err := os.WriteFile(privateTokenDestination(dir), []byte("from-the-backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := remintInstallerCredentials(context.Background(), dir, steps); err == nil {
		t.Fatal("a read token that could not be made was reported as made")
	}
	if got, _ := os.ReadFile(privateTokenDestination(dir)); string(got) != "operator-1\n" {
		t.Fatalf("the operator token made before the failure was not saved: %q", got)
	}
	readFails = false
	if err := remintInstallerCredentials(context.Background(), dir, steps); err != nil {
		t.Fatal(err)
	}
	if made["operator"] != 1 || made["read"] != 1 {
		t.Fatalf("run again, it made %d operator and %d read tokens", made["operator"], made["read"])
	}
	if got, _ := os.ReadFile(privateInstallReadTokenDestination(dir)); string(got) != "read-1\n" {
		t.Fatalf("read token %q", got)
	}
	// Both there and accepted: nothing is made, and nobody signs in.
	before := signIns
	if err := remintInstallerCredentials(context.Background(), dir, steps); err != nil || signIns != before || made["operator"] != 1 {
		t.Fatalf("a third run with both in place: %v, %d sign-ins, %d operator tokens", err, signIns-before, made["operator"])
	}
	// The control plane cannot be asked: nothing is made rather than perhaps a second one.
	steps.serves = func(string, string, []string, []string) (bool, error) { return false, errors.New("connection refused") }
	if err := remintInstallerCredentials(context.Background(), dir, steps); err == nil || made["operator"] != 1 {
		t.Fatalf("with the control plane unreachable: %v, %d operator tokens", err, made["operator"])
	}
}

// controlPlaneTokenAnswers is what the control plane answers about the installer's two tokens: what it is asked
// to make, and GET /admin/session for the token made (kept so by dsse-edge's
// TestTheInstallersTokensAreAnsweredAsItsTestdataSays).
type controlPlaneTokenAnswer struct {
	Request json.RawMessage `json:"request"`
	Session map[string]any  `json:"session"`
}

func controlPlaneTokenAnswers(t *testing.T) map[string]controlPlaneTokenAnswer {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "control_plane_token_answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var answers map[string]controlPlaneTokenAnswer
	if err := json.Unmarshal(raw, &answers); err != nil {
		t.Fatal(err)
	}
	return answers
}

// The installer asks for the two tokens exactly as the control plane was asked for them in the testdata.
func TestTheInstallerAsksForItsTokensAsTheTestdataSays(t *testing.T) {
	answers := controlPlaneTokenAnswers(t)
	var asked []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"raw_token":"made"}`))
	}))
	defer server.Close()
	for name, mint := range map[string]func(*http.Client, string, adminSession) (string, error){
		"operator": mintOperatorToken, "read": mintInstallationReadToken,
	} {
		if _, err := mint(server.Client(), server.URL, adminSession{ID: "s", CSRF: "c"}); err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(asked, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(answers[name].Request, &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("the %s token is asked for as %s; the testdata's control plane was asked %s", name, asked, answers[name].Request)
		}
	}
}

// What the control plane says of a token decides: the credential named, or not — by the control plane's own
// answers for the installer's two tokens.
func TestASavedTokenIsAskedOfTheControlPlane(t *testing.T) {
	cp := controlPlaneTokenAnswers(t)
	asJSON := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	notAnAPIToken := map[string]any{}
	for k, v := range cp["operator"].Session {
		notAnAPIToken[k] = v
	}
	delete(notAnAPIToken, "api_token_id")
	fewer := map[string]any{}
	for k, v := range cp["operator"].Session {
		fewer[k] = v
	}
	fewer["scopes"] = []string{"admin.state.read"}
	answers := map[string]struct {
		code int
		body string
	}{
		"operator": {200, asJSON(cp["operator"].Session)},
		"read":     {200, asJSON(cp["read"].Session)},
		"session":  {200, asJSON(notAnAPIToken)},
		"fewer":    {200, asJSON(fewer)},
		"revoked":  {401, `{"error":"unauthorized"}`},
		"busy":     {503, `{"error":"restoring"}`},
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/session" || r.Method != http.MethodGet {
			t.Errorf("asked %s %s", r.Method, r.URL.Path)
		}
		a := answers[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		w.WriteHeader(a.code)
		_, _ = w.Write([]byte(a.body))
	}))
	defer server.Close()
	operator, read := []string{"admin", "super_admin"}, []string{"admin"}
	for _, tc := range []struct {
		token         string
		roles, scopes []string
		serving       bool
		fails         bool
	}{
		{"operator", operator, nil, true, false},
		{"read", read, []string{"admin.state.read"}, true, false},
		{"read", operator, nil, false, false},
		{"operator", read, []string{"admin.state.read"}, false, false},
		{"session", operator, nil, false, false},
		{"fewer", operator, nil, false, false},
		{"revoked", operator, nil, false, false},
		{"busy", operator, nil, false, true},
	} {
		serving, err := savedTokenServes(server.Client(), server.URL, tc.token, tc.roles, tc.scopes)
		if serving != tc.serving || (err != nil) != tc.fails {
			t.Errorf("%s as %v %v: %v, %v", tc.token, tc.roles, tc.scopes, serving, err)
		}
	}
}

// The backup looks for each private half where the deployment reads it, so a backup that passes restores keys
// the deployment can use: with every place the backup accepts emptied, each reader fails; with the key back at the
// last place it accepts, the reader works. And the revocation-list host checks the keys where the backup asks.
func TestTheBackupLooksForEachKeyWhereTheDeploymentReadsIt(t *testing.T) {
	minted := t.TempDir()
	if err := run(minted, "the-deployment.example", "Example", 3, false); err != nil {
		t.Fatalf("mint: %v", err)
	}
	readers := map[string]func(dir string) error{
		"root.key":              func(dir string) error { _, err := loadAuthorities(dir); return err },
		"management-ca.key":     func(dir string) error { _, err := loadAuthorities(dir); return err },
		"console-server-ca.key": func(dir string) error { _, err := loadAuthorities(dir); return err },
		"transport-ca.key":      func(dir string) error { _, err := loadAuthorities(dir); return err },
		"device-ca.key":         func(dir string) error { _, err := loadAuthorities(dir); return err },
		storeCAKeyFile:          func(dir string) error { _, err := loadStoreAuthority(dir); return err },
		databaseCAKeyFile:       func(dir string) error { _, err := loadDatabaseAuthority(dir); return err },
	}
	for _, a := range issuingAuthorities {
		read, ok := readers[a.private]
		if !ok {
			continue // the bundle signer's and the interception root's are read by the mint and the Edge
		}
		key, err := os.ReadFile(filepath.Join(minted, filepath.FromSlash(a.at[0])))
		if err != nil {
			t.Fatalf("%s: the minted deployment has no %s: %v", a.private, a.at[0], err)
		}
		for _, at := range a.at {
			_ = os.Remove(filepath.Join(minted, filepath.FromSlash(at)))
		}
		if err := read(minted); err == nil {
			t.Errorf("%s: read with none of %v there — the backup does not ask for where it is read", a.private, a.at)
		}
		last := filepath.Join(minted, filepath.FromSlash(a.at[len(a.at)-1]))
		if err := os.WriteFile(last, key, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := read(minted); err != nil {
			t.Errorf("%s at %s, where the backup accepts it, is not read: %v", a.private, a.at[len(a.at)-1], err)
		}
		_ = os.Remove(last)
		if err := os.WriteFile(filepath.Join(minted, filepath.FromSlash(a.at[0])), key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := deploymentCRLActivationScript("/srv/dsse", "/var/lib/stage", "/var/lib/stage/x", "/usr/local/bin/crl", "/etc/systemd/system", 1000, []string{"root.crl"}, []string{"a.service", "b.service", "c.timer", "d.service"})
	at := map[string]string{}
	for _, a := range issuingAuthorities {
		at[a.private] = a.at[0]
	}
	for _, private := range []string{"root.key", "management-ca.key", "console-server-ca.key", "transport-ca.key", "device-ca.key", interceptionRootKeyFile} {
		if !strings.Contains(script, "check_private '/srv/dsse/"+at[private]+"'") {
			t.Errorf("the revocation-list host checks %s somewhere other than %s, where the backup asks for it", private, at[private])
		}
	}
	if !strings.Contains(script, "check_private '/srv/dsse/"+deploymentCRLLedger+"'") {
		t.Errorf("the revocation-list host checks its ledger somewhere other than %s", deploymentCRLLedger)
	}
	// The control plane signs policy with the key where the backup asks for it, and -verify finds the
	// update-signing key where the backup asks for it.
	if !strings.Contains(launchScripts(minted)["start-control-plane.sh"], `-agent-policy-signing-key="$here/`+at[agentPolicySigningKeyFile]+`"`) {
		t.Errorf("the control plane reads its policy signing key somewhere other than %s", at[agentPolicySigningKeyFile])
	}
	cannotPublish := func() bool {
		for _, r := range verifyAnEndpointCanBeInstalled(minted) {
			if strings.Contains(r.note, "there is no way to publish a release") {
				return true
			}
		}
		return false
	}
	if cannotPublish() {
		t.Fatal("the minted deployment reads as unable to publish a release")
	}
	update := filepath.Join(minted, filepath.FromSlash(at[agentUpdateSigningKeyFile]))
	key, err := os.ReadFile(update)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(update); err != nil {
		t.Fatal(err)
	}
	if !cannotPublish() {
		t.Errorf("-verify finds the update-signing key somewhere other than %s", at[agentUpdateSigningKeyFile])
	}
	if err := os.WriteFile(update, key, 0o600); err != nil {
		t.Fatal(err)
	}
}
