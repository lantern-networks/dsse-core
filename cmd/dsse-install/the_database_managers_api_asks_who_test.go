package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// patroniForTest plays Patroni's API as a member of the deployment in dir serves it: over TLS, with the database's
// certificate where dir holds one, and otherwise with one of a database CA made here and written to dir.
func patroniForTest(t *testing.T, dir string, handler http.Handler) *httptest.Server {
	t.Helper()
	certPath, keyPath := filepath.Join(dir, databaseServerFile), filepath.Join(dir, databaseServerKeyFile)
	if _, err := os.Stat(certPath); err != nil {
		databaseAuthorityForTest(t, dir)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// databaseAuthorityOfATest is a database CA made for a test, which signs the certificates a member would hold.
type databaseAuthorityOfATest struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func newDatabaseAuthorityOfATest(t *testing.T) *databaseAuthorityOfATest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a database CA made for a test"},
		NotBefore: time.Now().Add(-1000 * time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &databaseAuthorityOfATest{cert: cert, der: der, key: key}
}

// member is a member's certificate of this authority for key, valid from from to to, for the names a test server is
// reached at unless others are given.
func (a *databaseAuthorityOfATest) member(t *testing.T, key *ecdsa.PrivateKey, from, to time.Time, dnsNames ...string) tls.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "dsse-postgres-a"}, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if len(dnsNames) == 0 {
		leaf.DNSNames, leaf.IPAddresses = []string{"dsse-postgres-a", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		leaf.DNSNames = dnsNames
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// writeTo writes the authority and a member's certificate and key into dir, as an installation holds them.
func (a *databaseAuthorityOfATest) writeTo(t *testing.T, dir string, member tls.Certificate) {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(member.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{databaseCAFile: {Type: "CERTIFICATE", Bytes: a.der},
		databaseServerFile: {Type: "CERTIFICATE", Bytes: member.Certificate[0]}, databaseServerKeyFile: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// databaseAuthorityForTest writes a database CA and a member's certificate of it into dir, as an installation does.
func databaseAuthorityForTest(t *testing.T, dir string) (*databaseAuthorityOfATest, *ecdsa.PrivateKey) {
	t.Helper()
	authority := newDatabaseAuthorityOfATest(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority.writeTo(t, dir, authority.member(t, key, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)))
	return authority, key
}

// patroniShowing plays Patroni's API with the certificate given, whatever a directory holds.
func patroniShowing(t *testing.T, shown tls.Certificate, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{shown}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// Patroni's API is published on each database machine's address, and it took a restart, a switchover, a
// reinitialise and an edit of the cluster's configuration from whatever could connect. Every database member is now
// configured with one credential for those requests, the same on every machine; the service that asks the database
// to read a renewed certificate is handed it; and a machine with no database member holds neither.
func TestTheDatabaseManagersAPIIsGivenACredential(t *testing.T) {
	work := t.TempDir()
	dir := filepath.Join(work, "region-a")
	plan := installFromPlan(t, writePlan(t, work), dir)

	founding := envFromText(t, deploymentFileContents(t, dir, "deployment.env"))
	superuser, credential := founding["PG_SUPERUSER_PASSWORD"], founding[patroniAPIPasswordKey]
	if superuser == "" || credential == "" || credential != patroniAPIPasswordFrom(superuser) {
		t.Fatalf("the founding machine's deployment.env does not hold the credential worked out from the database's password (%d and %d characters)", len(superuser), len(credential))
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(credential) || strings.Contains(credential, superuser) {
		t.Fatal("the credential is not sixty-four hexadecimal digits that say nothing of the database's password")
	}

	configured := regexp.MustCompile(`restapi: \{connect_address: "\$\{DSSE_PG_A_API_ADVERTISE:-dsse-postgres-a:8008\}", authentication: \{username: "` +
		patroniAPIUser + `", password: "\$\{` + patroniAPIPasswordKey + `:\?[^}]+\}"\}\}`)
	handed := "    environment:\n      " + patroniAPIPasswordKey + ": ${" + patroniAPIPasswordKey + "}\n"
	// And the API is served over TLS with the database's certificate, asked over TLS by the door and by the renewal.
	served := "      SSL_RESTAPI_CERTIFICATE_FILE: /run/dsse-postgres-tls/database-server.pem\n" +
		"      SSL_RESTAPI_PRIVATE_KEY_FILE: /run/dsse-postgres-tls/database-server-key.pem\n" +
		"      SSL_RESTAPI_CA_FILE: /run/dsse-postgres-tls/database-ca.pem\n"
	members := 0
	check := func(who, compose, door string, env map[string]string) {
		t.Helper()
		hasMember := strings.Contains(compose, "\n  "+databaseMemberService+":")
		if !hasMember {
			if strings.Contains(compose, patroniAPIPasswordKey) || env[patroniAPIPasswordKey] != "" {
				t.Errorf("%s runs no database member and is given the credential of one", who)
			}
			return
		}
		members++
		line := ""
		for _, l := range strings.Split(compose, "\n") {
			if strings.Contains(l, "SPILO_CONFIGURATION:") && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				line = l
			}
		}
		if !configured.MatchString(line) {
			t.Errorf("%s: Patroni's API is not configured to ask for the credential:\n%s", who, line)
		}
		if env[patroniAPIPasswordKey] != credential {
			t.Errorf("%s holds another credential than the founding machine, or none", who)
		}
		renewal := compose[strings.Index(compose, "\n  dsse-certificate-renewal:")+1:]
		if !strings.Contains(renewal, "-renewal-patroni") || !strings.Contains(renewal, handed) {
			t.Errorf("%s: the service that asks the database to read a renewed certificate is not handed the credential", who)
		}
		if !strings.Contains(renewal, `"-renewal-patroni", "${DSSE_CERTIFICATE_RENEWAL_PATRONI:-https://dsse-postgres-a:8008}"`) {
			t.Errorf("%s: the renewal service does not ask Patroni over TLS", who)
		}
		if !strings.Contains(compose, served) {
			t.Errorf("%s: Patroni's API is not served with the database's certificate", who)
		}
		// Without a client certificate of its own Patroni accepts any certificate from another member, and it
		// sends the credential with every request.
		if !strings.Contains(line, `, ctl: {cacert: /run/dsse-postgres-tls/database-ca.pem, certfile: /run/dsse-postgres-tls/store-client.pem, keyfile: /run/dsse-postgres-tls/store-client-key.pem}}'`) {
			t.Errorf("%s: Patroni is not given what makes it check the other members' certificates:\n%s", who, line)
		}
		if !strings.Contains(compose, `      - "./database-ca.pem:/deployment/database-ca.pem:ro"`) {
			t.Errorf("%s: the database's door is not given the CA its question is checked against", who)
		}
		// Every member the door asks, here and on the other machines, is asked over TLS and believed only with a
		// certificate of the database CA.
		asked := 0
		for _, line := range strings.Split(door, "\n") {
			if !strings.Contains(line, " check port ") || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			asked++
			if !strings.Contains(line, " check-ssl verify required ca-file /deployment/database-ca.pem") {
				t.Errorf("%s: the door asks a member in the clear: %s", who, strings.TrimSpace(line))
			}
		}
		if asked == 0 {
			t.Errorf("%s: the door asks no member which one is the primary", who)
		}
	}
	check("the founding machine", deploymentFileContents(t, dir, "docker-compose.yml"), deploymentFileContents(t, dir, "haproxy-postgres.cfg"), founding)
	for _, region := range plan.Regions {
		for _, machine := range region.Machines {
			if region.Founding && machine.Name == region.controlPlane().Name {
				continue
			}
			dest := filepath.Join(t.TempDir(), machine.Name+".tar.gz")
			if err := carryPlanMachine(plan, dir, dest, machine.Name); err != nil {
				t.Fatalf("%s: %v", machine.Name, err)
			}
			compose, door := fileFromTarball(t, dest, "docker-compose.yml"), ""
			if strings.Contains(compose, "\n  "+databaseMemberService+":") {
				door = fileFromTarball(t, dest, "haproxy-postgres.cfg")
			}
			check(machine.Name, compose, door, envFromText(t, fileFromTarball(t, dest, "deployment.env")))
		}
	}
	if members < 2 {
		t.Fatalf("the premise: a plan with database members on several machines, and %d were looked at", members)
	}
}

func envFromText(t *testing.T, text string) map[string]string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "deployment.env")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := readEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range env {
		env[k] = unquotedEnv(v)
	}
	return env
}

// A machine that is upgraded keeps its deployment.env, and nothing carries a new secret between the machines of an
// installed deployment. Each works the credential out from the database's password, which every database member
// already holds, so they all arrive at one value; a machine that holds no such password is left as it was.
func TestAnUpgradeGivesTheDatabaseManagerItsCredential(t *testing.T) {
	machine := func(env string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte(env), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := carryDatabaseManagerCredential(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	read := func(dir string) map[string]string {
		t.Helper()
		return envFromText(t, deploymentFileContents(t, dir, "deployment.env"))
	}
	one := machine("DSSE_NODE_NAME='node-a'\nPG_SUPERUSER_PASSWORD='the-databases-password'\nADMIN_TOKEN='keep'\n")
	two := machine("PG_SUPERUSER_PASSWORD='the-databases-password'\nDSSE_NODE_NAME='node-b'\n")
	got := read(one)
	if got[patroniAPIPasswordKey] == "" || got[patroniAPIPasswordKey] != read(two)[patroniAPIPasswordKey] {
		t.Fatal("two machines of one deployment did not arrive at one credential")
	}
	if got["ADMIN_TOKEN"] != "keep" || got["PG_SUPERUSER_PASSWORD"] != "the-databases-password" || got["DSSE_NODE_NAME"] != "node-a" {
		t.Fatalf("the upgrade changed what the machine already held: %d settings", len(got))
	}
	if info, err := os.Stat(filepath.Join(one, "deployment.env")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("deployment.env is no longer its owner's alone: %v", err)
	}
	before := deploymentFileContents(t, one, "deployment.env")
	if err := carryDatabaseManagerCredential(one); err != nil {
		t.Fatal(err)
	}
	if deploymentFileContents(t, one, "deployment.env") != before {
		t.Fatal("a second upgrade wrote the credential again")
	}
	if other := read(machine("PG_SUPERUSER_PASSWORD='another-deployments-password'\n")); other[patroniAPIPasswordKey] == got[patroniAPIPasswordKey] {
		t.Fatal("two deployments share a credential")
	}
	if kept := read(machine("PG_SUPERUSER_PASSWORD='the-databases-password'\n" + patroniAPIPasswordKey + "='chosen'\n")); kept[patroniAPIPasswordKey] != "chosen" {
		t.Fatal("a credential the machine already held was replaced")
	}
	if none := read(machine("DSSE_NODE_NAME='an-edge'\nFLEET_SECRET='keep'\n")); none[patroniAPIPasswordKey] != "" || len(none) != 2 {
		t.Fatalf("a machine with no database member was given a credential: %d settings", len(none))
	}
	// The upgrade does this before it writes the compose file, which starts no database member without it.
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatal(err)
	}
	derived := string(src[strings.Index(string(src), "func upgradeDerivedFiles("):])
	carry, rewrite := strings.Index(derived, "carryDatabaseManagerCredential(dir)"), strings.Index(derived, "rewriteGeneratedFiles(dir)")
	if carry < 0 || rewrite < 0 || carry > rewrite {
		t.Fatal("the upgrade does not give the credential before it writes the compose file")
	}
}

// A repair — the installer run again on a deployment an earlier installer made — writes the same compose file an
// upgrade writes, and a carry made from such a directory gives another machine that compose file. Neither left the
// credential behind: the repaired deployment could not be started again, and the carried machine not at all.
func TestARepairAndACarryGiveTheDatabaseManagerItsCredentialToo(t *testing.T) {
	work := t.TempDir()
	dir := filepath.Join(work, "region-a")
	plan := installFromPlan(t, writePlan(t, work), dir)
	envPath := filepath.Join(dir, "deployment.env")
	want := envFromText(t, deploymentFileContents(t, dir, "deployment.env"))[patroniAPIPasswordKey]
	// As an earlier installer left it: no credential.
	earlier := func() {
		t.Helper()
		kept := []string{}
		for _, line := range strings.Split(deploymentFileContents(t, dir, "deployment.env"), "\n") {
			if !strings.HasPrefix(line, patroniAPIPasswordKey+"=") {
				kept = append(kept, line)
			}
		}
		if err := os.WriteFile(envPath, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
			t.Fatal(err)
		}
		if envFromText(t, deploymentFileContents(t, dir, "deployment.env"))[patroniAPIPasswordKey] != "" {
			t.Fatal("the premise: a deployment.env with no credential")
		}
	}
	if want == "" {
		t.Fatal("the premise: an installation that holds the credential")
	}

	earlier()
	carriedTo := 0
	for _, region := range plan.Regions {
		for _, machine := range region.Machines {
			if region.Founding && machine.Name == region.controlPlane().Name {
				continue
			}
			dest := filepath.Join(t.TempDir(), machine.Name+".tar.gz")
			if err := carryPlanMachine(plan, dir, dest, machine.Name); err != nil {
				t.Fatalf("%s: %v", machine.Name, err)
			}
			compose, env := fileFromTarball(t, dest, "docker-compose.yml"), envFromText(t, fileFromTarball(t, dest, "deployment.env"))
			if !strings.Contains(compose, "${"+patroniAPIPasswordKey+":?") {
				continue
			}
			carriedTo++
			if env[patroniAPIPasswordKey] != want {
				t.Errorf("%s was carried a compose file that asks for the credential, and not the credential", machine.Name)
			}
		}
	}
	if carriedTo == 0 {
		t.Fatal("the premise: a machine that is carried a database member")
	}
	if envFromText(t, deploymentFileContents(t, dir, "deployment.env"))[patroniAPIPasswordKey] != "" {
		t.Fatal("a carry wrote to the directory it was made from")
	}

	if err := repairDerivedFiles(dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(deploymentFileContents(t, dir, "docker-compose.yml"), "${"+patroniAPIPasswordKey+":?") {
		t.Fatal("the premise: the repair wrote a compose file that asks for the credential")
	}
	if got := envFromText(t, deploymentFileContents(t, dir, "deployment.env"))[patroniAPIPasswordKey]; got != want {
		t.Fatal("the repair wrote a compose file that asks for the credential, and left deployment.env without it")
	}
	if info, err := os.Stat(envPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("deployment.env is no longer its owner's alone: %v", err)
	}
	// A directory with no deployment.env yet — an installation in progress — is not an error to the compose writer.
	if err := carryDatabaseManagerCredential(t.TempDir()); !os.IsNotExist(err) {
		t.Fatalf("a directory with no deployment.env: %v", err)
	}
	src, err := os.ReadFile("compose.go")
	if err != nil {
		t.Fatal(err)
	}
	writer := string(src[strings.Index(string(src), "func composeFileFor("):])
	give, write := strings.Index(writer, "carryDatabaseManagerCredential(dir)"), strings.Index(writer, "return composeFileTo(dir, path, shape)")
	if give < 0 || write < 0 || give > write {
		t.Fatal("the compose file is written before the credential it asks for is given")
	}
}

// Asking the database to read its renewed certificate is a change, and Patroni takes it with the credential: the
// one the service was handed, or the one in the deployment directory when an operator runs the renewal by hand. The
// credential is sent over TLS, and only to an API that shows a certificate of this deployment's database CA.
func TestTheRenewalAsksTheDatabaseWithTheCredential(t *testing.T) {
	const credential = "0123456789abcdef"
	dir := t.TempDir()
	asked := 0
	member := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Path != "/reload" {
			t.Errorf("asked %s %s", r.Method, r.URL.Path)
		}
		if !ok || user != patroniAPIUser || password != credential {
			w.Header().Set("WWW-Authenticate", `Basic realm="Patroni"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked++
		w.WriteHeader(http.StatusAccepted)
	})
	patroni := patroniForTest(t, dir, member)
	if err := askPatroniToReload(context.Background(), dir, patroni.URL+"/", credential); err != nil || asked != 1 {
		t.Fatalf("the reload was not taken with the credential: %v", err)
	}
	// An address written for a release whose API answered in the clear is asked over TLS all the same.
	if err := askPatroniToReload(context.Background(), dir, "http://"+strings.TrimPrefix(patroni.URL, "https://"), credential); err != nil || asked != 2 {
		t.Fatalf("an address written with http:// was not asked over TLS: %v", err)
	}
	for _, wrong := range []string{"", "another"} {
		if err := askPatroniToReload(context.Background(), dir, patroni.URL, wrong); err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), patroniAPIPasswordKey) {
			t.Fatalf("a reload asked with %q: %v", wrong, err)
		}
	}
	if asked != 2 {
		t.Fatal("a reload asked without the credential was taken")
	}

	// ★ THE CREDENTIAL GOES NOWHERE ELSE. An API that answers in the clear, and one that shows a certificate of
	// another authority, are not sent the request at all.
	heard := 0
	listens := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		heard++
		w.WriteHeader(http.StatusAccepted)
	})
	clear := httptest.NewServer(listens)
	defer clear.Close()
	another := patroniForTest(t, t.TempDir(), listens) // of a database CA that is not this deployment's
	for name, at := range map[string]string{"in the clear": clear.URL, "with another authority's certificate": another.URL} {
		if err := askPatroniToReload(context.Background(), dir, at, credential); err == nil {
			t.Errorf("an API that answers %s was asked, and the credential sent", name)
		}
	}
	if heard != 0 {
		t.Fatalf("the credential was sent to an API that is not this deployment's (%d requests)", heard)
	}
	// And with no database CA to check against, nothing is asked.
	if err := askPatroniToReload(context.Background(), t.TempDir(), patroni.URL, credential); err == nil || !strings.Contains(err.Error(), databaseCAFile) || asked != 2 {
		t.Fatalf("with no database CA in the directory: %v", err)
	}
	for at, want := range map[string]string{"10.0.0.7:18008": "https://10.0.0.7:18008", "http://dsse-postgres-a:8008/": "https://dsse-postgres-a:8008",
		"https://dsse-postgres-a:8008": "https://dsse-postgres-a:8008"} {
		if got := patroniAPIURL(at); got != want {
			t.Errorf("Patroni at %q is asked at %q, want %q", at, got, want)
		}
	}

	t.Setenv(patroniAPIPasswordKey, "")
	if got := patroniAPIPasswordHere(t.TempDir()); got != "" {
		t.Fatalf("a directory with no deployment.env gave a credential of %d characters", len(got))
	}
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte(patroniAPIPasswordKey+"='from-the-directory'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := patroniAPIPasswordHere(dir); got != "from-the-directory" {
		t.Fatal("the credential in the deployment directory was not read")
	}
	t.Setenv(patroniAPIPasswordKey, "handed-to-the-service")
	if got := patroniAPIPasswordHere(dir); got != "handed-to-the-service" {
		t.Fatal("the credential the service was handed was not used")
	}
	src, err := os.ReadFile("certificate_renewal.go")
	if err != nil || !strings.Contains(string(src), "askPatroniToReload(ctx, dir, patroni, patroniAPIPasswordHere(dir))") {
		t.Fatalf("the renewal does not ask with the credential (%v)", err)
	}
}

// A machine that was off while its database certificate ran out comes back: the renewal puts the new certificate in
// place, and Patroni still serves the one it loaded until it is asked to reload. The request that asks reaches it —
// the ended certificate is the member's own, of the database CA and of the key the renewed one is for — and reaches
// nothing else that shows an ended certificate.
func TestTheRenewalReachesAMemberWhoseCertificateHasEnded(t *testing.T) {
	const credential = "0123456789abcdef"
	dir := t.TempDir()
	authority, key := databaseAuthorityForTest(t, dir) // the renewed certificate, in place
	now := time.Now()
	ended := authority.member(t, key, now.Add(-400*time.Hour), now.Add(-time.Hour))
	asked := 0
	member := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, password, ok := r.BasicAuth(); ok && password == credential && r.Method == http.MethodPost && r.URL.Path == "/reload" {
			asked++
		}
		w.WriteHeader(http.StatusAccepted)
	})
	stillServing := patroniShowing(t, ended, member)
	if err := askPatroniToReload(context.Background(), dir, stillServing.URL, credential); err != nil || asked != 1 {
		t.Fatalf("the member that still serves its ended certificate could not be asked to read the new one: %v", err)
	}
	// -verify does not make that allowance: it reports what a client of the database would meet.
	if err := os.WriteFile(filepath.Join(dir, composeFileName()), []byte("services:\n  "+databaseMemberService+":\n    image: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, here := verifyTheDatabaseManagerAsksWho(dir, map[string]string{"DSSE_PG_A_API_PUBLISH": strings.TrimPrefix(stillServing.URL, "https://")}); !here || got.ok {
		t.Fatalf("-verify passed a member that serves an ended certificate: %+v", got)
	}

	heard := 0
	listens := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { heard++ })
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stranger := newDatabaseAuthorityOfATest(t)
	for name, shown := range map[string]tls.Certificate{
		"an ended certificate of the database CA for another key":   authority.member(t, otherKey, now.Add(-400*time.Hour), now.Add(-time.Hour)),
		"an ended certificate of another authority":                 stranger.member(t, otherKey, now.Add(-400*time.Hour), now.Add(-time.Hour)),
		"an ended certificate of the member's key for another name": authority.member(t, key, now.Add(-400*time.Hour), now.Add(-time.Hour), "elsewhere.example"),
		"a certificate of another authority that has not ended":     stranger.member(t, otherKey, now.Add(-time.Hour), now.Add(time.Hour)),
	} {
		if err := askPatroniToReload(context.Background(), dir, patroniShowing(t, shown, listens).URL, credential); err == nil {
			t.Errorf("an API that shows %s was asked, and the credential sent", name)
		}
	}
	if heard != 0 || asked != 1 {
		t.Fatalf("the credential was sent to an API that is not this member's (%d requests)", heard)
	}
	// With no renewed certificate in the directory there is nothing to tell the member's ended certificate by.
	if err := os.Remove(filepath.Join(dir, databaseServerFile)); err != nil {
		t.Fatal(err)
	}
	if err := askPatroniToReload(context.Background(), dir, stillServing.URL, credential); err == nil || asked != 1 {
		t.Fatalf("an ended certificate was accepted with nothing to tell it by: %v", err)
	}
}

// -verify sends this machine's Patroni, over TLS, a change that changes nothing, without a credential, and passes
// only when it is refused unread by an API that shows a certificate of the database CA.
func TestVerifyAsksTheDatabaseManagerWithoutACredential(t *testing.T) {
	answer := http.StatusUnauthorized
	dir := t.TempDir()
	patroni := patroniForTest(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPatch || r.URL.Path != "/config" || len(body) != 0 || r.Header.Get("Authorization") != "" {
			t.Errorf("asked %s %s with %d octets and Authorization %q", r.Method, r.URL.Path, len(body), r.Header.Get("Authorization"))
		}
		w.WriteHeader(answer)
	}))
	env := map[string]string{"DSSE_PG_A_API_PUBLISH": strings.TrimPrefix(patroni.URL, "https://")}
	if _, here := verifyTheDatabaseManagerAsksWho(dir, env); here {
		t.Fatal("a directory with no compose file was asked about a database member")
	}
	if err := os.WriteFile(filepath.Join(dir, composeFileName()), []byte("services:\n  dsse-edge-a:\n    image: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, here := verifyTheDatabaseManagerAsksWho(dir, env); here {
		t.Fatal("a machine with no database member was asked about one")
	}
	if err := os.WriteFile(filepath.Join(dir, composeFileName()), []byte("services:\n  "+databaseMemberService+":\n    image: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, here := verifyTheDatabaseManagerAsksWho(dir, env); !here || !got.ok || !strings.Contains(got.note, "401") || !strings.Contains(got.note, "TLS") {
		t.Fatalf("a Patroni that refuses: here=%v %+v", here, got)
	}
	for _, read := range []int{http.StatusOK, http.StatusBadRequest, http.StatusLengthRequired} {
		answer = read
		if got, here := verifyTheDatabaseManagerAsksWho(dir, env); !here || got.ok || !strings.Contains(got.note, "-upgrade") {
			t.Fatalf("a Patroni that reads the change (HTTP %d): here=%v %+v", read, here, got)
		}
	}
	// A member of an earlier release answers in the clear: it is not heard, whatever it would have said.
	answer = http.StatusUnauthorized
	clear := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer clear.Close()
	if got, here := verifyTheDatabaseManagerAsksWho(dir, map[string]string{"DSSE_PG_A_API_PUBLISH": strings.TrimPrefix(clear.URL, "http://")}); !here || got.ok || !strings.Contains(got.note, "-upgrade") {
		t.Fatalf("a Patroni that answers in the clear: here=%v %+v", here, got)
	}
	patroni.Close()
	if got, here := verifyTheDatabaseManagerAsksWho(dir, env); !here || got.ok {
		t.Fatalf("a Patroni that does not answer: here=%v %+v", here, got)
	}
}
