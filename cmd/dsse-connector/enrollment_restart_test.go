package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tokenFor(t *testing.T, tok connectorEnrollmentToken) string {
	t.Helper()
	raw, err := json.Marshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func flagsFor() (connectorEnrollmentFlags, *string, *string, *string, *string, *string, *string, *string, *string) {
	edge, tenant, site, id := new(string), new(string), new(string), new(string)
	secret, bootstrap, region, cluster, ca := new(string), new(string), new(string), new(string), new(string)
	return connectorEnrollmentFlags{
		EdgeURL: edge, TenantID: tenant, Site: site, ConnectorID: id,
		ConnectorSecret: secret, BootstrapSecret: bootstrap,
		Region: region, Cluster: cluster, EdgeTransportCA: ca,
	}, edge, tenant, site, id, secret, bootstrap, region, cluster
}

// ★★★ EVERY RESTART MINTED A NEW CONNECTOR (2026-08-25, measured: one site held seven connectors for one
// running process, six of them dead, and a route bound to the connector an operator could see stopped applying
// the moment it restarted). The Console hands over ONE self-contained command; that command becomes a systemd
// unit or a container's arguments, and every start passes the same argv — token included. The flag said "first
// run only" and nothing an operator actually runs works that way.
func TestARestartWithTheSameTokenKeepsTheIdentity(t *testing.T) {
	dir := t.TempDir()
	tok := connectorEnrollmentToken{V: 1, EdgeURL: "https://agents.example:443", TenantID: "tenant_a",
		Site: "site-b", Bootstrap: "one-time-1"}

	f, _, _, _, id, _, _, _, _ := flagsFor()
	first, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f)
	if err != nil || !first {
		t.Fatalf("first run: firstRun=%v err=%v", first, err)
	}
	firstID := *id
	if firstID == "" {
		t.Fatal("the first run produced no connector id")
	}

	// The same command line again — a restart. A NEW bootstrap secret is what a re-issued command carries, and
	// it must not change the answer: the token is single-use, so its secret says nothing about identity.
	tok.Bootstrap = "one-time-2"
	f2, _, _, _, id2, _, _, _, _ := flagsFor()
	again, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f2)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if again {
		t.Fatalf("a restart with the same token re-enrolled — it must reconnect from the state")
	}
	if *id2 != firstID {
		t.Fatalf("the connector changed identity across a restart: %q -> %q", firstID, *id2)
	}
}

// ★ AND A TOKEN THAT NAMES SOMEWHERE ELSE IS A DELIBERATE MOVE. Refusing that would strand a connector an
// operator is re-homing, so it enrols again — the one case where the state is replaced.
func TestATokenForAnotherSiteStillEnrols(t *testing.T) {
	dir := t.TempDir()
	tok := connectorEnrollmentToken{V: 1, EdgeURL: "https://agents.example:443", TenantID: "tenant_a",
		Site: "site-b", Bootstrap: "one-time-1"}
	f, _, _, _, id, _, _, _, _ := flagsFor()
	if _, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f); err != nil {
		t.Fatal(err)
	}
	firstID := *id

	moved := tok
	moved.Site = "site-c"
	f2, _, _, _, id2, _, _, _, _ := flagsFor()
	again, err := resolveConnectorEnrollment(dir, tokenFor(t, moved), f2)
	if err != nil {
		t.Fatal(err)
	}
	if !again || *id2 == firstID {
		t.Fatalf("a token naming another site did not re-enrol: firstRun=%v id=%q", again, *id2)
	}
	// And the state now describes where it moved to, or the next restart would go back.
	st, ok, _ := loadConnectorState(filepath.Join(dir, "connector-state.json"))
	if !ok || st.Site != "site-c" {
		t.Fatalf("the state did not follow the move: %+v", st)
	}
}

func TestACaseDistinctTenantTokenDoesNotReuseOldConnectorIdentity(t *testing.T) {
	dir := t.TempDir()
	tok := connectorEnrollmentToken{V: 1, EdgeURL: "https://agents.example:443", TenantID: "TenantA",
		Site: "site-b", Bootstrap: "first"}
	f, _, _, _, oldID, _, _, _, _ := flagsFor()
	if first, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f); err != nil || !first {
		t.Fatalf("initial enrolment: first=%v err=%v", first, err)
	}
	previous := *oldID
	tok.TenantID = "tenanta"
	tok.Bootstrap = "second"
	f2, _, tenant, _, newID, _, _, _, _ := flagsFor()
	first, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f2)
	if err != nil || !first || *newID == previous || *tenant != "tenanta" {
		t.Fatalf("case-distinct tenant retained old identity: first=%v tenant=%q same_id=%v err=%v",
			first, *tenant, *newID == previous, err)
	}
}

// The guard: with no state at all a token still enrols, so the checks above are about a RESTART and not about
// the token being ignored.
func TestAFirstRunStillEnrols(t *testing.T) {
	dir := t.TempDir()
	if _, err := os.Stat(filepath.Join(dir, "connector-state.json")); err == nil {
		t.Fatal("the harness started with state")
	}
	f, _, _, _, id, _, _, _, _ := flagsFor()
	first, err := resolveConnectorEnrollment(dir, tokenFor(t, connectorEnrollmentToken{
		V: 1, EdgeURL: "https://agents.example:443", TenantID: "tenant_a", Site: "site-b", Bootstrap: "b"}), f)
	if err != nil || !first || *id == "" {
		t.Fatalf("a first run did not enrol: firstRun=%v id=%q err=%v", first, *id, err)
	}
}

func TestInterruptedBootstrapResumesWithoutTokenAndErasesAfterRegistration(t *testing.T) {
	dir := t.TempDir()
	tok := connectorEnrollmentToken{V: 1, EdgeURL: "https://agents.example:443", TenantID: "tenant_a", Site: "site-a", Bootstrap: "synthetic-bootstrap"}
	f, _, _, _, id, _, bootstrap, _, _ := flagsFor()
	if _, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f); err != nil {
		t.Fatal(err)
	}
	initialID := *id
	f2, _, _, _, id2, _, bootstrap2, _, _ := flagsFor()
	if _, err := resolveConnectorEnrollment(dir, "", f2); err != nil {
		t.Fatal(err)
	}
	if *id2 != initialID || *bootstrap2 != *bootstrap {
		t.Fatal("interrupted first run lost its ID or issuance credential")
	}
	st, _, err := loadConnectorState(filepath.Join(dir, "connector-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingBootstrap == "" {
		t.Fatal("pending issuance cannot resume")
	}
	if err := completeConnectorBootstrap(dir); err != nil {
		t.Fatal(err)
	}
	f3, _, _, _, id3, _, bootstrap3, _, _ := flagsFor()
	if _, err := resolveConnectorEnrollment(dir, "", f3); err != nil {
		t.Fatal(err)
	}
	if *id3 != initialID || *bootstrap3 != "" {
		t.Fatal("completed bootstrap was retained or identity changed")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "connector-state.json"))
	if strings.Contains(string(b), tok.Bootstrap) {
		t.Fatal("bootstrap secret still on disk after acknowledgement")
	}
}

// ★ A NEWER COMMAND'S SECRET IS TAKEN WHILE THERE IS NO IDENTITY (0.5.2 walk, 2026-12-11). "Add connector" replaces
// the site's previous command; a connector whose first command was replaced, given the newer one on the same
// machine, presented the first secret again on every start and was refused. It keeps its id and takes the newer
// secret; once it holds an identity, no secret replaces anything.
func TestANewerCommandsSecretIsTakenUntilTheIdentityIsIssued(t *testing.T) {
	dir := t.TempDir()
	tok := connectorEnrollmentToken{V: 1, EdgeURL: "https://agents.example:443", TenantID: "tenant_a",
		Site: "site-b", Bootstrap: "replaced-command"}
	f, _, _, _, id, _, _, _, _ := flagsFor()
	if _, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f); err != nil {
		t.Fatal(err)
	}
	firstID := *id

	tok.Bootstrap = "newest-command"
	f2, _, _, _, id2, _, bootstrap2, _, _ := flagsFor()
	if again, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f2); err != nil || again {
		t.Fatalf("the newer command re-enrolled or failed: again=%v err=%v", again, err)
	}
	if *id2 != firstID {
		t.Fatalf("the connector changed identity: %q -> %q", firstID, *id2)
	}
	if *bootstrap2 != "newest-command" {
		t.Fatalf("the connector presents %q, not the newer command's secret", *bootstrap2)
	}

	// With an identity on disk, a command's secret changes nothing.
	for _, name := range []string{connectorIdentityCertFile, connectorIdentityKeyFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tok.Bootstrap = "a-later-command"
	f3, _, _, _, _, _, bootstrap3, _, _ := flagsFor()
	if _, err := resolveConnectorEnrollment(dir, tokenFor(t, tok), f3); err != nil {
		t.Fatal(err)
	}
	if *bootstrap3 == "a-later-command" {
		t.Fatal("a connector that holds its identity took a command's secret")
	}
}
