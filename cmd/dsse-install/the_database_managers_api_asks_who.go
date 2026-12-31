package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/certrenewal"
)

// the_database_managers_api_asks_who.go — Patroni's API takes a change only with the deployment's credential, and
// is spoken to over TLS.
//
// ★★★ IT TOOK CHANGES FROM ANYBODY WHO COULD CONNECT (2026-12-30). Each database member's Patroni answers on a port
// the machine publishes on its own address, because the other members and the database's door ask it who the
// primary is. The same port takes a restart, a switchover, a reinitialise and an edit of the cluster's
// configuration, and it asked nobody who they were: whatever could reach the port could stop the database every
// organization of the deployment uses. The requests that change something now want a user and a password
// (Patroni's restapi.authentication). The ones that only read — the door's health check among them — are answered
// as before, at the address and in the form the members of an earlier release ask in.
//
// ★★ THE PASSWORD IS MADE FROM THE DATABASE'S OWN, SO EVERY MEMBER HAS THE SAME ONE WITHOUT BEING SENT IT. A
// member's patronictl sends its own credential to the member it acts on, so every member holds one credential. A
// machine that is upgraded keeps its deployment.env, and nothing carries a new secret between the machines of a
// deployment that is already installed. Every database member already holds PG_SUPERUSER_PASSWORD — replication
// signs in with it — so the same value is worked out from it on each machine, at installation and at upgrade.
// Whoever holds that password already owns the database, and the value does not give it back.
//
// ★★★ AND THE API IS SERVED OVER TLS, WITH THE DATABASE'S OWN CERTIFICATE. A credential sent in the clear is read
// by whatever carries it, and the members of one database are in different places: a command that acts on a
// member of another machine sent the credential across the network between them, and every answer about which
// member is the primary could be rewritten on the way. Each member already holds a certificate of the database CA
// for PostgreSQL, whose names are the addresses the member is reached at; Patroni serves its API with the same one
// (the image's SSL_RESTAPI_* settings), and the members, the database's door, the renewal service and -verify
// accept an API only when it shows a certificate of that CA.
//
// ★ A MEMBER OF AN EARLIER RELEASE ANSWERS IN THE CLEAR, AND IS NOT HEARD. The door of a machine that has not been
// upgraded asks in the clear and is not answered by a member that has; the door of one that has asks over TLS and
// is not answered by a member that has not. Between the first machine's upgrade and its own, a machine's door
// finds no primary. Nothing was added to bridge the two: an answer in the clear is what this removes.
const (
	patroniAPIUser        = "dsse"
	patroniAPIPasswordKey = "PATRONI_API_PASSWORD"
	patroniAPIDerivation  = "dsse: the credential of the database manager's API, v1"
)

// databaseManagerCheckTLS is what the database's door adds to each member it asks "are you the primary": the
// question goes over TLS, and the answer counts only with a certificate of the database CA, which the door's
// container is given at this path. The connections it then carries to PostgreSQL are PostgreSQL's own.
const databaseManagerCheckTLS = "check-ssl verify required ca-file /deployment/" + databaseCAFile

// patroniClientSettings is Patroni's ctl section, in the flow form SPILO_CONFIGURATION is written in: the CA its
// requests to the other members' APIs are checked against, and a client certificate.
//
// ★★★ WITHOUT A CLIENT CERTIFICATE PATRONI CHECKS NO CERTIFICATE AT ALL (review of 2026-12-30, then measured in a
// member's container with the image's own library). Patroni asks the other members through a client it makes
// "insecure": given only restapi.cafile it accepts any certificate (CERT_NONE) — and it sends the API's credential
// with every request it makes, the ones that only read included. Whatever stood between two members could answer
// with a certificate of its own and be handed the credential. With ctl.certfile set the same client requires a
// certificate of ctl.cacert (CERT_REQUIRED; the name is not compared, the authority is). patronictl, which is not
// made insecure, compares the name as well. The certificate named here is the member's client certificate for the
// consensus store, which the image's volume already holds; the API asks its callers for none.
const patroniClientSettings = `ctl: {cacert: /run/dsse-postgres-tls/` + databaseCAFile + `, certfile: /run/dsse-postgres-tls/` + storeClientFile +
	`, keyfile: /run/dsse-postgres-tls/` + storeClientKeyFile + `}`

// patroniAPIPasswordFrom is the credential of Patroni's API for a deployment whose database superuser password is
// superuser, or "" where there is none. Letters and digits only: it is written into a configuration in YAML.
func patroniAPIPasswordFrom(superuser string) string {
	if superuser == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(superuser))
	mac.Write([]byte(patroniAPIDerivation))
	return hex.EncodeToString(mac.Sum(nil))
}

// withDatabaseManagerCredential is the text of a deployment.env with the credential of Patroni's API added where
// it is absent and the database's password is there; added says whether it was. A machine without a database
// member holds no such password, and is given no credential.
func withDatabaseManagerCredential(body string) (out string, added bool) {
	value := func(key string) string {
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") && strings.TrimSpace(k) == key {
				return unquoteEnvValue(strings.TrimSpace(v))
			}
		}
		return ""
	}
	if value(patroniAPIPasswordKey) != "" {
		return body, false
	}
	password := patroniAPIPasswordFrom(value("PG_SUPERUSER_PASSWORD"))
	if password == "" {
		return body, false
	}
	return PlanEnvironmentFor(body, map[string]string{patroniAPIPasswordKey: password}), true
}

// carryDatabaseManagerCredential writes the credential of Patroni's API into the deployment.env of a machine that
// was installed before there was one (withDatabaseManagerCredential).
//
// ★ BY WHATEVER WRITES THE COMPOSE FILE, NOT BY THE UPGRADE ALONE (review of 2026-12-30). The compose file this
// installer writes starts no service without the credential. An upgrade gave it; a repair — the same command run
// again on a deployment an earlier installer made — wrote the same compose file and did not, and said it had
// succeeded: the deployment went on running and could not be started again. composeFileFor asks for it before it
// writes, so no path writes the one without the other.
func carryDatabaseManagerCredential(dir string) error {
	path := filepath.Join(dir, "deployment.env")
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	with, added := withDatabaseManagerCredential(string(body))
	if !added {
		return nil
	}
	mode := os.FileMode(0o600)
	if info, serr := os.Stat(path); serr == nil {
		mode = info.Mode().Perm()
	}
	return writeThroughTheSameFile(path, []byte(with), mode)
}

// patroniAPIClient is a client for the Patroni API of the deployment whose directory dir is: it accepts an API that
// shows a certificate of the deployment's database CA, for the name it was asked at, and no other.
func patroniAPIClient(dir string, timeout time.Duration) (*http.Client, error) {
	body, err := os.ReadFile(filepath.Join(dir, databaseCAFile))
	if err != nil {
		return nil, fmt.Errorf("the database CA (%s), which Patroni's API is checked against, could not be read: %w", databaseCAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(body) {
		return nil, errors.New(databaseCAFile + " holds no certificate to check Patroni's API against")
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}}, nil
}

// patroniReloadClient is patroniAPIClient for the one request that has a member read its renewed certificate.
//
// ★★★ THE MEMBER THAT MOST NEEDS TO BE ASKED IS THE ONE WHOSE CERTIFICATE HAS RUN OUT (review of 2026-12-30). A
// machine that was off through the last third of its certificate's life comes back, the renewal puts a new
// certificate in place — and Patroni goes on serving the one it loaded, which has ended, until it is asked to
// reload. A client that refuses an ended certificate can never ask: the renewal was in place and nothing read it,
// at every look, until somebody restarted the member by hand. Asked in the clear this could not happen; it must
// not be the price of asking over TLS.
//
// So this request alone also accepts a certificate that has ended, when it is the member's all the same: issued by
// the database CA, for the name asked at, valid in its own time, and of the same key as the renewed certificate
// this directory holds — a renewal signs the same key again, so whoever shows it holds the key the new certificate
// is for. Anything else is refused as everywhere, before the credential is sent.
func patroniReloadClient(dir, host string, timeout time.Duration) (*http.Client, error) {
	body, err := os.ReadFile(filepath.Join(dir, databaseCAFile))
	if err != nil {
		return nil, fmt.Errorf("the database CA (%s), which Patroni's API is checked against, could not be read: %w", databaseCAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(body) {
		return nil, errors.New(databaseCAFile + " holds no certificate to check Patroni's API against")
	}
	check := func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("Patroni's API showed no certificate")
		}
		leaf, between := state.PeerCertificates[0], x509.NewCertPool()
		for _, c := range state.PeerCertificates[1:] {
			between.AddCert(c)
		}
		opts := x509.VerifyOptions{Roots: pool, Intermediates: between, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		_, err := leaf.Verify(opts)
		var invalid x509.CertificateInvalidError
		if err == nil || !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
			return err
		}
		renewed, rerr := os.ReadFile(filepath.Join(dir, databaseServerFile))
		held := certificatesInPEM(renewed)
		if rerr != nil || len(held) == 0 || certrenewal.PublicKeySHA256(held[0]) != certrenewal.PublicKeySHA256(leaf) {
			return fmt.Errorf("Patroni's API shows a certificate that ended %s, and it is not of the key the renewed %s is for, so it was not asked to read it: restart the database member on this machine",
				leaf.NotAfter.UTC().Format(time.RFC3339), databaseServerFile)
		}
		opts.CurrentTime = leaf.NotAfter.Add(-time.Second)
		_, err = leaf.Verify(opts)
		return err
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		// Verified in check, which is given every certificate shown: the library's own check has no way to
		// accept an ended certificate for the one reason above.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, VerifyConnection: check, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}}, nil
}

// patroniAPIURL is where Patroni's API is asked, given an address (host:port) or a URL. An address written for a
// release whose API answered in the clear is asked over TLS: the API answers no other way.
func patroniAPIURL(at string) string {
	at = strings.TrimRight(strings.TrimSpace(at), "/")
	if rest, ok := strings.CutPrefix(at, "http://"); ok {
		return "https://" + rest
	}
	if strings.HasPrefix(at, "https://") {
		return at
	}
	return "https://" + at
}

// patroniAPIPasswordHere is the credential this machine's Patroni asks for: what the process was given, or what the
// deployment directory holds.
func patroniAPIPasswordHere(dir string) string {
	if given := strings.TrimSpace(os.Getenv(patroniAPIPasswordKey)); given != "" {
		return given
	}
	env, err := readEnvFile(filepath.Join(dir, "deployment.env"))
	if err != nil {
		return ""
	}
	return unquotedEnv(env[patroniAPIPasswordKey])
}

// verifyTheDatabaseManagerAsksWho asks this machine's Patroni, over TLS, to change its configuration to nothing,
// without a credential. A Patroni that answers in the clear, or with a certificate of another authority, is not
// heard. The request is refused before it is read where the credential is in force (HTTP 401); where it is not,
// Patroni reads it, finds no change in it, and says so.
func verifyTheDatabaseManagerAsksWho(dir string, env map[string]string) (verifyResult, bool) {
	const name = "the database manager's API takes a change only with the deployment's credential"
	compose, err := os.ReadFile(filepath.Join(dir, composeFileName()))
	if err != nil || !strings.Contains(string(compose), "\n  "+databaseMemberService+":") {
		return verifyResult{}, false // no database member on this machine
	}
	address := strings.TrimSpace(env["DSSE_PG_A_API_PUBLISH"])
	if address == "" {
		address = fmt.Sprintf("127.0.0.1:%d", planPgAPIA)
	}
	client, err := patroniAPIClient(dir, 8*time.Second)
	if err != nil {
		return verifyResult{name: name, note: err.Error()}, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, patroniAPIURL(address)+"/config", http.NoBody)
	if err != nil {
		return verifyResult{name: name, note: err.Error()}, true
	}
	resp, err := client.Do(req)
	if err != nil {
		return verifyResult{name: name, note: fmt.Sprintf("Patroni at %s could not be asked over TLS, with a certificate of the database CA: %v. "+
			"A member of an earlier release answers in the clear: run dsse-install -upgrade on this machine", address, err)}, true
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return verifyResult{ok: true, name: name, note: fmt.Sprintf("Patroni at %s answers over TLS with a certificate of the database CA, and refused a change sent without a credential (HTTP 401)", address)}, true
	}
	return verifyResult{name: name, note: fmt.Sprintf("Patroni at %s read a change sent without a credential (HTTP %d, where 401 is the refusal): "+
		"whatever reaches that port can restart, switch over or reinitialise the database. Run dsse-install -upgrade on this machine, "+
		"which gives the member its credential", address, resp.StatusCode)}, true
}
