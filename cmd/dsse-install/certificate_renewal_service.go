package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// certificate_renewal_service.go — the container on every machine that keeps its certificates renewed (B4).
//
// ★★★ IN A CONTAINER, AND ONLY WHAT IT NEEDS (decided 2026-11-21: nothing outside the deployed containers on the
// machine — no cron, no systemd). Every machine runs dsse-certificate-renewal, from the deployment's image, with
// no listener. It sees the certificates this machine's services read, each one bound by itself (rewritten in place,
// so the services' own bindings see the renewal), the authorities that issued them and the deployment's anchor read
// only, and where a replaced certificate is kept. It does not see the deployment's directory as a whole.
//
// ★★ AND ON THE MACHINE THAT MINTED THE DEPLOYMENT, THE AUTHORITY, READ ONLY (decided 2026-11-21, an explicit
// exception to the rule that no running process holds the issuing keys, the_authority_is_not_a_runtime_possession.go).
// There, and only there, the service signs the renewals, so it sees authority/ read only — the keys, among them the
// root's, which signs the hand-in (certrenewal.SignHandIn), and the record of what was issued for the other machines,
// which alone it may write. No service that serves traffic sees any of it.
//
// ★★★ NO API TOKEN (measured 2026-11-26, the lab clocks moved forward). The service handed the renewals in with the
// operator's token, which lasts ninety days; the first renewals are due some 243 days after the deployment was made,
// and every hand-in was refused. The root's signature does not expire before the certificates it carries.

// certificateRenewalSignsEnv says whether a machine signs the deployment's renewals: "1" on the machine that minted
// it, "0" on every other; absent, a machine whose directory holds the authorities' keys does.
const certificateRenewalSignsEnv = "DSSE_SIGNS_CERTIFICATE_RENEWALS"

// signsCertificateRenewals says whether the machine rendered from dir signs the renewals.
func signsCertificateRenewals(dir string) bool {
	switch strings.TrimSpace(readDeploymentEnv(dir)[certificateRenewalSignsEnv]) {
	case "1":
		return true
	case "0":
		return false
	}
	return len(signingAuthoritiesOf(dir)) > 0
}

var composeFileMount = regexp.MustCompile(`(?m)^\s+-\s+"\./([^":/][^":]*):[^"]*"`)

// withCertificateRenewalService adds the renewal service to a rendered compose body, before its volumes.
//
// ★★ IT ADDRESSES THE CONTROL PLANE THAT LEADS, THROUGH THE DOOR (found on the 0.5.0 candidate's three-region lab). It
// named the control plane on its own machine, which on every machine but the leader's is a standby and refuses an
// administrative write: the renewals were refused (503) and no other machine received one. controlPlane is the
// deployment's admin name, which the region's door routes to whichever control plane leads; on a machine with a door
// it is pointed at that door, as the Console's is (consoleUpstreamNames). A machine behind another machine's door
// reaches the name as its Edges do.
//
// ★ AND ASKS FOR RENEWALS AT THE DATA PLANE (authority): the admin plane does not answer
// GET /deployment-certificates/{key} (the same lab — every take-up was a 404).
func withCertificateRenewalService(body, dir string, shape machineShape, controlPlane, authority string) string {
	leaves, authorities := map[string]bool{}, map[string]bool{}
	for _, m := range composeFileMount.FindAllStringSubmatch(body, -1) {
		name := m[1]
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(raw) > 1<<20 || strings.Contains(string(raw), "PRIVATE KEY") {
			continue
		}
		certs := certificatesInPEM(raw)
		if len(certs) == 0 {
			continue
		}
		if certs[0].IsCA {
			authorities[name] = true
		} else {
			leaves[name] = true
		}
	}
	signs := !shape.carried && signsCertificateRenewals(dir)
	if signs {
		for _, name := range []string{"management-ca.crt", "transport-ca.crt", "console-server-ca.crt", storeCAFile, databaseCAFile} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil && !leaves[name] {
				authorities[name] = true
			}
		}
	}
	authorities["deployment-anchor.pem"] = true
	if len(leaves) == 0 && !signs {
		return body
	}
	sorted := func(set map[string]bool) []string {
		out := make([]string, 0, len(set))
		for k := range set {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	entry := `["/usr/local/bin/dsse-install", "-renewal-service", "-dir", "/deployment", "-control-plane", "${DSSE_CERTIFICATE_RENEWAL_CONTROL_PLANE:-` + controlPlane + `}"`
	// The database reads a private copy of its certificates, made at start by dsse-postgres-tls-init in the
	// postgres-tls volume; the renewal service rewrites that copy before it asks the database to read it.
	postgresTLS := strings.Contains(body, "\"postgres-tls:/private\"")
	if postgresTLS {
		entry += `, "-renewal-postgres-tls", "/run/dsse-postgres-tls"`
	}
	asksPatroni := strings.Contains(body, "\n  dsse-postgres-a:")
	if asksPatroni {
		entry += `, "-renewal-patroni", "${DSSE_CERTIFICATE_RENEWAL_PATRONI:-https://dsse-postgres-a:8008}"`
	}
	entry += `, "-renewal-authority", "${DSSE_CERTIFICATE_RENEWAL_AUTHORITY:-` + authority + `}"`
	entry += "]"
	block := "  # ★ KEEPS THIS MACHINE'S CERTIFICATES RENEWED (certificate_renewal_service.go). No listener; it sees only the\n" +
		"  # certificates it renews, the authorities that issued them, and where a replaced one is kept.\n" +
		"  dsse-certificate-renewal:\n" +
		"    image: ${DSSE_IMAGE:?set DSSE_IMAGE to the DSSE image this deployment runs}\n" +
		"    restart: unless-stopped\n" +
		"    entrypoint: " + entry + "\n"
	if asksPatroni {
		// Asking the database to read its renewed certificate is a change, and Patroni takes one only with the
		// deployment's credential (the_database_managers_api_asks_who.go).
		block += "    environment:\n      " + patroniAPIPasswordKey + ": ${" + patroniAPIPasswordKey + "}\n"
	}
	block += "    volumes:\n"
	for _, name := range sorted(leaves) {
		block += "      - \"./" + name + ":/deployment/" + name + "\"\n"
	}
	for _, name := range sorted(authorities) {
		block += "      - \"./" + name + ":/deployment/" + name + ":ro\"\n"
	}
	block += "      - \"./" + certificatesBeforeRenewalDir + ":/deployment/" + certificatesBeforeRenewalDir + "\"\n"
	if postgresTLS {
		block += "      - \"postgres-tls:/run/dsse-postgres-tls\"\n"
	}
	if signs {
		block += "      - \"./" + authorityDirName + ":/deployment/" + authorityDirName + ":ro\"\n" +
			"      - \"./" + authorityDirName + "/" + issuedLedgerDirName + ":/deployment/" + authorityDirName + "/" + issuedLedgerDirName + "\"\n"
	}
	if adminName := strings.TrimPrefix(controlPlane, "https://"); !shape.behindDoorway && adminName != controlPlane {
		door := "      - \"" + adminName + ":${DSSE_FRONT_DOOR_A:-10.77.0.5}\"\n"
		if authorityName := strings.TrimPrefix(authority, "https://"); authorityName != authority {
			door += "      - \"" + authorityName + ":${DSSE_FRONT_DOOR_A:-10.77.0.5}\"\n"
		}
		block += strings.Replace(composeAuthorityAliases, "    extra_hosts:\n", "    extra_hosts:\n"+door, 1)
	} else {
		block += composeAuthorityAliases
	}
	if i := strings.Index(body, "\nvolumes:\n"); i >= 0 {
		return body[:i+1] + block + body[i+1:]
	}
	return body + block
}
