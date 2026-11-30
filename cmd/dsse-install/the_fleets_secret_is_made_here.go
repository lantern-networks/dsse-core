package main

// the_fleets_secret_is_made_here.go — the fleet's credential is a secret this installer generates, and a
// deployment made before it is given one by a step of its own.
//
// ★★★ NOT THE VALUE AN EARLIER RELEASE KEPT IN EDGE_CP_TOKEN (fifteenth review of 2026-11-20). The control plane
// answers the fleet's credential as every Edge, by comparing it with the value it was given, before it looks up any
// token. Releases before the fourteenth review's minted an API token in -bootstrap-admin and wrote it to
// EDGE_CP_TOKEN; taken as the fleet's secret, that token would have stood for every Edge however an administrator
// had revoked it or let it expire. So the fleet's secret has its own name, FLEET_SECRET: generated with the other
// secrets for a new deployment, and for one made before it written here by -new-fleet-secret, carried, and proved
// by -verify — which asks the control plane with the old value and requires that it be refused.

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// fleetSecretKey is the fleet's credential in deployment.env.
const fleetSecretKey = "FLEET_SECRET"

// retiredFleetTokenKey is where releases before the fifteenth review kept the Edges' credential: a token
// -bootstrap-admin minted, and then the fleet's secret.
const retiredFleetTokenKey = "EDGE_CP_TOKEN"

// retiredFleetCredentialFile holds, under authority/ — which is never carried — the Edges' credential before
// FLEET_SECRET, moved out of deployment.env by -new-fleet-secret: -verify, on this machine, asks every control plane
// with it, and nothing else reads it (sixteenth review of 2026-11-20 — left in deployment.env, it went with every
// carry; and a machine carried a plan's directory held none, and was told nothing was left to check).
var retiredFleetCredentialFile = filepath.Join(authorityDirName, "retired-fleet-credential")

// runNewFleetSecret writes a new fleet secret into dir/deployment.env, moves the Edges' credential before it out of
// that file, and says what makes the new one the one in force.
func runNewFleetSecret(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fmt.Errorf("-new-fleet-secret requires -dir, the deployment's directory")
	}
	path := filepath.Join(dir, "deployment.env")
	env, err := readEnvFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	secret, err := randomSecret()
	if err != nil {
		return fmt.Errorf("generate the fleet's secret: %w", err)
	}
	// ★ EVERY VALUE THE EDGES PRESENTED BEFORE IS KEPT, AND READ BACK, BEFORE THE NEW ONE IS WRITTEN (seventeenth review
	// of 2026-11-20). The value in force is FLEET_SECRET once a deployment has one, and the one -verify must see
	// refused after a replacement; keeping EDGE_CP_TOKEN alone kept nothing then, and -verify asked of nothing and
	// passed. A file that cannot be written or read back stops the replacement, with deployment.env untouched.
	retired := filepath.Join(dir, retiredFleetCredentialFile)
	earlier, err := retiredFleetCredentials(dir)
	if err != nil {
		return fmt.Errorf("read the earlier credentials kept in %s, so nothing was replaced: %w", retired, err)
	}
	for _, v := range []string{strings.TrimSpace(env[fleetSecretKey]), strings.TrimSpace(env[retiredFleetTokenKey])} {
		if v != "" && !slices.Contains(earlier, v) {
			earlier = append(earlier, v)
		}
	}
	if len(earlier) > 0 {
		if err := os.MkdirAll(filepath.Dir(retired), 0o700); err != nil {
			return fmt.Errorf("keep the earlier credentials, so nothing was replaced: %w", err)
		}
		if err := durablefile.Write(retired, []byte(strings.Join(earlier, "\n")+"\n"), 0o600); err != nil {
			return fmt.Errorf("keep the earlier credentials in %s, so nothing was replaced: %w", retired, err)
		}
		if kept, err := retiredFleetCredentials(dir); err != nil || !slices.Equal(kept, earlier) {
			return fmt.Errorf("the earlier credentials kept in %s do not read back, so nothing was replaced: %v", retired, err)
		}
	}
	if err := replaceEnvValue(path, fleetSecretKey, shellQuote(secret)); err != nil {
		return fmt.Errorf("write %s to %s: %w", fleetSecretKey, path, err)
	}
	if strings.TrimSpace(env[retiredFleetTokenKey]) != "" {
		if err := removeEnvValue(path, retiredFleetTokenKey); err != nil {
			return fmt.Errorf("remove %s from %s: %w", retiredFleetTokenKey, path, err)
		}
	}
	hasRetired := len(earlier) > 0
	fmt.Printf("A new fleet secret is in %s (%s). Nothing uses it until these steps are done:\n", path, fleetSecretKey)
	fmt.Printf("  1. Carry this directory to every machine with dsse-install -carry, as for any change to it: the\n")
	fmt.Printf("     carry writes the start scripts of this release, which hand the new value to the control planes\n")
	fmt.Printf("     and the Edges, and deployment.env with it.\n")
	fmt.Printf("  2. Restart every control plane, then every Edge. Between the two, the Edges present the value they\n")
	fmt.Printf("     started with, which the restarted control planes do not answer as the fleet: their configuration\n")
	fmt.Printf("     pulls fail until they restart too, and they keep enforcing what they last applied.\n")
	fmt.Printf("     A machine running a release before this one is not restarted but upgraded — its control plane does\n")
	fmt.Printf("     not know -fleet-token, and the carry keeps the images it runs: dsse-install -upgrade with this\n")
	fmt.Printf("     release's manifest, on every control-plane machine first, then on every Edge machine.\n")
	if !hasRetired {
		fmt.Printf("  3. Run dsse-install -verify: each Edge applies the control plane's configuration again.\n")
		return nil
	}
	fmt.Printf("  3. Run dsse-install -verify ON THIS MACHINE, naming every control plane (-control-plane and\n")
	fmt.Printf("     -control-plane-peers). The credentials the Edges presented before are kept in %s,\n", retired)
	fmt.Printf("     which is not carried; -verify asks each control plane with each of them and passes only when\n")
	fmt.Printf("     every one refuses every one. An API token a release before minted is revoked in the Console\n")
	fmt.Printf("     (API Tokens & Roles) first.\n")
	fmt.Printf("  4. Then remove %s.\n", retired)
	return nil
}

// removeEnvValue removes name's line from the environment file at path.
func removeEnvValue(path, name string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	kept := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), name+"=") {
			continue
		}
		kept = append(kept, line)
	}
	return durablefile.Write(path, []byte(withTrailingNewline(strings.Join(kept, "\n"))), 0o600)
}

// retiredFleetCredentials is every credential the Edges presented before the one in force, as this machine keeps them:
// the file -new-fleet-secret writes, one per line. A missing file is none; one that cannot be read is an error, never
// none.
func retiredFleetCredentials(dir string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, retiredFleetCredentialFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if v := strings.TrimSpace(line); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// verifyTheRetiredFleetValueIsRefused asks every control plane named with every credential the Edges presented
// before the one in force, and passes only when each refuses each: as the fleet on a route only the fleet is answered
// on, and as anybody when it is asked who presents it (sixteenth review of 2026-11-20: the leader alone was asked;
// seventeenth: the value in force before a second replacement was kept nowhere, and nothing was asked). A kept file
// that cannot be read is no answer, and is said so.
func verifyTheRetiredFleetValueIsRefused(client *http.Client, dir string, controlPlanes []string, env map[string]string) []verifyResult {
	const name = "the credentials the Edges presented before are refused"
	earlier, err := retiredFleetCredentials(dir)
	if err != nil {
		return []verifyResult{{name: name, ok: false, note: fmt.Sprintf("not judged: %s cannot be read (%v)", retiredFleetCredentialFile, err)}}
	}
	where := retiredFleetCredentialFile
	if v := strings.TrimSpace(env[retiredFleetTokenKey]); v != "" && !slices.Contains(earlier, v) {
		earlier = append(earlier, v)
		where = "deployment.env " + retiredFleetTokenKey + " and " + retiredFleetCredentialFile
	}
	if len(earlier) == 0 {
		return nil
	}
	if fleet := strings.TrimSpace(env[fleetSecretKey]); fleet == "" {
		return []verifyResult{{name: name, ok: false, note: fleetSecretKey + " is not set, so an earlier credential is " +
			"still what the Edges present: run dsse-install -new-fleet-secret"}}
	} else if slices.Contains(earlier, fleet) {
		return []verifyResult{{name: name, ok: false, note: fleetSecretKey + " holds a value the Edges presented before: " +
			"run dsse-install -new-fleet-secret for a value of its own"}}
	}
	if !slices.ContainsFunc(controlPlanes, func(cp string) bool { return strings.TrimSpace(cp) != "" }) {
		return []verifyResult{{name: name, ok: false, note: "no control plane was named to ask"}}
	}
	if client == nil {
		return []verifyResult{{name: name, ok: false, note: "not judged: there is no client to ask the control planes with"}}
	}
	oneHop := *client
	oneHop.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	asked, refused := []string{}, []string{}
	out := []verifyResult{}
	for _, cp := range controlPlanes {
		cp = strings.TrimRight(strings.TrimSpace(cp), "/")
		if cp == "" || slices.Contains(asked, cp) {
			continue
		}
		asked = append(asked, cp)
		if !strings.HasPrefix(strings.ToLower(cp), "https://") {
			out = append(out, verifyResult{name: name, ok: false, note: cp + " is not https, and the credential is sent over https only"})
			continue
		}
		all := true
		for i, old := range earlier {
			which := fmt.Sprintf("the earlier credential #%d", i+1) // never the value
			fleetStatus, _, ferr := get(&oneHop, cp+"/admin/agent-updates/distribution", old)
			whoStatus, _, werr := get(&oneHop, cp+"/admin/session", old)
			switch {
			case ferr != nil || werr != nil:
				out = append(out, verifyResult{name: name, ok: false, note: fmt.Sprintf("%s did not answer: %v", cp, firstError(ferr, werr))})
			case fleetStatus == http.StatusOK:
				out = append(out, verifyResult{name: name, ok: false, note: cp + " still answers " + which + " as the fleet: " +
					"restart it with the start scripts the carry writes"})
			case whoStatus == http.StatusOK:
				out = append(out, verifyResult{name: name, ok: false, note: cp + " takes " + which + " as an API token of this " +
					"deployment: revoke it in the Console (API Tokens & Roles)"})
			case whoStatus != http.StatusUnauthorized || fleetStatus != http.StatusUnauthorized && fleetStatus != http.StatusForbidden:
				out = append(out, verifyResult{name: name, ok: false, note: fmt.Sprintf("%s: not judged for %s — it answered %d "+
					"and %d, not a refusal", cp, which, fleetStatus, whoStatus)})
			default:
				continue
			}
			all = false
		}
		if all {
			refused = append(refused, cp)
		}
	}
	if len(asked) == 0 {
		return []verifyResult{{name: name, ok: false, note: "no control plane was named to ask"}}
	}
	if len(out) > 0 {
		return out
	}
	return []verifyResult{{name: name, ok: true, note: fmt.Sprintf("%d earlier credential(s) refused by every control plane "+
		"named (%s); remove %s", len(earlier), strings.Join(refused, ", "), where)}}
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
