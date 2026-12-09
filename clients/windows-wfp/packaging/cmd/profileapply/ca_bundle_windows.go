//go:build windows

package main

// ca_bundle_windows.go — write the trust bundle the CA environment variables point at, and point them at it.
//
// ★★★ THIS REVERSES A DELIBERATE STANCE, AND THE PREMISE IT RESTED ON HAS CHANGED (2026-09-07, the
// operator's decision: "write the bundle and set the variables; whatever that cannot reach is the user's to
// handle"). sibling_trust_bundle.go refused to touch this file, and its reason was good: the bundle was an
// operator's composition — public roots from several sources plus the interception root — that this program
// did not build and could not know the intent of. Silently rewriting somebody else's trust store is a worse
// habit than the one it would fix.
//
// That objection does not apply to a file this package AUTHORS. We build it, we own it, and we rewrite it on
// every provision — so the failure it was written to report cannot occur in the first place: the 2026-08-31
// incident was a bundle that existed and went STALE for eleven hours, and a file that is rebuilt from the
// machine's own store plus the current root has no stale state to hold.
//
// ★ THAT WAS HALF TRUE (2026-12-05). Provisioning runs at install, not when the organization switches its
// interception root, so the file went stale exactly as before. The agent now rewrites it from the machine
// store once a minute while it runs (steer/tool_trust_bundle.go); this program writes the first copy.
//
// ★ WHY THIS IS NOT A SIDE EFFECT. It announces every part of what it did — the path, how many public roots
// it copied, which interception root it added by fingerprint, and each variable it set. A tool that edits
// trust stores silently is the thing that cannot be reasoned about; one that says the whole of it can be.
//
// ★ WHAT IT CANNOT REACH, said here so it is not discovered later. Java keeps its own cacerts keystore and
// reads no environment variable; Firefox keeps NSS; GUI programs do not inherit a shell's environment.
// Measured on a steered box: schannel, .NET and Go programs verify without any of this (they read the machine
// store), while node, curl, ruby and the python-based AWS CLI all fail without it. This closes the second
// group and does not pretend to close the first.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/datadir"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// caBundleName is the file every CA environment variable is pointed at. Kept as the name the previous
// convention already used, so a box that had one composed by hand keeps the same path.
const caBundleName = "ca-bundle-with-interception.pem"

// caEnvVars are the variables that decide what an own-bundle program trusts. NODE_EXTRA_CA_CERTS is NOT here:
// it APPENDS to Node's built-in roots rather than replacing them, so it is set on its own line below (to the
// same file).
var caEnvVars = []string{
	"SSL_CERT_FILE",      // OpenSSL, and everything linked against it
	"CURL_CA_BUNDLE",     // curl
	"REQUESTS_CA_BUNDLE", // python-requests, and the AWS CLI through it
	"PIP_CERT",           // pip, which reads neither of the two above
	"GIT_SSL_CAINFO",     // git when built against OpenSSL rather than schannel
}

// writeCABundleAndPointAtIt builds the bundle from this machine's own root store plus the organization's
// interception root, writes it, and sets the variables.
//
// The public half comes from the machine store rather than from a list we ship: what this box already trusts
// is the right answer to "what should still verify", and copying it means an own-bundle program and a
// schannel program agree about the public internet as well as about the interception root. A list of our own
// would be a second opinion that drifts.
func writeCABundleAndPointAtIt(dataDir string, interceptionRootPEM []byte) error {
	publicRoots, err := machineRootStorePEM(interceptionRootPEM)
	if err != nil {
		return fmt.Errorf("read this machine's root store: %w", err)
	}
	var buf bytes.Buffer
	buf.Write(publicRoots.pem)
	if len(interceptionRootPEM) > 0 {
		if !bytes.HasSuffix(publicRoots.pem, []byte("\n")) {
			buf.WriteByte('\n')
		}
		buf.Write(interceptionRootPEM)
	}
	bundlePath := filepath.Join(dataDir, caBundleName)

	// ★ IF ONE IS ALREADY THERE, IT MAY NOT BE OURS. This path is the convention an operator following the
	// old advice would have used to compose a bundle by hand — public roots from several sources plus the
	// interception root — and that composition is exactly what sibling_trust_bundle.go refused to destroy.
	// Taking ownership of the path is the decision; destroying somebody's file without a copy is not part of
	// it. Keep the original beside it and say so, once, with the path they need.
	if existing, rerr := os.ReadFile(bundlePath); rerr == nil {
		// Deliberately NOT staleBundleWarning: its text ends "this program did not write that bundle and will
		// not rewrite it", which was true under the old stance and would be printed one line before
		// "CA bundle WRITTEN". Two adjacent lines saying opposite things is worse than no line at all.
		backup := bundlePath + ".before-agent-took-it-over"
		if berr := os.WriteFile(backup, existing, 0o644); berr == nil {
			fmt.Printf("profileapply: the bundle already at %s has been copied to %s before being replaced — "+
				"if it was composed by hand, whatever else it carried is in that copy\n", bundlePath, backup)
		}
	}

	if err := os.WriteFile(bundlePath, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", bundlePath, err)
	}
	keepPublicReadable(bundlePath)
	fmt.Printf("profileapply: CA bundle WRITTEN -> %s (%d root(s) copied from this machine's own store",
		bundlePath, publicRoots.count)
	if fp := fingerprintOf(interceptionRootPEM); fp != "" {
		fmt.Printf(", plus this organization's interception root %s", fp)
	}
	fmt.Println(")")

	for _, name := range caEnvVars {
		if err := setMachineEnv(name, bundlePath); err != nil {
			// Not fatal: the device is provisioned and steering either way, and a variable that could not be
			// written is worth saying rather than worth refusing an install over.
			fmt.Fprintf(os.Stderr, "profileapply: could not set %s (%v) — programs reading it will not verify "+
				"intercepted TLS until it is set by hand to %s\n", name, err, bundlePath)
			continue
		}
		fmt.Printf("profileapply: %s -> %s\n", name, bundlePath)
	}
	// Node gets its own line because NODE_EXTRA_CA_CERTS APPENDS to Node's built-in roots instead of replacing
	// them. ★ IT POINTS AT THE BUNDLE, NOT AT interception-root.pem (2026-12-06). interception-root.pem is the
	// root the profile carried at install; after the organization switches roots it still holds the old one,
	// and Node failed with the rest. The bundle is the file the agent keeps in step with the roots this machine
	// trusts (steer/tool_trust_bundle.go), so Node follows a switch with every other tool.
	if len(interceptionRootPEM) > 0 {
		if err := setMachineEnv("NODE_EXTRA_CA_CERTS", bundlePath); err != nil {
			fmt.Fprintf(os.Stderr, "profileapply: could not set NODE_EXTRA_CA_CERTS (%v) — Node programs will "+
				"not verify intercepted TLS until it is set by hand to %s\n", err, bundlePath)
		} else {
			fmt.Printf("profileapply: NODE_EXTRA_CA_CERTS -> %s (appended to Node's own roots, not replacing them)\n", bundlePath)
		}
	}

	fmt.Println("profileapply: ★ these take effect for processes started AFTER this point. A program already " +
		"running reads its environment once, so anything open now — a shell, an editor, an agent — keeps the " +
		"old answer until it is restarted.")
	fmt.Println("profileapply: ★ NOT covered, and nothing here can cover them: Java (its own cacerts keystore, " +
		"reads no variable — use keytool), Firefox (its own NSS store), and GUI programs that do not inherit a " +
		"shell environment.")
	return nil
}

// movePreviousNodePointerToTheBundle repoints NODE_EXTRA_CA_CERTS from interception-root.pem to the bundle on a
// machine a package before 2026-12-06 provisioned. ★ AN UPGRADE THAT KEEPS THE REGISTRATION DOES NOT PROVISION
// AGAIN (measured 2026-12-06, 0.5.0 -> 0.5.1 on sa.lab051): the bundle variables were already right, but Node
// stayed on interception-root.pem, which never follows a root switch. Runs on every install and upgrade; it
// changes only a value this package wrote, and only when the bundle is there to point at.
func movePreviousNodePointerToTheBundle(dataDir string) {
	oldPath := filepath.Join(dataDir, "interception-root.pem")
	bundlePath := filepath.Join(dataDir, caBundleName)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvKey, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	cur, _, err := k.GetStringValue("NODE_EXTRA_CA_CERTS")
	k.Close()
	if err != nil || !strings.EqualFold(filepath.Clean(cur), filepath.Clean(oldPath)) {
		return
	}
	if _, err := os.Stat(bundlePath); err != nil {
		return
	}
	if err := setMachineEnv("NODE_EXTRA_CA_CERTS", bundlePath); err != nil {
		fmt.Fprintf(os.Stderr, "profileapply: could not move NODE_EXTRA_CA_CERTS to %s (%v)\n", bundlePath, err)
		return
	}
	fmt.Printf("profileapply: NODE_EXTRA_CA_CERTS moved from %s to %s, the file the agent keeps in step with a root switch\n", oldPath, bundlePath)
}

// removeCABundlePointers takes the interception root back out of the bundle and unsets the variables.
//
// ★ IT REWRITES THE FILE RATHER THAN DELETING IT. Every shell and daemon started while the agent ran is still
// holding this path, and deleting the file underneath them takes TLS away from all of them at once —
// including, when it happens, whatever the operator is using to work on the machine. Rewriting it without our
// root leaves those processes verifying the public internet exactly as before, and no longer trusting us.
func removeCABundlePointers(dataDir string, interceptionRootPEM []byte) error {
	bundlePath := filepath.Join(dataDir, caBundleName)
	steps := []cleanupStep{{"rewrite CA bundle", func() error {
		if _, err := os.Stat(bundlePath); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		publicRoots, err := machineRootStorePEM(interceptionRootPEM)
		if err != nil {
			return err
		}
		if err := os.WriteFile(bundlePath, publicRoots.pem, 0o644); err != nil {
			return err
		}
		if err := datadir.MakePublicReadable(bundlePath); err != nil {
			return err
		}
		actual, err := os.ReadFile(bundlePath)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, publicRoots.pem) {
			return fmt.Errorf("CA bundle readback differs")
		}
		return nil
	}}}
	for _, name := range caEnvVars {
		steps = append(steps, cleanupStep{name, func() error { return unsetOwnedMachineEnv(name, bundlePath) }})
	}
	// Either path is ours: packages before 2026-12-06 pointed Node at interception-root.pem.
	steps = append(steps, cleanupStep{"NODE_EXTRA_CA_CERTS", func() error {
		if err := unsetOwnedMachineEnv("NODE_EXTRA_CA_CERTS", bundlePath); err != nil {
			return err
		}
		return unsetOwnedMachineEnv("NODE_EXTRA_CA_CERTS", filepath.Join(dataDir, "interception-root.pem"))
	}})
	return runCleanup(steps...)
}

type rootStorePEM struct {
	pem   []byte
	count int
}

// machineRootStorePEM exports every certificate in LocalMachine\Root as PEM, skipping the one we are about to
// add so it is never written twice.
func machineRootStorePEM(skipPEM []byte) (rootStorePEM, error) {
	skip := map[string]bool{}
	for rest := skipPEM; len(rest) > 0; {
		block, tail := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = tail
		if block.Type != "CERTIFICATE" {
			continue
		}
		root, err := parseRoot(block.Bytes)
		if err != nil {
			return rootStorePEM{}, err
		}
		skip[root.SHA256] = true
	}
	store, err := openMachineRootStore()
	if err != nil {
		return rootStorePEM{}, err
	}
	defer windows.CertCloseStore(store, 0)
	certs, err := enumerateStore(store)
	if err != nil {
		return rootStorePEM{}, err
	}
	var buf bytes.Buffer
	n := 0
	for _, c := range certs {
		if skip[c.SHA256] {
			continue
		}
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.DER}); err != nil {
			return rootStorePEM{}, err
		}
		n++
	}
	return rootStorePEM{pem: buf.Bytes(), count: n}, nil
}

// fingerprintOf returns the SHA-256 of the first certificate in a PEM blob, uppercase hex, or "".
func fingerprintOf(pemBytes []byte) string {
	b, _ := pem.Decode(pemBytes)
	if b == nil {
		return ""
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// keepPublicReadable re-asserts that a file every user-context program must open is readable by them.
//
// ★ CALLED AFTER EVERY WRITE, not once at install. %ProgramData%\DSSE is protected and its inheritable
// entries are SYSTEM/Administrators-only, so each rewrite of these files produces one no standard user can
// read — and the machine-wide variables set below still point at it. The symptom is every own-bundle program
// failing TLS verification after a CA rotation that reported success, with nothing in any log.
//
// Non-fatal and loud: the material is correct either way, and refusing an install over an ACL would be the
// worse trade. What must not happen is the failure being silent.
func keepPublicReadable(path string) {
	if err := datadir.MakePublicReadable(path); err != nil {
		fmt.Fprintf(os.Stderr, "profileapply: WARNING - %s could not be made readable by non-administrators "+
			"(%v). Programs reading SSL_CERT_FILE / CURL_CA_BUNDLE / NODE_EXTRA_CA_CERTS as a normal user will "+
			"fail to verify intercepted TLS.\n", path, err)
	}
}
