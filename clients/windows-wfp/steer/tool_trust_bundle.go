package main

// tool_trust_bundle.go — keep the CA file command-line tools are pointed at in step with the interception roots
// this machine trusts.
//
// ★★★ IT WAS WRITTEN ONCE, BY THE INSTALLER, AND A SWITCH OF THE INTERCEPTION ROOT LEFT IT BEHIND (2026-12-05).
// profileapply writes %ProgramData%\DSSE\ca-bundle-with-interception.pem from this machine's Root store plus the
// root in force at that moment, and points SSL_CERT_FILE, CURL_CA_BUNDLE, REQUESTS_CA_BUNDLE, PIP_CERT,
// GIT_SSL_CAINFO and NODE_EXTRA_CA_CERTS at it. When the organization switches to its next root, the new root
// goes into LocalMachine\Root and schannel programs follow at once; the file does not, so every program that
// reads it (curl, git, python, node, the AWS CLI) fails TLS to every inspected destination. The macOS agent had
// the same defect and the same fix.
//
// So the agent rewrites the file from LocalMachine\Root once a minute, and only when:
//   - the file is there (the installer created it; a machine it was never written for is not ours to change);
//   - the organization announces at least one root (in force, staged or retiring);
//   - the store could be read, completely, and the content changes.
//
// ★ FIFTH REVIEW, P2-9 (2026-12-07). The file used to be left alone when none of the announced roots was in the
// store. But that is exactly what an administrator removing the only interception root produces: the store was
// read, and the root is not there. The file kept it, and a tool started afterwards still trusted a root this
// machine no longer did. Now "read, and none found" rewrites the file without it; only "could not be read"
// leaves the file as it is. A partial enumeration is "could not be read" (machineRootStoreDERs).
// The file is the whole LocalMachine\Root store, which is what the installer copied, so an own-bundle program
// and a schannel program keep agreeing about the public internet as well as about the interception root.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/datadir"
	"github.com/lantern-networks/dsse-core/durablefile"
)

// toolTrustBundleName is the file profileapply writes and points the CA environment variables at.
const toolTrustBundleName = "ca-bundle-with-interception.pem"

// toolTrustBundleInterval is how often the file is compared with the store: the same minute the macOS agent uses.
const toolTrustBundleInterval = time.Minute

type toolTrustOutcome string

const (
	toolTrustNotInstalled     toolTrustOutcome = "not_installed"
	toolTrustNothingAnnounced toolTrustOutcome = "nothing_announced"
	toolTrustStoreUnreadable  toolTrustOutcome = "store_unreadable"
	toolTrustUnchanged        toolTrustOutcome = "unchanged"
	toolTrustWritten          toolTrustOutcome = "written"
	toolTrustFailed           toolTrustOutcome = "failed"
)

// composeToolTrustBundle encodes the store's certificates as PEM, in store order, each once.
func composeToolTrustBundle(machineRoots [][]byte) []byte {
	var buf bytes.Buffer
	seen := map[string]bool{}
	for _, der := range machineRoots {
		fp := sha256Hex(der)
		if len(der) == 0 || seen[fp] {
			continue
		}
		seen[fp] = true
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return buf.Bytes()
}

// announcedRootsHeld counts the announced fingerprints present among the store's certificates.
func announcedRootsHeld(machineRoots [][]byte, announced []string) int {
	want := map[string]bool{}
	for _, a := range announced {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			want[a] = true
		}
	}
	n := 0
	for _, der := range machineRoots {
		fp := sha256Hex(der)
		if want[fp] {
			n++
			delete(want, fp)
		}
	}
	return n
}

// refreshToolTrustBundle rewrites path from the machine store when the conditions at the head of this file hold.
// readMachineRoots is called only when there is something to look for.
func refreshToolTrustBundle(path string, announced []string, readMachineRoots func() ([][]byte, error)) (toolTrustOutcome, int, error) {
	current, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return toolTrustNotInstalled, 0, nil
		}
		return toolTrustFailed, 0, err
	}
	if len(announced) == 0 {
		return toolTrustNothingAnnounced, 0, nil
	}
	roots, err := readMachineRoots()
	if err != nil {
		return toolTrustStoreUnreadable, 0, err
	}
	held := announcedRootsHeld(roots, announced)
	body := composeToolTrustBundle(roots)
	if bytes.Equal(current, body) {
		return toolTrustUnchanged, held, nil
	}
	if err := durablefile.Write(path, body, 0o644); err != nil {
		return toolTrustFailed, held, err
	}
	// A replaced file takes the data directory's administrator-only ACL; the tools run as ordinary users.
	if err := datadir.MakePublicReadable(path); err != nil {
		return toolTrustFailed, held, err
	}
	return toolTrustWritten, held, nil
}

// keepToolTrustBundleFresh runs refreshToolTrustBundle every toolTrustBundleInterval for the life of the process.
// It logs a write, and a failure once per change of outcome, so a stuck file is visible without a line a minute.
func keepToolTrustBundleFresh(path string, announced func() []string, readMachineRoots func() ([][]byte, error)) {
	var last toolTrustOutcome
	for {
		outcome, held, err := refreshToolTrustBundle(path, announced(), readMachineRoots)
		switch outcome {
		case toolTrustWritten:
			if held == 0 {
				log.Printf("tool_trust_bundle written path=%s announced_roots_held=0 — this machine trusts none of the "+
					"organization's interception roots, so the file no longer carries any (programs started from now on read it)", path)
				break
			}
			log.Printf("tool_trust_bundle written path=%s announced_roots_held=%d (programs started from now on read it)", path, held)
		case toolTrustFailed, toolTrustStoreUnreadable:
			if outcome != last {
				log.Printf("tool_trust_bundle NOT written path=%s outcome=%s: %v", path, outcome, err)
			}
		}
		last = outcome
		time.Sleep(toolTrustBundleInterval)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
