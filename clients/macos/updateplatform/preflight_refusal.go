package updateplatform

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// preflight_refusal.go — the package's record that it refused before changing anything, and what a record has to
// say before the updater lets it excuse an attempt.
//
// The preinstall writes it (build_macos_ne_pkg.sh, dsse_record_preflight_refusal) at exactly two refusals, each
// a condition of this Mac that no release can fix and a restart or an administrator can. The updater reads it
// when an installer it handed over did not land, and does not count that attempt against the release when the
// record matches (agentupdate.PreflightRefusals).
//
// ★ AN EXCUSE IS WORTH MORE THAN AN ACCUSATION, SO IT IS BELIEVED LESS. A record that matches stops a release
// from being poisoned; a forged or stale one would let a release that really fails here be installed again every
// interval, for ever. So it is believed only when every part of it binds it to THIS attempt: the schema, a code
// this file knows, the release being installed, and a time no earlier than the moment the installer was handed
// over. Who may have written it is the platform's half (preflight_refusal_darwin.go). Anything else is no record.

// PreflightRefusalSchema is the record's marker, written literally by the preinstall.
const PreflightRefusalSchema = "dsse_preflight_refusal.v1"

// The conditions the preinstall records. A record naming anything else excuses nothing.
const (
	// RefusalPendingSystemExtensions: three or more system extensions are waiting to uninstall on restart, and
	// past that the new extension cannot come up. A restart clears them.
	RefusalPendingSystemExtensions = "pending_system_extensions"
	// RefusalPFMainRuleset: the Mac fails closed and could not be held closed for the upgrade, because the packet
	// filter's main ruleset is not the one macOS ships. Restoring /etc/pf.conf clears it.
	RefusalPFMainRuleset = "pf_main_ruleset"
)

// maxPreflightRefusalBytes bounds what is read. The record is one short line; anything larger is not one.
const maxPreflightRefusalBytes = 4096

// preflightRefusalRecord is the file's shape. The preinstall prints it with printf, so the field names here and
// the format string there are held together by a test that reads the script.
type preflightRefusalRecord struct {
	Schema string `json:"schema"`
	// AgentVersion is the version the refusing package installs, in the form the app reports it — the same form
	// as a macOS manifest's version.
	AgentVersion string `json:"agent_version"`
	Code         string `json:"code"`
	// At is when the preinstall refused, UTC, to the second.
	At string `json:"at"`
}

// matchPreflightRefusal decides from the record's bytes alone whether it excuses an attempt at target whose
// installer was handed over at since, and returns its code when it does.
//
// since is compared to the second, which is all either side writes: the journal stamps RFC3339 without
// fractions, and so does the preinstall. A record in the same second as the hand-over is this installer's.
func matchPreflightRefusal(raw []byte, target string, since time.Time) (string, bool) {
	if since.IsZero() || strings.TrimSpace(target) == "" {
		return "", false
	}
	var r preflightRefusalRecord
	if err := json.Unmarshal(raw, &r); err != nil || r.Schema != PreflightRefusalSchema {
		return "", false
	}
	switch r.Code {
	case RefusalPendingSystemExtensions, RefusalPFMainRuleset:
	default:
		return "", false
	}
	if !agentupdate.SameVersion(r.AgentVersion, target) {
		return "", false
	}
	at, err := time.Parse(time.RFC3339, r.At)
	if err != nil || at.Before(since.Truncate(time.Second)) {
		return "", false
	}
	return r.Code, true
}
