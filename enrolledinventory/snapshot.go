package enrolledinventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInventoryLoad omits backend details, identities and saved contents.
var ErrInventoryLoad = errors.New("cannot read enrolled inventory snapshot")

// ErrStoreNotUnderstood refuses a write over a store whose bytes, read under its lock, do not check: what stands
// there was written by somebody this release cannot read — a later release, or damage — and writing over it would
// lose it (tenth review).
var ErrStoreNotUnderstood = fmt.Errorf("%w: the enrolled inventory in the store does not check, and is not written over", ErrInventorySave)

// ErrWrittenByALaterRelease refuses a write to a ledger that holds what a later release wrote. It is
// ErrInventorySave, which is answered as "retry when the store can be written": here, once this machine runs
// that release.
var ErrWrittenByALaterRelease = fmt.Errorf("%w: the enrolled inventory holds what a later release wrote; this "+
	"release reads it, leaving out what it does not know, and changes nothing in it — run the later release here", ErrInventorySave)

// The fields of a stored entry and a stored group, as this release writes them.
//
// ★ A FIELD ADDED HERE IS A NEW VERSION OF THE LEDGER (decided 2026-11-19: from 0.5.0 a deployment is updated one
// machine at a time). A machine of the release before reads what this one writes, and refuses a field it does
// not know — unless what it reads names a later version than its own, which it then reads leaving out what it
// does not know, and does not write (schemaOf). So the release that adds a field also raises
// enrolledInventoryStateSchemaVersion, and writes it. A test holds this list to the struct and to the version.
const (
	entryFieldsKnown = "identity enabled tenant_id group note enrolled_at updated_at device_enrolled_at " +
		"reenrolment_nonce reenrolment_allowed_at device_enrolled_nonce device_key_sha256 removed_at kind connector_site machine_ref decision registration " +
		"claimed_at claimed_nonce claimed_for reported_os reported_os_at reported_os_tenant reported_os_registration " +
		"reported_os_nonce service_was_a_device service_was_a_device_of"
	groupFieldsKnown = "id tenant_id name description risk created_at updated_at"
)

// schemaOf says how a stored version is read: ok when it is "enrolled_inventory_state.v<n>" — its own, every
// earlier one, or a later one — and later when n is above this release's. Anything else is not a version of the
// ledger, and is refused.
//
// ★ EVERY EARLIER VERSION, NOT ONLY THE ONE BEFORE (tenth review). The versions read were this release's and the
// first; raising this release's to v3 would have refused every v2 ledger at the first start of the release that
// raised it.
func schemaOf(version string) (later, ok bool) {
	own, _ := schemaNumber(enrolledInventoryStateSchemaVersion)
	return schemaAgainst(version, own)
}

// schemaAgainst is schemaOf for a release whose own version is v<own>.
func schemaAgainst(version string, own int) (later, ok bool) {
	n, isVersion := schemaNumber(version)
	if !isVersion {
		return false, false
	}
	return n > own, true
}

// schemaNumber is n of "enrolled_inventory_state.v<n>", written as a number is written.
func schemaNumber(version string) (int, bool) {
	digits, found := strings.CutPrefix(version, "enrolled_inventory_state.v")
	n, err := strconv.Atoi(digits)
	if !found || err != nil || n < 1 || strconv.Itoa(n) != digits {
		return 0, false
	}
	return n, true
}

// AdmittedIn reads a ledger's snapshot as the ledger reads it — its version, the exact names of the fields this
// release knows, every check — and returns the identities it admits: enabled and not removed. For a reader that is
// not the ledger and takes only that (the list an Edge seeds from at start: eleventh review of 2026-11-20, which
// read the snapshot with a decoder of its own, and so read it otherwise than the ledger it seeded).
func AdmittedIn(raw []byte) ([]string, error) {
	f, err := decodeInventorySnapshot(raw)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(f.Entries))
	for k, e := range f.Entries {
		if e.Enabled && !e.isTombstone() {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out, nil
}

// isAbsentOrNull reports whether a field read is absent, or stored as null.
func isAbsentOrNull(v json.RawMessage) bool {
	return v == nil || bytes.Equal(bytes.TrimSpace(v), []byte("null"))
}

func inventoryObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInventoryLoad
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrInventoryLoad
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, ErrInventoryLoad
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, ErrInventoryLoad
		}
		fields[key] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrInventoryLoad
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInventoryLoad
	}
	return fields, nil
}

// inventoryRow decodes one stored record. A field this release does not know is damage — unless the record was
// stored by a later release (later), which may add fields: it is then left out of what is read.
//
// ★ ONLY THE FIELDS KNOWN, BY THEIR EXACT NAMES, ARE DECODED (tenth review). The whole record was handed to the
// decoder, which matches names without regard to case: a later release's field "Name" set the name of a group,
// or did not, by where it stood in the record. What this release does not know never changes what it does.
func inventoryRow(raw []byte, allowed string, required []string, dst any, later bool) error {
	fields, err := inventoryObject(raw)
	if err != nil {
		return err
	}
	known := make(map[string]json.RawMessage, len(fields))
	for key, value := range fields {
		if !slices.Contains(strings.Fields(allowed), key) {
			if later {
				continue
			}
			return ErrInventoryLoad
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ErrInventoryLoad
		}
		known[key] = value
	}
	for _, key := range required {
		if fields[key] == nil {
			return ErrInventoryLoad
		}
	}
	exact, err := json.Marshal(known)
	if err != nil || json.Unmarshal(exact, dst) != nil {
		return ErrInventoryLoad
	}
	return nil
}

// Decode before publishing either collection. Omitted groups are the historical
// writer's encoding of an empty registry; they must clear a previously held one.
//
// A snapshot a later release wrote is read too, leaving out what this release does not know, and says so
// (stateFile.Later): see schemaOf.
func decodeInventorySnapshot(raw []byte) (stateFile, error) {
	f := stateFile{Entries: map[string]Entry{}, Groups: map[string]Group{}}
	invalid := func() (stateFile, error) { return stateFile{}, ErrInventoryLoad }
	fields, err := inventoryObject(raw)
	if err != nil {
		return invalid()
	}
	if version, exists := fields["schema_version"]; exists {
		if bytes.Equal(version, []byte("null")) || json.Unmarshal(version, &f.SchemaVersion) != nil {
			return invalid()
		}
		later, ok := schemaOf(f.SchemaVersion)
		if !ok {
			return invalid()
		}
		f.Later = later
	}
	for key := range fields {
		if key != "schema_version" && key != "entries" && key != "groups" && !f.Later {
			return invalid()
		}
	}
	entries, err := inventoryObject(fields["entries"])
	if err != nil {
		return invalid()
	}
	for key, raw := range entries {
		entry, err := decodeEntryRow(key, raw, f.SchemaVersion)
		if err != nil {
			return invalid()
		}
		f.Entries[key] = entry
	}
	if raw, exists := fields["groups"]; exists {
		groups, err := inventoryObject(raw)
		if err != nil {
			return invalid()
		}
		for key, raw := range groups {
			group, err := decodeGroupRow(key, raw, f.Later)
			if err != nil {
				return invalid()
			}
			f.Groups[key] = group
		}
	}
	return f, nil
}

// decodeEntryRow is the one check of a stored entry, whether it was stored inside a snapshot or as a row of its
// own. schema is the version of what it was stored in.
func decodeEntryRow(key string, raw []byte, schema string) (Entry, error) {
	var entry Entry
	later, ok := schemaOf(schema)
	if schema != "" && !ok {
		return Entry{}, ErrInventoryLoad
	}
	if inventoryRow(raw, entryFieldsKnown, []string{"identity", "enabled"}, &entry, later) != nil || entryHolds(key, entry) != nil {
		return Entry{}, ErrInventoryLoad
	}
	if (schema == "" || schema == enrolledInventoryStateSchemaVersionV1) && strings.TrimSpace(entry.DeviceEnrolledAt) == "" {
		entry.DeviceEnrolledAt = migratedDeviceEnrolmentSentinel
	}
	return entry, nil
}

// ErrEntryDoesNotHold refuses to store an entry the reader would refuse to read.
var ErrEntryDoesNotHold = errors.New("an entry of the enrolled inventory is not as one can be stored")

// entryHolds is the one check of an entry as it stands in a store, kept under key: the reader refuses what it
// refuses, and nothing that it refuses is written, in any form a store takes (twelfth review: a claim of no name
// wrote an entry under the empty name, which a snapshot took and a start then refused to read).
func entryHolds(key string, e Entry) error {
	if key == "" || key != NormalizeIdentity(key) || e.Identity != key || !ValidKind(e.Kind) ||
		(e.Decision != "" && !isMark(e.Decision)) || (e.Registration != "" && !isMark(e.Registration)) ||
		e.ReenrolmentNonce < 0 || e.DeviceEnrolledNonce < 0 || e.ClaimedNonce < 0 || (e.isTombstone() && e.Enabled) ||
		// A claim is of a permission given, and it is taken at a time: a permission without a time is a claim
		// nobody took, and one of a permission not yet given was never one (twelfth review).
		(strings.TrimSpace(e.ClaimedAt) == "" && (e.ClaimedNonce != 0 || e.ClaimedFor != "")) || e.ClaimedNonce > e.ReenrolmentNonce ||
		!e.reportedOSHolds() || (e.ServiceWasADeviceOf != "" && (!e.ServiceWasADevice || !isMark(e.ServiceWasADeviceOf))) {
		return fmt.Errorf("%w: %q", ErrEntryDoesNotHold, key)
	}
	return nil
}

// changedEntriesHold checks, of after, the entries that are not as before holds them; before nil checks them all.
func changedEntriesHold(before, after map[string]Entry) error {
	for k, e := range after {
		if was, ok := before[k]; ok && was == e {
			continue
		}
		if err := entryHolds(k, e); err != nil {
			return err
		}
	}
	return nil
}

// isMark reports whether s is a mark newMark makes: sixteen lower-case hexadecimal digits.
func isMark(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// decodeGroupRow is the one check of a stored device group.
func decodeGroupRow(key string, raw []byte, later bool) (Group, error) {
	var group Group
	if inventoryRow(raw, groupFieldsKnown, []string{"id", "name"}, &group, later) != nil ||
		strings.TrimSpace(key) == "" || group.ID != key || strings.TrimSpace(group.Name) == "" {
		return Group{}, ErrInventoryLoad
	}
	return group, nil
}
