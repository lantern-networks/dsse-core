package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// a_large_section_is_fetched_in_pages.go — the parts of the configuration that grow with what a deployment
// registers are named in the bundle and fetched beside it, in signed pages.
//
// ★★★ EVERY REGISTERED SERVER, DEVICE AND RULE OF EVERY ORGANIZATION RODE IN ONE ANSWER, AND AN EDGE READS 16 MiB
// OF AN ANSWER (measured 2026-11-18, three regions). With 102,000 registered servers the bundle passed that.
// Every Edge refused every pull and went on with the configuration it had, so no change of any kind reached it;
// an Edge restarted in that state had no configuration at all and kept its door shut, and replacing the three
// machines one at a time stopped every device's traffic for four minutes. Measured per record, as sent: a
// server about 200 bytes, a device about 367, a rule about 337 — and they add up, so 45,000 devices alone are
// enough. And below that size, every Edge fetched all of it every ten seconds whether or not anything changed.
//
// What an Edge reads of one answer protects the code that reads it. It was never meant as a limit on what a
// deployment may register, and raising it would only move the place where the same thing happens.
//
// So an Edge that says it can — ?sections=section-pages-v1 — is sent a bundle that names these sections and the
// version of each instead of carrying them (configSectionReference), and fetches a section only when the
// version named is not the one it holds: one answer of as many bounded pages as the section needs, each signed
// and checked on its own, all from one moment of the control plane. Nothing is applied until every page of
// every section named has been verified; then the bundle is applied whole, as it always was.
//
// ★ THE RULES AND THE CATALOG THEY NAME ARE ONE SECTION, as they are one unit in the bundle
// (authoredRuleBundle): a rule that arrives without the entries it names matches nothing, or everything.
//
// An Edge that does not ask is sent the sections inside the bundle as before, and an Edge that asks a control
// plane that does not know the question is answered the same way. The 16 MiB therefore still bounds a
// deployment for as long as an Edge of an earlier release is in it.

const (
	sectionPageProtocol = "section-pages-v1"
	// The same bounds as a page of grants, for the same reason: they protect one decode, and say nothing about
	// how many records a deployment may hold.
	sectionPageRowsBytes = grantPageRowsBytes
	sectionPageBodyBytes = grantPageBodyBytes

	sectionAuthored = "authored" // rules, and the endpoints, groups and services they name
	sectionEnrolled = "enrolled" // the device ledger and the device groups

	sectionRowRule        = "rule"
	sectionRowEndpoint    = "endpoint"
	sectionRowGroup       = "group"
	sectionRowService     = "service"
	sectionRowEntry       = "entry"
	sectionRowDeviceGroup = "device_group"
)

// configSectionReference is what a bundle carries in place of the sections it names.
type configSectionReference struct {
	Protocol string            `json:"protocol"`
	Epoch    string            `json:"epoch"`
	Sections map[string]uint64 `json:"sections"` // section -> its version when the bundle was assembled
}

type configSectionRow struct {
	Kind   string          `json:"kind"`
	Record json.RawMessage `json:"record,omitempty"`
	// Key names the record within its kind. Deleted says the record of that key is gone; it is only ever sent
	// in an answer of changes (configSectionPage.Since).
	Key     string `json:"key,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
	// A row too large for one page is carried as consecutive rows, each holding a piece of it: Part counts from
	// one to Parts, Piece is that piece of the row's encoding (its key, its record and whether it is deleted),
	// and Of is the SHA-256 of the whole encoding, which binds the pieces together. Key and Record are then
	// empty: a long key is carried once, inside the pieces, and not repeated in each.
	Part  int    `json:"part,omitempty"`
	Parts int    `json:"parts,omitempty"`
	Piece []byte `json:"piece,omitempty"`
	Of    string `json:"of,omitempty"`
}

// dividedRow is what the pieces of a divided row put together.
type dividedRow struct {
	Key     string          `json:"key"`
	Record  json.RawMessage `json:"record,omitempty"`
	Deleted bool            `json:"deleted,omitempty"`
}

type configSectionPage struct {
	Protocol   string             `json:"protocol"`
	Epoch      string             `json:"epoch"`
	Section    string             `json:"section"`
	Generation uint64             `json:"generation"`
	Offset     int                `json:"offset"`
	NextOffset int                `json:"next_offset"`
	Total      int                `json:"total"`
	Rows       []configSectionRow `json:"rows"`
	// Since is zero when the pages are the whole section. Otherwise they are what changed after that version
	// of it, and an Edge that does not hold exactly that version cannot use them.
	Since uint64 `json:"since,omitempty"`
}

// configSectionSources is where the control plane reads a section from.
type configSectionSources struct {
	rules    *policyrule.Store
	assets   *assetcatalog.Store
	enrolled *enrolledinventory.Ledger
	// changes remembers what this control plane last served of each section, so that it can answer with what
	// changed. Nil answers every request with the whole section.
	changes *sectionChanges
}

func (s configSectionSources) serves(section string) bool {
	switch section {
	case sectionAuthored:
		return s.rules != nil
	case sectionEnrolled:
		return s.enrolled != nil
	}
	return false
}

// generation is the section's version: it moves with every change to anything the section carries.
func (s configSectionSources) generation(section string) (uint64, error) {
	switch section {
	case sectionAuthored:
		if s.rules == nil {
			return 0, fmt.Errorf("this control plane authors no rules")
		}
		gen := s.rules.ConfigGeneration()
		if s.assets != nil {
			if err := s.assets.RefreshShared(); err != nil {
				return 0, err
			}
			gen += s.assets.DistributionGeneration()
		}
		return gen, nil
	case sectionEnrolled:
		if s.enrolled == nil {
			return 0, fmt.Errorf("this control plane keeps no device ledger")
		}
		return s.enrolled.ConfigGeneration(), nil
	}
	return 0, fmt.Errorf("unknown section %q", section)
}

// sectionRowKey names a record within its kind, from the record itself, the same way on the control plane and
// on an Edge.
func sectionRowKey(kind string, record any) string {
	switch v := record.(type) {
	case policyrule.Rule:
		return v.TenantID + "\x00" + v.ID
	case assetcatalog.Endpoint:
		return v.TenantID + "\x00" + v.ID
	case assetcatalog.Group:
		return v.TenantID + "\x00" + v.ID
	case assetcatalog.Service:
		return v.TenantID + "\x00" + v.ID
	case enrolledinventory.Entry:
		return v.TenantID + "\x00" + strings.ToLower(v.Identity)
	case enrolledinventory.Group:
		return v.TenantID + "\x00" + v.ID
	}
	return ""
}

func sectionRows[V any](out *[]configSectionRow, kind string, records []V) error {
	for _, record := range records {
		encoded, err := json.Marshal(record)
		if err != nil {
			return err
		}
		key := sectionRowKey(kind, any(record))
		if key == "" || key == "\x00" {
			return fmt.Errorf("a %s has nothing to name it by", kind)
		}
		*out = append(*out, configSectionRow{Kind: kind, Record: encoded, Key: key})
	}
	return nil
}

// sectionSnapshot is a section as the control plane read it at one version: every row, and for each the version
// of the section in which it last changed; and the records gone by then, with the version each went at.
type sectionSnapshot struct {
	section    string
	generation uint64
	rows       []configSectionRow
	changedAt  []uint64
	index      map[string]int // kind + "\x00" + key -> position in rows; kept only on the latest
	removed    map[string]uint64
	// since is the earliest version this snapshot can answer changes from. answersChanges is false for a
	// reading that could not be placed in the history: it is served whole and never as changes.
	since          uint64
	answersChanges bool
	// late names the versions at or after since that were read after a later one: off the history, so this
	// snapshot answers no changes from them. Each snapshot holds its own, under sectionChanges.mu, so that a
	// later snapshot forgetting them cannot make this one answer from them.
	late map[uint64]bool
}

// sectionChanges is what lets the control plane serve a section at exactly the version a bundle named, and
// answer "what changed after version N" without keeping any record a second way.
//
// ★★★ ONE REGISTRATION SENT EVERY EDGE THE WHOLE SECTION AGAIN (measured 2026-11-18, three regions: 102,000
// servers, 50,000 devices, 10,000 rules — one server registered, and each Edge fetched 28.7 MiB to learn of
// it). Fetching a section in pages removed the size at which a deployment stops; it did not make a change
// cost less than everything.
//
// Each time a section is read at a new version it is compared, here, with the reading before: a row that is
// the same keeps the version it last changed in, a row that differs or is new takes this one, and a row that
// is gone is noted as gone at this one. An Edge says which version it holds and is answered with the rows
// later than that. This is the control plane's memory of its own answers, not a store: after a restart, or on
// another control plane, there is none — the epoch is different — and an Edge is answered with the whole
// section, exactly as before this existed. So it needs nothing of how the records are kept.
//
// ★★★ THE VERSION A BUNDLE NAMES IS THE VERSION THAT IS SERVED (fifth review of 2026-11-18). The first form
// served whatever the section was when the Edge came for it, "at that version or later". Every page was
// signed and every page was true, and an Edge could still put together a configuration the deployment never
// had: the servers as they were after a change and the devices as they were before it. The sections a bundle
// names were read in one turn of the control plane, and they are a configuration only together. So the
// readings a bundle named are kept here for a while, an Edge is served exactly the one named, and one that
// asks for a version no longer kept is told to fetch the bundle again.
//
// ★★ A READING THAT FINISHES LATE DOES NOT REWRITE WHAT WAS SERVED (same review). Two bundles assembled at once
// can finish in either order. The history of changes follows the versions upward only; a reading older than
// the latest is kept so that it can be served whole, and is never made the reading the next one is compared
// with — that answered an Edge holding version 2 with "nothing changed up to 3" when a name had changed and
// changed back.
//
// restart-durability: ephemeral — the control plane's memory of which rows it last served at which version;
// losing it makes the next answer to each Edge a whole section instead of the changes, and nothing an
// operator reads comes from it
// populated-by: side_effect — a bundle being assembled for an Edge that fetches sections beside it; a section
// no bundle has named has nothing here
//
// ★★ AND AN EDGE THAT HOLDS SUCH A READING IS SENT THE WHOLE SECTION (review of 2026-11-19). Readings finished
// in the order 1, 3, 2: version 3 was compared with 1, and 2 was kept whole. An Edge took 2 whole and then asked
// for 3, and was told nothing had changed — the name that changed in 2 and changed back in 3 is the same in 1
// and 3. The history answers only from a version it compared through; a version read late is not one of them.
type sectionChanges struct {
	mu     sync.Mutex
	latest map[string]*sectionSnapshot
	kept   map[string][]*sectionSnapshot // the readings bundles named lately, oldest first
}

func newSectionChanges() *sectionChanges {
	return &sectionChanges{latest: map[string]*sectionSnapshot{}, kept: map[string][]*sectionSnapshot{}}
}

// sectionLateRemembered is how many late versions one snapshot remembers. Past it, the oldest are forgotten and
// the snapshot's history starts after them: an Edge holding one of them is sent the whole section. It bounds
// the work of a reading, not what a deployment registers.
var sectionLateRemembered = 64

// How many removals are remembered for a section, and how many readings are kept to be served at the version
// a bundle named. Neither bounds what a deployment registers: past the first an Edge is sent the whole
// section, and past the second it is told to fetch the bundle again. Variables so that a test can reach them.
var (
	sectionRemovalsRemembered = 10000
	sectionReadingsKept       = 4
)

// find returns the reading of the section at exactly that version, if it is still kept.
func (c *sectionChanges) find(section string, generation uint64) *sectionSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, snapshot := range c.kept[section] {
		if snapshot.generation == generation {
			return snapshot
		}
	}
	return nil
}

func (c *sectionChanges) keepLocked(section string, snapshot *sectionSnapshot) {
	kept := append(c.kept[section], snapshot)
	if len(kept) > sectionReadingsKept {
		kept = append([]*sectionSnapshot(nil), kept[len(kept)-sectionReadingsKept:]...)
	}
	c.kept[section] = kept
}

// note takes a fresh reading of a section and returns it with every row's version filled in.
func (c *sectionChanges) note(section string, generation uint64, rows []configSectionRow) *sectionSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, snapshot := range c.kept[section] {
		if snapshot.generation == generation {
			return snapshot
		}
	}
	previous := c.latest[section]
	next := &sectionSnapshot{section: section, generation: generation, rows: rows, changedAt: make([]uint64, len(rows))}
	if previous != nil && generation < previous.generation {
		// A reading that finished after a later one. It is kept to be served whole at its own version, and
		// the history is left as it is.
		for i := range next.changedAt {
			next.changedAt[i] = generation
		}
		// ★ EVERY SNAPSHOT STILL SERVED THAT IS LATER THAN IT NOTES IT (re-review of 2026-11-19). One note kept
		// for the section was forgotten when a later snapshot's history moved on, and version 3, still served,
		// answered an Edge holding the late 2 with "nothing changed" again.
		// ★ AND THE ONE THE NEXT IS COMPARED WITH, WHICH MAY NO LONGER BE AMONG THEM (third review of 2026-11-19).
		// Late readings pushed the latest out of the readings kept to be served; the late version that came
		// then was noted on none that the next version inherits from, and the next answered from it.
		noting := c.kept[section]
		if !slices.Contains(noting, previous) {
			noting = append(append([]*sectionSnapshot(nil), noting...), previous)
		}
		for _, kept := range noting {
			if kept.answersChanges && kept.generation > generation && generation >= kept.since {
				if kept.late == nil {
					kept.late = map[uint64]bool{}
				}
				kept.late[generation] = true
				forgetOldestLate(kept)
			}
		}
		c.keepLocked(section, next)
		return next
	}
	next.index = make(map[string]int, len(rows))
	next.removed = map[string]uint64{}
	next.since, next.answersChanges = generation, true
	if previous != nil {
		next.since = previous.since
		for k, at := range previous.removed {
			next.removed[k] = at
		}
	}
	for i, row := range rows {
		k := row.Kind + "\x00" + row.Key
		next.index[k] = i
		next.changedAt[i] = generation
		if previous != nil {
			if j, ok := previous.index[k]; ok && bytes.Equal(previous.rows[j].Record, row.Record) {
				next.changedAt[i] = previous.changedAt[j]
				next.rows[i] = previous.rows[j] // the same bytes, held once
			}
		}
		delete(next.removed, k)
	}
	if previous != nil {
		for k := range previous.index {
			if _, still := next.index[k]; !still {
				next.removed[k] = generation
			}
		}
		previous.index = nil // only the latest is compared with
	}
	if len(next.removed) > sectionRemovalsRemembered {
		// ★ FORGOTTEN TOGETHER, AND THE RIGHT TO ANSWER FROM BEFORE GOES WITH THEM (same review). Keeping "the
		// newest ten thousand" kept all fourteen thousand of a removal made in one version, for good. An Edge
		// that holds this version needs none of them; one that holds an earlier version is sent everything.
		next.removed = map[string]uint64{}
		next.since = generation
	}
	if previous != nil {
		for v := range previous.late {
			if v >= next.since {
				if next.late == nil {
					next.late = map[uint64]bool{}
				}
				next.late[v] = true
			}
		}
		forgetOldestLate(next)
	}
	c.latest[section] = next
	c.keepLocked(section, next)
	return next
}

// forgetOldestLate keeps a snapshot's late versions within sectionLateRemembered by moving the start of its
// history past the oldest of them: forgetting one never lets it be answered from.
func forgetOldestLate(snapshot *sectionSnapshot) {
	if len(snapshot.late) <= sectionLateRemembered {
		return
	}
	versions := make([]uint64, 0, len(snapshot.late))
	for v := range snapshot.late {
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	drop := versions[:len(versions)-sectionLateRemembered]
	for _, v := range drop {
		delete(snapshot.late, v)
	}
	if after := drop[len(drop)-1] + 1; after > snapshot.since {
		snapshot.since = after
	}
}

// after returns what changed in the snapshot after the version an Edge holds, or ok false when that cannot be
// answered — the Edge holds a version from before this control plane's memory, or the reading has no history.
func (c *sectionChanges) after(snapshot *sectionSnapshot, held uint64) (rows []configSectionRow, ok bool) {
	if snapshot == nil {
		return nil, false
	}
	// since and late change under the lock when a late reading arrives.
	c.mu.Lock()
	answerable := snapshot.answersChanges && held >= snapshot.since && held <= snapshot.generation && !snapshot.late[held]
	c.mu.Unlock()
	if !answerable {
		return nil, false
	}
	rows = []configSectionRow{}
	for i, row := range snapshot.rows {
		if snapshot.changedAt[i] > held {
			rows = append(rows, row)
		}
	}
	gone := []configSectionRow{}
	for k, at := range snapshot.removed {
		if at > held {
			kind, key, _ := strings.Cut(k, "\x00")
			gone = append(gone, configSectionRow{Kind: kind, Key: key, Deleted: true})
		}
	}
	sort.Slice(gone, func(i, j int) bool {
		if gone[i].Kind != gone[j].Kind {
			return gone[i].Kind < gone[j].Kind
		}
		return gone[i].Key < gone[j].Key
	})
	return append(rows, gone...), true
}

// read is every row of the section and its version, from one moment. It is called while a bundle is being
// assembled, inside that assembly's turn, so the sections a bundle names are read together with the rest of it;
// the version is read before and after, and a section that moved meanwhile is not named.
func (s configSectionSources) read(section string) (*sectionSnapshot, error) {
	before, err := s.generation(section)
	if err != nil {
		return nil, err
	}
	if s.changes != nil {
		if kept := s.changes.find(section, before); kept != nil {
			return kept, nil // read already at this version: it is not read again for each Edge
		}
	}
	rows := []configSectionRow{}
	switch section {
	case sectionAuthored:
		if err := sectionRows(&rows, sectionRowRule, s.rules.Snapshot()); err != nil {
			return nil, err
		}
		if s.assets != nil {
			endpoints, groups, services := s.assets.AuthoredSnapshot()
			if err := sectionRows(&rows, sectionRowEndpoint, endpoints); err != nil {
				return nil, err
			}
			if err := sectionRows(&rows, sectionRowGroup, groups); err != nil {
				return nil, err
			}
			if err := sectionRows(&rows, sectionRowService, services); err != nil {
				return nil, err
			}
		}
	case sectionEnrolled:
		// Authoritative, not List: a removal has to reach the fleet, and it can only do that as an entry.
		if err := sectionRows(&rows, sectionRowEntry, s.enrolled.ForTheBundle()); err != nil {
			return nil, err
		}
		if err := sectionRows(&rows, sectionRowDeviceGroup, s.enrolled.ListGroups()); err != nil {
			return nil, err
		}
	}
	after, err := s.generation(section)
	if err != nil {
		return nil, err
	}
	if after != before {
		return nil, fmt.Errorf("the section changed while it was being read")
	}
	if s.changes == nil {
		return nil, fmt.Errorf("this control plane keeps no readings to serve a section from")
	}
	return s.changes.note(section, before, rows), nil
}

// sectionRowPieceBytes is how much of a record one row carries when the record does not fit a page whole.
const sectionRowPieceBytes = 120 << 10

// rowsAsSent is the rows as they travel: a record too large for one page becomes consecutive rows, each with a
// piece of it.
//
// ★★★ ONE RECORD THAT DID NOT FIT A PAGE STOPPED THE CONFIGURATION OF EVERY ORGANIZATION (fifth review of
// 2026-11-18). The administration API stores a group of up to 1 MiB — a static group of 25,000 devices is
// 264 KB — and a page holds 240 KiB. The section could not be served at all, to anyone, for as long as that
// group existed; and the test of it passed, because it checked that such a record was refused.
//
// ★★ AND A LONG KEY WAS REPEATED IN EVERY PIECE (review of 2026-11-19). A group with a long id of its own fitted
// the earlier pages and did not fit pieces that each carried the whole id. The pieces now carry the row's
// encoding — key and record together — once, and are bound by a digest of fixed length.
func rowsAsSent(rows []configSectionRow) []configSectionRow {
	tooLarge := func(row configSectionRow) bool { return len(row.Record)+len(row.Key) > sectionRowPieceBytes }
	fits := true
	for _, row := range rows {
		if tooLarge(row) {
			fits = false
			break
		}
	}
	if fits {
		return rows
	}
	out := make([]configSectionRow, 0, len(rows)+8)
	for _, row := range rows {
		if !tooLarge(row) {
			out = append(out, row)
			continue
		}
		whole, _ := json.Marshal(dividedRow{Key: row.Key, Record: row.Record, Deleted: row.Deleted})
		sum := sha256.Sum256(whole)
		of := hex.EncodeToString(sum[:])
		parts := (len(whole) + sectionRowPieceBytes - 1) / sectionRowPieceBytes
		for i := 0; i < parts; i++ {
			end := (i + 1) * sectionRowPieceBytes
			if end > len(whole) {
				end = len(whole)
			}
			out = append(out, configSectionRow{Kind: row.Kind, Part: i + 1, Parts: parts, Of: of, Piece: whole[i*sectionRowPieceBytes : end]})
		}
	}
	return out
}

// rowsAsHeld puts the pieces of each divided row back together, and refuses pieces that are not all there, in
// order, side by side, and exactly the row their digest names.
func rowsAsHeld(sent []configSectionRow) ([]configSectionRow, error) {
	divided := false
	for _, row := range sent {
		if row.Parts != 0 || row.Part != 0 || len(row.Piece) != 0 || row.Of != "" {
			divided = true
			break
		}
	}
	if !divided {
		return sent, nil
	}
	out := make([]configSectionRow, 0, len(sent))
	for i := 0; i < len(sent); i++ {
		row := sent[i]
		if row.Parts == 0 && row.Part == 0 && len(row.Piece) == 0 && row.Of == "" {
			out = append(out, row)
			continue
		}
		if row.Part != 1 || row.Parts < 2 || len(row.Of) != 64 || i+row.Parts > len(sent) {
			return nil, fmt.Errorf("a %s arrived in pieces that do not begin a whole record", row.Kind)
		}
		var whole []byte
		for n := 0; n < row.Parts; n++ {
			piece := sent[i+n]
			if piece.Kind != row.Kind || piece.Of != row.Of || piece.Parts != row.Parts || piece.Part != n+1 || len(piece.Piece) == 0 ||
				piece.Key != "" || len(piece.Record) != 0 || piece.Deleted {
				return nil, fmt.Errorf("a %s arrived in pieces that do not make one record", row.Kind)
			}
			whole = append(whole, piece.Piece...)
		}
		sum := sha256.Sum256(whole)
		if hex.EncodeToString(sum[:]) != row.Of {
			return nil, fmt.Errorf("a %s arrived in pieces that are not the record they name", row.Kind)
		}
		var held dividedRow
		if err := json.Unmarshal(whole, &held); err != nil {
			return nil, fmt.Errorf("a %s arrived in pieces that do not make one record: %v", row.Kind, err)
		}
		out = append(out, configSectionRow{Kind: row.Kind, Key: held.Key, Record: held.Record, Deleted: held.Deleted})
		i += row.Parts - 1
	}
	return out, nil
}

func makeConfigSectionPage(rows []configSectionRow, section, epoch string, generation uint64, offset int, since ...uint64) (configSectionPage, error) {
	if offset < 0 || offset > len(rows) {
		return configSectionPage{}, fmt.Errorf("invalid section page offset")
	}
	page := configSectionPage{Protocol: sectionPageProtocol, Epoch: epoch, Section: section, Generation: generation,
		Offset: offset, NextOffset: offset, Total: len(rows), Rows: []configSectionRow{}}
	if len(since) > 0 {
		page.Since = since[0]
	}
	used := 0
	for _, row := range rows[offset:] {
		// A piece travels as base64 inside the page's JSON.
		size := len(row.Record) + len(row.Piece)*4/3 + len(row.Kind) + len(row.Key) + len(row.Of) + 64
		if size > sectionPageRowsBytes {
			return configSectionPage{}, fmt.Errorf("a %s cannot be encoded within a page", row.Kind)
		}
		if used+size > sectionPageRowsBytes {
			break
		}
		page.Rows = append(page.Rows, row)
		used += size
		page.NextOffset++
	}
	return page, nil
}

func registerConfigSectionPages(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc,
	sources configSectionSources, signer *agentpolicy.Signer, epoch, operatorTenant string, controlPlane bool) {
	mux.HandleFunc("GET /admin/config-section-page", adminEndpoint("admin.policy.read", func(w http.ResponseWriter, r *http.Request) {
		if !controlPlane {
			http.NotFound(w, r)
			return
		}
		if !authorizeFleetConfigurationRead(w, r, operatorTenant) || configBundleRefusedOnAStandby(w) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		section := r.URL.Query().Get("section")
		if signer == nil || !sources.serves(section) || r.URL.Query().Get("protocol") != sectionPageProtocol || r.URL.Query().Get("epoch") != epoch {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("signed section authority unavailable"))
			return
		}
		minimum, genErr := strconv.ParseUint(r.URL.Query().Get("generation"), 10, 64)
		if genErr != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid section request"))
			return
		}
		// The version a bundle named, exactly. It was read when that bundle was assembled and is kept for a
		// while; one no longer kept means the bundle is no longer the current one, and the Edge fetches it again.
		var snapshot *sectionSnapshot
		if sources.changes != nil {
			snapshot = sources.changes.find(section, minimum)
		}
		if snapshot == nil {
			writeError(w, http.StatusConflict, fmt.Errorf("the section is no longer held at the version named; fetch the configuration again"))
			return
		}
		rows, generation := snapshot.rows, snapshot.generation
		// An Edge that says which version it holds is answered with what changed after it, when this control
		// plane remembers that far; otherwise with the whole section, which is always a right answer.
		var since uint64
		if held, perr := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64); perr == nil && held > 0 {
			if changed, ok := sources.changes.after(snapshot, held); ok {
				rows, since = changed, held
			}
		}
		rows = rowsAsSent(rows)
		w.Header().Set("Content-Type", "application/x-ndjson")
		offset := 0
		for {
			if r.Context().Err() != nil {
				return
			}
			page, err := makeConfigSectionPage(rows, section, epoch, generation, offset, since)
			if err != nil {
				if offset == 0 {
					writeError(w, http.StatusServiceUnavailable, err)
				}
				return // A stream cut short is never a whole section.
			}
			envelope, err := signer.Sign(page, time.Now())
			if err != nil {
				if offset == 0 {
					writeError(w, http.StatusServiceUnavailable, fmt.Errorf("section page signing unavailable"))
				}
				return
			}
			body, err := json.Marshal(envelope)
			if err != nil || len(body)+1 > sectionPageBodyBytes {
				if offset == 0 {
					writeError(w, http.StatusServiceUnavailable, fmt.Errorf("section page exceeds response bound"))
				}
				return
			}
			if _, err := w.Write(append(body, '\n')); err != nil {
				return
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if page.NextOffset == page.Total {
				return
			}
			offset = page.NextOffset
		}
	}))
}

// keyedList is one kind of record as an Edge holds it: in a list, as the bundle hands it on, and findable by
// key, so that a change can replace or remove one record.
type keyedList[V any] struct {
	items []V
	keys  []string // the key of each item, in the same order
	index map[string]int
}

func (l *keyedList[V]) set(key string, v V) {
	if l.index == nil {
		l.index = map[string]int{}
	}
	if i, ok := l.index[key]; ok {
		l.items[i] = v
		return
	}
	l.index[key] = len(l.items)
	l.items, l.keys = append(l.items, v), append(l.keys, key)
}

// remove takes one record out; the last record takes its place, so removing many costs no more each.
func (l *keyedList[V]) remove(key string) {
	i, ok := l.index[key]
	if !ok {
		return
	}
	last := len(l.items) - 1
	if i != last {
		l.items[i], l.keys[i] = l.items[last], l.keys[last]
		l.index[l.keys[i]] = i
	}
	var zero V
	l.items[last] = zero
	l.items, l.keys = l.items[:last], l.keys[:last]
	delete(l.index, key)
}

// list is a copy of the records, for the bundle to hand on. A copy, because what is held is changed in place
// by the next answer of changes, and whatever was handed the last list may still be holding it. Never nil: an
// empty list in a section is a statement, and an absent one is not.
func (l *keyedList[V]) list() []V {
	return append(make([]V, 0, len(l.items)), l.items...)
}

// errSectionNoLongerHeld is the control plane saying it no longer keeps the section at the version the bundle
// named: the configuration moved on between the bundle and the fetch. The bundle is fetched again at once
// (config_bundle_sync.go), not at the next poll — under steady change the next poll would meet the same thing.
var errSectionNoLongerHeld = errors.New("the control plane no longer holds it at the version the configuration named")

// fetchedSection is a section an Edge has verified whole, and the version it was at.
type fetchedSection struct {
	section    string
	epoch      string
	generation uint64

	rules        keyedList[policyrule.Rule]
	endpoints    keyedList[assetcatalog.Endpoint]
	groups       keyedList[assetcatalog.Group]
	services     keyedList[assetcatalog.Service]
	entries      keyedList[enrolledinventory.Entry]
	deviceGroups keyedList[enrolledinventory.Group]
}

// authored and enrolled hand the section on in the order the control plane itself puts each list in when it
// carries the section inside a bundle (policyrule.Snapshot, assetcatalog.AuthoredSnapshot,
// enrolledinventory.Authoritative and ListGroups). What is held is in the order the records arrived, and after
// changes that is not the order of a section fetched whole; handed on in one order, an Edge that was told of a
// change and an Edge that fetched everything hold the same lists, record for record.
func (f *fetchedSection) authored() *authoredRuleBundle {
	b := &authoredRuleBundle{Rules: f.rules.list(), Endpoints: f.endpoints.list(), Groups: f.groups.list(), Services: f.services.list()}
	sort.SliceStable(b.Rules, func(i, j int) bool {
		x, y := b.Rules[i], b.Rules[j]
		if x.TenantID != y.TenantID {
			return x.TenantID < y.TenantID
		}
		if x.Priority != y.Priority {
			return x.Priority < y.Priority
		}
		return x.ID < y.ID
	})
	sort.SliceStable(b.Endpoints, func(i, j int) bool {
		x, y := b.Endpoints[i], b.Endpoints[j]
		return x.TenantID < y.TenantID || (x.TenantID == y.TenantID && x.ID < y.ID)
	})
	sort.SliceStable(b.Groups, func(i, j int) bool {
		x, y := b.Groups[i], b.Groups[j]
		return x.TenantID < y.TenantID || (x.TenantID == y.TenantID && x.ID < y.ID)
	})
	sort.SliceStable(b.Services, func(i, j int) bool {
		x, y := b.Services[i], b.Services[j]
		return x.TenantID < y.TenantID || (x.TenantID == y.TenantID && x.ID < y.ID)
	})
	return b
}

func (f *fetchedSection) enrolled() *enrolledInventoryBundle {
	b := &enrolledInventoryBundle{Entries: f.entries.list(), Groups: f.deviceGroups.list()}
	sort.SliceStable(b.Entries, func(i, j int) bool { return b.Entries[i].Identity < b.Entries[j].Identity })
	sort.SliceStable(b.Groups, func(i, j int) bool { return strings.ToLower(b.Groups[i].Name) < strings.ToLower(b.Groups[j].Name) })
	return b
}

// fetchSectionPages reads one section, verifying every page before anything is returned. The first page's
// version may be later than the one the bundle named; every later page must carry exactly that version.
//
// held is what this Edge holds of the section, or nil. With it, the control plane is told the version held and
// may answer with what changed after it; the changes are applied to held — only after every page of them is
// verified — and held is returned. Without it, or when the control plane answers with the whole section, a
// new one is returned and held is left as it was.
func (s configBundleSource) fetchSectionPages(ctx context.Context, epoch, section string, minimum uint64, holding ...*fetchedSection) (*fetchedSection, error) {
	if strings.TrimSpace(epoch) == "" || len(s.acceptedVerifyKeys()) == 0 {
		return nil, fmt.Errorf("invalid or unverified section reference")
	}
	if section != sectionAuthored && section != sectionEnrolled {
		return nil, fmt.Errorf("unknown section %q", section)
	}
	base := s.baseURL()
	if strings.TrimSpace(base) == "" {
		return nil, fmt.Errorf("no in-boundary control plane for section pages")
	}
	var held *fetchedSection
	if len(holding) > 0 && holding[0] != nil && holding[0].epoch == epoch && holding[0].section == section &&
		holding[0].generation > 0 && holding[0].generation < minimum {
		held = holding[0]
	}
	query := url.Values{"protocol": {sectionPageProtocol}, "epoch": {epoch}, "section": {section},
		"generation": {strconv.FormatUint(minimum, 10)}}
	if held != nil {
		query.Set("since", strconv.FormatUint(held.generation, 10))
	}
	// As for grants: the client's timeout bounds one management answer, and this answer holds as many bounded
	// pages as the section needs. The wait is kept for each verified page, so it is not a limit on how much a
	// deployment registers; a peer that stalls, and the caller ending, still end the request.
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := *s.client
	pageWait := client.Timeout
	client.Timeout = 0
	var progress *time.Timer
	if pageWait > 0 {
		progress = time.AfterFunc(pageWait, cancel)
		defer progress.Stop()
	}
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, strings.TrimRight(base, "/")+"/admin/config-section-page?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, sectionPageBodyBytes+1))
		if resp.StatusCode == http.StatusConflict || strings.Contains(strings.ToLower(string(body)), "does not hold leadership") {
			s.client.CloseIdleConnections()
		}
		if resp.StatusCode == http.StatusConflict {
			return nil, fmt.Errorf("section %q: %w", section, errSectionNoLongerHeld)
		}
		return nil, fmt.Errorf("section %q: the control plane answered %d", section, resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), sectionPageBodyBytes)
	var rows []configSectionRow
	var generation, since uint64
	offset, total := 0, -1
	for scanner.Scan() {
		if total >= 0 && offset == total {
			return nil, fmt.Errorf("section %q has trailing pages", section)
		}
		var envelope agentpolicy.Envelope
		if err := json.Unmarshal(scanner.Bytes(), &envelope); err != nil {
			return nil, fmt.Errorf("decode signed section page: %w", err)
		}
		signed, err := agentpolicy.VerifyAny(envelope, s.acceptedVerifyKeys())
		if err != nil {
			return nil, fmt.Errorf("section page signature verification failed: %w", err)
		}
		var page configSectionPage
		if err := json.Unmarshal(signed, &page); err != nil {
			return nil, fmt.Errorf("decode section page: %w", err)
		}
		// Exactly the version the bundle named: a later one is a true section of another configuration.
		if page.Protocol != sectionPageProtocol || page.Epoch != epoch || page.Section != section || page.Generation != minimum ||
			(total >= 0 && (page.Generation != generation || page.Since != since)) ||
			page.Offset != offset || page.Total < 0 || (total >= 0 && page.Total != total) ||
			page.NextOffset < offset || page.NextOffset > page.Total || len(page.Rows) != page.NextOffset-offset ||
			(page.NextOffset == offset && offset != page.Total) {
			return nil, fmt.Errorf("section %q: the pages are incomplete or do not belong together", section)
		}
		// Changes are only good against exactly the version they were made from, and that is the one held.
		if page.Since != 0 && (held == nil || page.Since != held.generation || page.Generation <= held.generation) {
			return nil, fmt.Errorf("section %q: the pages are changes from a version this Edge does not hold", section)
		}
		rows = append(rows, page.Rows...)
		total, generation, since = page.Total, page.Generation, page.Since
		offset = page.NextOffset
		if progress != nil {
			progress.Reset(pageWait)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("section %q: a page exceeds the response bound or cannot be read: %w", section, err)
	}
	if total < 0 || offset != total {
		return nil, fmt.Errorf("section %q ended before it was complete", section)
	}
	// Every page is verified. Each row is read before any is put in place, so a row that cannot be read
	// leaves what is held untouched.
	rows, err = rowsAsHeld(rows)
	if err != nil {
		return nil, fmt.Errorf("section %q: %w", section, err)
	}
	puts := make([]func(*fetchedSection), 0, len(rows))
	for _, row := range rows {
		put, err := sectionRowPut(section, row, since != 0)
		if err != nil {
			return nil, fmt.Errorf("section %q: %w", section, err)
		}
		puts = append(puts, put)
	}
	out := held
	if since == 0 {
		out = &fetchedSection{section: section, epoch: epoch}
	}
	for _, put := range puts {
		put(out)
	}
	out.generation = generation
	return out, nil
}

// sectionRowPut reads one row and returns what puts it in place. A removal is only accepted among changes.
func sectionRowPut(section string, row configSectionRow, changes bool) (func(*fetchedSection), error) {
	if row.Deleted && !changes {
		return nil, fmt.Errorf("a whole section names a record as removed")
	}
	authored, enrolled := section == sectionAuthored, section == sectionEnrolled
	decode := func(into any) error {
		if err := json.Unmarshal(row.Record, into); err != nil {
			return fmt.Errorf("a %s cannot be read: %w", row.Kind, err)
		}
		return nil
	}
	// The key is taken from the record, the way the control plane takes it; for a removal, from the row.
	keyOf := func(record any) (string, error) {
		key := sectionRowKey(row.Kind, record)
		if row.Key != "" && row.Key != key {
			return "", fmt.Errorf("a %s is named %q and says it is %q", row.Kind, row.Key, key)
		}
		return key, nil
	}
	switch {
	case authored && row.Kind == sectionRowRule:
		if row.Deleted {
			return func(f *fetchedSection) { f.rules.remove(row.Key) }, nil
		}
		var v policyrule.Rule
		if err := decode(&v); err != nil {
			return nil, err
		}
		key, err := keyOf(v)
		return func(f *fetchedSection) { f.rules.set(key, v) }, err
	case authored && row.Kind == sectionRowEndpoint:
		if row.Deleted {
			return func(f *fetchedSection) { f.endpoints.remove(row.Key) }, nil
		}
		var v assetcatalog.Endpoint
		if err := decode(&v); err != nil {
			return nil, err
		}
		key, err := keyOf(v)
		return func(f *fetchedSection) { f.endpoints.set(key, v) }, err
	case authored && row.Kind == sectionRowGroup:
		if row.Deleted {
			return func(f *fetchedSection) { f.groups.remove(row.Key) }, nil
		}
		var v assetcatalog.Group
		if err := decode(&v); err != nil {
			return nil, err
		}
		key, err := keyOf(v)
		return func(f *fetchedSection) { f.groups.set(key, v) }, err
	case authored && row.Kind == sectionRowService:
		if row.Deleted {
			return func(f *fetchedSection) { f.services.remove(row.Key) }, nil
		}
		var v assetcatalog.Service
		if err := decode(&v); err != nil {
			return nil, err
		}
		key, err := keyOf(v)
		return func(f *fetchedSection) { f.services.set(key, v) }, err
	case enrolled && row.Kind == sectionRowEntry:
		if row.Deleted {
			return func(f *fetchedSection) { f.entries.remove(row.Key) }, nil
		}
		var v enrolledinventory.Entry
		if err := decode(&v); err != nil {
			return nil, err
		}
		key, err := keyOf(v)
		return func(f *fetchedSection) { f.entries.set(key, v) }, err
	case enrolled && row.Kind == sectionRowDeviceGroup:
		if row.Deleted {
			return func(f *fetchedSection) { f.deviceGroups.remove(row.Key) }, nil
		}
		var v enrolledinventory.Group
		if err := decode(&v); err != nil {
			return nil, err
		}
		key, err := keyOf(v)
		return func(f *fetchedSection) { f.deviceGroups.set(key, v) }, err
	}
	// A kind this release does not know is a section it cannot hold correctly; nothing of it is applied.
	return nil, fmt.Errorf("a row of a kind this release does not know: %q", row.Kind)
}

// sectionsHeld is what an Edge keeps of the sections it has verified, between pulls.
type sectionsHeld map[string]*fetchedSection

// fill puts the sections a bundle names into it, fetching the ones whose version is not the one held. The bundle
// then looks exactly as one that carried them. An error leaves the bundle unusable and what is held unchanged.
func (s configBundleSource) fillSections(ctx context.Context, payload *configBundlePayload, held sectionsHeld) error {
	ref := payload.SectionPages
	if ref == nil {
		return nil
	}
	if !payload.signatureVerified {
		return fmt.Errorf("the bundle names sections and is not signed")
	}
	if ref.Protocol != sectionPageProtocol {
		return fmt.Errorf("the bundle names sections by a protocol this release does not know: %q", ref.Protocol)
	}
	fetched := sectionsHeld{}
	for section, generation := range ref.Sections {
		if section != sectionAuthored && section != sectionEnrolled {
			return fmt.Errorf("the bundle names a section this release does not know: %q", section)
		}
		// Held at exactly the version named, it is used; held at any other — earlier, or later because a pull
		// that failed further on had already brought it forward — it is fetched at the version named.
		if have := held[section]; have != nil && have.epoch == ref.Epoch && have.generation == generation {
			fetched[section] = have
			continue
		}
		// What is held of it goes with the request: the control plane may answer with what changed since.
		// Changes are applied to what is held only after every page of them is verified, and what is held is
		// only ever a section this Edge verified whole, so a failure after this leaves a verified section —
		// at a later version than the bundle that failed, which the next pull names again.
		got, err := s.fetchSectionPages(ctx, ref.Epoch, section, generation, held[section])
		if err != nil {
			return err
		}
		fetched[section] = got
	}
	// Only now: every section named is verified, so the bundle is whole or it is not used.
	if f := fetched[sectionAuthored]; f != nil {
		if payload.Rules != nil {
			return fmt.Errorf("the bundle both names the rules and carries them")
		}
		payload.Rules = f.authored()
	}
	if f := fetched[sectionEnrolled]; f != nil {
		if payload.Enrolled != nil {
			return fmt.Errorf("the bundle both names the device ledger and carries it")
		}
		payload.Enrolled = f.enrolled()
	}
	for section, f := range fetched {
		held[section] = f
	}
	return nil
}

// How full the one answer is, to an Edge that takes everything in it, before it is said.
const bundleNearlyTooLargeAt = 0.8

var (
	bundleSizeLastSaid atomic.Int64 // unix nanoseconds
	// bundleSizeSaidEvery keeps one line a minute where every poll of every such Edge would write one.
	bundleSizeSaidEvery = time.Minute
)

// noteABundleAnEarlierEdgeCannotRead says, on the control plane, that a bundle with its sections inside it is
// near or past what an Edge reads — while there is still an Edge being sent it that way.
//
// ★ THE EDGE THAT CANNOT READ ITS CONFIGURATION IS THE ONE PLACE THIS WAS SAID (measured 2026-11-18): in the log
// of each Edge, as a refusal, after the fact. The control plane knows the size of what it sends and to whom,
// and an administrator registering the record that crosses the line is talking to the control plane.
func noteABundleAnEarlierEdgeCannotRead(sent int, edge string, now time.Time) (said string) {
	limit := configBundleReadLimit
	if limit <= 0 || float64(sent) < bundleNearlyTooLargeAt*float64(limit) {
		return ""
	}
	if last := bundleSizeLastSaid.Load(); now.UnixNano()-last < int64(bundleSizeSaidEvery) || !bundleSizeLastSaid.CompareAndSwap(last, now.UnixNano()) {
		return ""
	}
	if int64(sent) > limit {
		said = fmt.Sprintf("config_bundle_too_large_for_this_edge edge=%q sent_bytes=%d edge_reads_bytes=%d — this Edge takes the whole "+
			"configuration in one answer and reads %d MiB of an answer, so it applies NONE of this one: it keeps the configuration "+
			"it has and receives no change, and if it restarts it has none and keeps its door shut. An Edge of this release fetches "+
			"the large sections beside the bundle and is not bounded this way: move this Edge to this release",
			edge, sent, limit, limit>>20)
	} else {
		said = fmt.Sprintf("config_bundle_nearly_too_large_for_this_edge edge=%q sent_bytes=%d edge_reads_bytes=%d — this Edge takes the "+
			"whole configuration in one answer; at %d MiB it will apply none of it. What grows it is what the deployment registers: "+
			"servers, devices, rules. An Edge of this release is not bounded this way: move this Edge to this release before then",
			edge, sent, limit, limit>>20)
	}
	log.Print(said)
	return said
}
