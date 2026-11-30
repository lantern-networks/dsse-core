package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/grantstore"
)

// The CP bounds each report body to protect its decoder. Split the reconciled
// set by encoded bytes so an otherwise healthy fleet does not stop reporting
// grants as soon as its live set exceeds one request.
const maxGrantReportBodyBytes = 256 << 10

type grantReportBody struct {
	Grants          []json.RawMessage `json:"grants"`
	ProtectedGrants []json.RawMessage `json:"protected_grants,omitempty"`
}

type grantReportBatch struct {
	body      []byte
	protected bool
}

func grantReportBatches(rows []grantstore.Grant) ([]grantReportBatch, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	const envelopeBytes = len(`{"grants":[],"protected_grants":[]}`)
	current := grantReportBody{Grants: []json.RawMessage{}}
	used, count := envelopeBytes, 0
	var batches []grantReportBatch
	flush := func() error {
		body, err := json.Marshal(current)
		if err != nil || len(body) > maxGrantReportBodyBytes {
			return fmt.Errorf("grant report batch cannot be encoded within the receiver limit")
		}
		batches = append(batches, grantReportBatch{body: body, protected: len(current.ProtectedGrants) > 0})
		current = grantReportBody{Grants: []json.RawMessage{}}
		used, count = envelopeBytes, 0
		return nil
	}
	for _, grant := range rows {
		encoded, err := json.Marshal(grant)
		if err != nil || envelopeBytes+len(encoded)+1 > maxGrantReportBodyBytes {
			return nil, fmt.Errorf("grant report row cannot be encoded within the receiver limit")
		}
		if count > 0 && used+len(encoded)+1 > maxGrantReportBodyBytes {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		if grant.RequiresModernReader() {
			current.ProtectedGrants = append(current.ProtectedGrants, encoded)
		} else {
			current.Grants = append(current.Grants, encoded)
		}
		used += len(encoded) + 1
		count++
	}
	if count > 0 {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	return batches, nil
}

// grant_cp_report.go — the grants an Edge minted are told to the control plane, so the fleet holds them.
//
// ★★★ WHY (2026-09-02, found by walking the step-up ceremony on a real device). A grant is minted by
// whichever Edge ran the ceremony, into that process's memory. An Edge restart dropped every grant with
// nothing said; and a region with more than one Edge behind its door — the shape this product scales into —
// can run the ceremony on one node and hold the flow on another, so the user authenticates successfully and
// is held again. The revocation surface already claimed "the store is shared"; it was not, so revoking on one
// node left the grant live everywhere else.
//
// ★★ A PERIODIC RECONCILE, NOT AN OUTBOX. The connector report next door queues each event durably, because
// a registration is a fact that happens once and must not be lost. Grant reports are idempotent: sending the
// live set in receiver-sized batches converges after an outage without an outbox to drain. A failed batch
// stops that attempt and the next tick retries the entire set. An immediate send on mint keeps the held flow
// from waiting for the next tick.
//
// ★★★ THE STORE IS READ PER REPORT, NOT AT CONSTRUCTION (2026-09-02, caught before it shipped). This
// reporter is started while the Edge's outbound clients are assembled, hundreds of lines before the grant
// store exists — the same ordering theIdPRegistry carries a note about. Taking the pointer at construction
// captured nil, and a reporter holding nil is one that runs forever and reports nothing, with no error
// anywhere.
type grantCPReporter struct {
	authorityURL string // fixed management base when no CP selector is configured
	url          string
	client       *http.Client // the machine door's: the data plane's trust
	// authorityClient asks the authentication authority, at the admin listener: the admin plane's trust and this
	// Edge's certificate (seventeenth review of 2026-11-20 — the machine door's client verified it with the data
	// plane's CA).
	authorityClient *http.Client
	grants          func() *grantstore.Store
	logf            func(string, ...interface{})
}

// report sends every live grant this node holds. It never returns an error to the ceremony: a user who has
// just authenticated has done their part, and there is nothing useful they could do with "the control plane
// did not answer". The full-set scan remains a separate scale concern.
func (g *grantCPReporter) report(ctx context.Context) {
	if g == nil || strings.TrimSpace(g.url) == "" || g.grants == nil || g.client == nil {
		return
	}
	store := g.grants()
	if store == nil {
		return // not built yet; the next tick will find it
	}
	now := time.Now().UTC()
	// The epoch this report is made in: what it is answered is evidence for this epoch only (what_the_authority_holds.go).
	asked := grantsTheAuthorityHolds.Epoch()
	rows, err := store.ListAllChecked()
	if err != nil {
		if g.logf != nil {
			g.logf("grant_report_deferred: authority unavailable")
		}
		return
	}
	// ★★ WHAT THE CONTROL PLANE DOES NOT HOLD, BY ORGANIZATION (sixteenth review of 2026-11-20). The store holds
	// every organization's grants the configuration carries as well as this Edge's own; sent whole, a report of
	// an Edge serving one organization named the others' too, and the control plane — which takes a report only
	// for organizations its sender serves — refused all of it, this Edge's own grants among them, on every tick.
	// What the control plane gave or confirmed, unchanged, is not sent back; and each organization is sent apart,
	// so one refused does not hold the others.
	present := map[string]bool{}
	byTenant := map[string][]grantstore.Grant{}
	for _, gr := range rows {
		present[gr.GrantID] = true
		if exp, err := time.Parse(time.RFC3339, gr.ExpiresAt); gr.ReauthenticateAfter == "" && err == nil && !now.Before(exp) {
			continue
		}
		// ★ WHAT THIS EDGE MADE OR CHANGED, NEVER WHAT THE AUTHORITY NO LONGER HOLDS (eighteenth review and the lifecycle
		// design of 2026-11-20). A grant the control plane once held, and holds no more, was deleted there — or lost
		// with an earlier state of it — and an Edge cannot tell which: sent back, a deleted grant came back. The control
		// plane decides what holds. An Edge reports a grant it minted itself until a whole set of the authority's holds
		// it, and a change it made to a grant the authority's last whole set holds — a single-use grant consumed here —
		// and nothing else: one the authority minted, sent, or no longer holds is not reported.
		switch {
		case theAuthorityHoldsThisVersion(gr):
			continue
		case grantsTheAuthorityHolds.InTheWholeSet(gr.GrantID):
			// held there as it stood before a change made here
		case mintedHereAndNotYetHeld(gr.GrantID):
			// minted here, and not yet held there
		default:
			continue
		}
		byTenant[gr.TenantID] = append(byTenant[gr.TenantID], gr)
	}
	forgetWhatTheStoreNoLongerHolds(present)
	if len(byTenant) == 0 {
		return
	}
	tenants := make([]string, 0, len(byTenant))
	for tenant := range byTenant {
		tenants = append(tenants, tenant)
	}
	sort.Strings(tenants)
	for _, tenant := range tenants {
		if g.reportOrganization(ctx, tenant, byTenant[tenant]) {
			theAuthorityAnswered(asked, byTenant[tenant]...)
		}
	}
}

// reportOrganization sends one organization's grants, and says whether the control plane took them all.
func (g *grantCPReporter) reportOrganization(ctx context.Context, tenant string, live []grantstore.Grant) bool {
	batches, err := grantReportBatches(live)
	if err != nil {
		if g.logf != nil {
			g.logf("grant_report_deferred: report cannot be encoded")
		}
		return false
	}
	for _, batch := range batches {
		reportURL := g.url
		if batch.protected {
			// A released CP can acknowledge but discard modern-only evidence.
			reportURL = strings.TrimSuffix(g.url, "/grant-report") + "/grant-report-v2"
		}
		target, err := machineDoorTarget(reportURL)
		if err != nil {
			if g.logf != nil {
				g.logf("grant_report_deferred tenant=%q: %v", tenant, err)
			}
			return false
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(batch.body))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := g.client.Do(req)
		if err != nil {
			if g.logf != nil {
				g.logf("grant_report_deferred tenant=%q grants=%d error=%q — the next reconcile retries", tenant, len(live), err.Error())
			}
			return false
		}
		// CP acknowledgements are small JSON documents. Drain bounded output so
		// the next batch can reuse the authenticated transport connection.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			if g.logf != nil {
				g.logf("grant_report_refused tenant=%q grants=%d status=%d — the next reconcile retries", tenant, len(live), resp.StatusCode)
			}
			return false
		}
	}
	return true
}

// grantsTheAuthorityHolds is, by grant, the version the control plane is known to hold: in its last whole set, or
// answered — by taking this Edge's report, minting the grant, or sending one device's grants — in this epoch
// (what_the_authority_holds.go).
var grantsTheAuthorityHolds = newAuthorityView()

func grantVersion(gr grantstore.Grant) [32]byte {
	raw, _ := json.Marshal(gr)
	return sha256.Sum256(raw)
}

// theAuthorityHoldsExactly records the control plane's whole set of grants: it holds these, as they are, and no others.
// A grant this Edge minted that the set holds is the authority's from then on, and is not reported again.
func theAuthorityHoldsExactly(grants []grantstore.Grant) {
	versions := make(map[string][32]byte, len(grants))
	for _, gr := range grants {
		versions[gr.GrantID] = grantVersion(gr)
	}
	grantsTheAuthorityHolds.HoldsExactly(versions)
	grantsMintedHere.Lock()
	defer grantsMintedHere.Unlock()
	for id := range versions {
		delete(grantsMintedHere.ids, id)
	}
}

// grantsMintedHere are the grants this process minted itself, without the authority, that no whole set of the
// authority's has held yet: the only grants an Edge reports.
//
// restart-durability: ephemeral — a grant minted here before a restart and not yet held by the authority is not reported
// after it: it stays usable on this Edge, and the user authenticates again where another Edge does not hold it. Losing
// it never gives anybody a grant; keeping a grant the authority no longer holds could.
// populated-by: side_effect — mintGrant's local mint (auth_grant_authority.go), emptied by the authority's whole set.
var grantsMintedHere = struct {
	sync.Mutex
	ids map[string]bool
}{ids: map[string]bool{}}

// mintedHere records a grant this process minted itself, to report until the authority holds it.
func mintedHere(g grantstore.Grant) {
	grantsMintedHere.Lock()
	defer grantsMintedHere.Unlock()
	grantsMintedHere.ids[g.GrantID] = true
}

func mintedHereAndNotYetHeld(id string) bool {
	grantsMintedHere.Lock()
	defer grantsMintedHere.Unlock()
	return grantsMintedHere.ids[id]
}

// theAuthorityAnswered records that the control plane answered for these grants, as they are, to a request made in
// epoch asked.
func theAuthorityAnswered(asked uint64, grants ...grantstore.Grant) {
	for _, gr := range grants {
		grantsTheAuthorityHolds.Answered(asked, gr.GrantID, grantVersion(gr))
	}
}

// theAuthorityHoldsThisVersion reports whether the control plane holds gr as it is here.
func theAuthorityHoldsThisVersion(gr grantstore.Grant) bool {
	return grantsTheAuthorityHolds.Holds(gr.GrantID, grantVersion(gr))
}

// forgetWhatTheStoreNoLongerHolds keeps the record to the grants the store holds.
func forgetWhatTheStoreNoLongerHolds(present map[string]bool) {
	grantsTheAuthorityHolds.Forget(present)
	grantsMintedHere.Lock()
	defer grantsMintedHere.Unlock()
	for id := range grantsMintedHere.ids {
		if !present[id] {
			delete(grantsMintedHere.ids, id)
		}
	}
}

// reconcile sends the live set now and then on every tick.
func (g *grantCPReporter) reconcile(ctx context.Context, every time.Duration) {
	if g == nil || every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		g.report(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// theGrantStore is this node's grant store, published for the two things that need it after start-up: the
// control plane's config-bundle publisher, and the Edge that applies that bundle. Same reason as
// theIdPRegistry beside it — the store is built long after the configuration that reaches those callers.
var theGrantStore atomic.Pointer[grantstore.Store]
