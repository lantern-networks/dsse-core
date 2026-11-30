package main

import (
	"fmt"
	"time"

	"github.com/lantern-networks/dsse-core/grantstore"
)

// config_bundle_grants.go — carrying the deployment's federated-auth grants back down to every Edge.
//
// The other half of grant_cp_report.go. A grant minted at one Edge is told to the control plane; this brings
// the authority's whole set to every node, so a flow held on a node that did not run the ceremony is released
// by a grant it can see, and a revocation authored on the authority reaches the nodes that would otherwise go
// on honouring it.
//
// ★★ APPLIED AS A UNION, NOT A REPLACEMENT. Revocation MARKS a grant rather than deleting it, so "the bundle
// does not carry this one" never means "withdrawn" — it means the authority has not heard yet, which is
// exactly the state of a grant minted here a moment ago. Replacing would delete the grant the ceremony just
// earned, before the report carrying it had been answered.
type grantBundle struct {
	// Local receipt of the actual signed snapshot, not the earlier reference.
	generation uint64
	// Grants is every organization's. An Edge carries every organization's flows.
	Grants          []grantstore.Grant `json:"grants"`
	ProtectedGrants []grantstore.Grant `json:"protected_grants,omitempty"`
	// Complete says the control plane could read its whole store. It is carried for the same reason as the
	// other sections, though a union already ignores an absence.
	Complete bool `json:"complete"`
}

// grantBundleSection builds what the control plane publishes, or nil when this node holds no store.
func grantBundleSection(store *grantstore.Store) *grantBundle {
	if store == nil {
		return nil
	}
	rows, err := store.ListAllChecked()
	ordinary, protected := grantstore.SplitTransport(rows)
	return &grantBundle{Grants: ordinary, ProtectedGrants: protected, Complete: err == nil}
}

// applyGrantBundleSection folds the authority's set into this Edge's. Returns what changed.
func applyGrantBundleSection(store *grantstore.Store, section *grantBundle, now time.Time) (added, updated int) {
	if store == nil || section == nil || !section.Complete {
		return 0, 0
	}
	a, u, _ := applyGrantBundleSectionChecked(store, section, now)
	return a, u
}

func applyGrantBundleSectionChecked(store *grantstore.Store, section *grantBundle, now time.Time) (int, int, error) {
	return applyGrantBundleEvidence(store, section, now, false)
}

// applyGrantBundleEvidence folds the control plane's whole set of grants — a configuration's — into this Edge's.
func applyGrantBundleEvidence(store *grantstore.Store, section *grantBundle, now time.Time, signatureVerified bool) (int, int, error) {
	return applyGrantEvidence(store, section, now, signatureVerified, true, 0)
}

// applyGrantPart folds a part of what the control plane holds — the grants of one device's refresh, asked for in epoch
// asked — into this Edge's grants.
func applyGrantPart(store *grantstore.Store, section *grantBundle, now time.Time, signatureVerified bool, asked uint64) (int, int, error) {
	return applyGrantEvidence(store, section, now, signatureVerified, false, asked)
}

// applyGrantEvidence folds what the control plane holds into this Edge's grants: its whole set (whole), or a part of
// it asked for in epoch asked.
func applyGrantEvidence(store *grantstore.Store, section *grantBundle, now time.Time, signatureVerified, whole bool, asked uint64) (int, int, error) {
	if section == nil {
		return 0, 0, nil
	}
	if store == nil || !section.Complete {
		return 0, 0, fmt.Errorf("access grant bundle is unavailable or incomplete")
	}
	rows := append(append([]grantstore.Grant(nil), section.Grants...), section.ProtectedGrants...)
	var added, updated int
	var err error
	if signatureVerified {
		added, updated, err = store.MergeAuthorityEvidence(rows, now)
	} else {
		added, updated, err = store.MergeChecked(rows, now)
	}
	if err == nil {
		// What the control plane gave is what it holds: not reported back to it (grant_cp_report.go). Its whole set is
		// all it holds — a control plane restored from an earlier state holds no grant it does not give — so the
		// record is that set, and a grant held here and missing there is reported again (seventeenth review of
		// 2026-11-20). A part is an answer, evidence for the epoch it was asked in and only until the next whole set:
		// one from a control plane that led before the last whole set is not recorded (eighteenth review;
		// what_the_authority_holds.go).
		if whole {
			theAuthorityHoldsExactly(rows)
		} else {
			theAuthorityAnswered(asked, rows...)
		}
	}
	return added, updated, err
}
