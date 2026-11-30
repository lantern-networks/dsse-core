package main

import (
	"errors"
	"log"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/certreload"
	"github.com/lantern-networks/dsse-core/certwatch"
)

// a_renewed_certificate_is_taken_up_while_running.go — the pair a node serves follows a renewal of the deployment's
// issued certificate while the node runs (B4, decided 2026-11-21).
//
// The renewal service writes a later certificate for the same key over the deployment's issued file. A node serves
// its own copy (a_served_certificate_is_kept_where_it_can_be_written.go), which it took at start; until now a newer
// issued pair reached it only when it next started, which for a node that runs longer than a certificate lives is
// after the end. The node watches the issued files it was configured with, and on a renewal takes it into its copy
// (keeping the copy in force in its history, as at start) and has its listeners read it — from the next connection
// on, with no restart and no connection cut.

// servedPairRenewalInterval is how often the issued files are looked at. A renewal is due months before the end.
const servedPairRenewalInterval = time.Minute

// errServedPairWaits answers the watcher for a renewal that is left waiting — an operator's replacement is served, or
// the issued pair cannot be served yet — so it is offered again at the next look.
var errServedPairWaits = errors.New("the deployment's newer pair waits")

// takeTheDeploymentsRenewal takes the deployment's issued pair into this node's copy where it is newer and the
// deployment's pair is in force, and has the listeners read it. The caller holds certRotationMu.
func takeTheDeploymentsRenewal(stateDir, issuedCert, issuedKey string, now time.Time) (servedPairOutcome, int, error) {
	_, _, outcome, err := keepTheServedPair(stateDir, issuedCert, issuedKey, now)
	if err != nil || outcome != servedTookIssued {
		return outcome, 0, err
	}
	n, err := certreload.ReloadAll()
	return outcome, n, err
}

// takeUpRenewedServedPairsWhileRunning watches each issued pair's certificate and takes a renewal up while running.
//
// ★ A RENEWAL LEFT WAITING IS OFFERED AGAIN AT EACH LOOK, ACROSS A RESTART TOO (0.5.0 candidate re-review). While an
// operator's replacement is served the renewal waits; it used to be counted as taken, so a rollback to the
// deployment's pair left the node serving the certificate from before the renewal. With a state directory, nothing
// counts as taken at the start (certwatch.WatchFromTheStart): the first look offers each pair, which answers at once
// when there is nothing to take.
func takeUpRenewedServedPairsWhileRunning(stateDir string, issued [][2]string, interval time.Duration, stop <-chan struct{}) {
	files := make([]string, 0, len(issued))
	for _, pair := range issued {
		files = append(files, pair[0])
	}
	keeping := strings.TrimSpace(stateDir) != ""
	waiting := map[string]servedPairOutcome{}
	reloadOwed := map[string]bool{} // taken into the copy, and a listener has not read it yet
	take := func(path string) error {
		certRotationMu.Lock()
		defer certRotationMu.Unlock()
		if !keeping {
			// No copy of its own: the node serves the issued files, which a renewal rewrote in place.
			n, err := certreload.ReloadAll()
			if err != nil {
				log.Printf("★ served certificate: the deployment's renewal of %s was taken, and %d listener(s) read it; "+
					"one could not (%v) — tried again at the next look", path, n, err)
				return err
			}
			log.Printf("served certificate: the deployment renewed %s, and %d listener(s) serve it from the next connection", path, n)
			return nil
		}
		for _, pair := range issued {
			if pair[0] != path {
				continue
			}
			outcome, n, err := takeTheDeploymentsRenewal(stateDir, pair[0], pair[1], time.Now().UTC())
			if err == nil && outcome == servedCopyInForce && reloadOwed[path] {
				// Taken at an earlier look, and a listener could not read it then: it is read again now.
				outcome = servedTookIssued
				n, err = certreload.ReloadAll()
			}
			if outcome == servedTookIssued {
				reloadOwed[path] = err != nil
			}
			if err != nil {
				if outcome == servedTookIssued {
					log.Printf("★ served certificate: the deployment's renewal of %s was taken, and %d listener(s) read it; "+
						"one could not (%v) — tried again at the next look", path, n, err)
				} else {
					log.Printf("★ served certificate: the deployment's renewal of %s could not be taken (%v) — tried again at the next look", path, err)
				}
				return err
			}
			switch outcome {
			case servedTookIssued:
				delete(waiting, path)
				log.Printf("served certificate: the deployment renewed %s, and %d listener(s) serve it from the next connection", path, n)
			case servedKeptReplacement, servedIssuedUnservable:
				if waiting[path] != outcome {
					waiting[path] = outcome
					logServedPairWaiting(deriveCertName(path), outcome)
				}
				return errServedPairWaits
			default:
				delete(waiting, path)
			}
		}
		return nil
	}
	if keeping {
		certwatch.WatchFromTheStart(certwatch.Leaves(files, stateDir), interval, stop, take)
		return
	}
	certwatch.Watch(certwatch.Leaves(files, stateDir), interval, stop, take)
}
