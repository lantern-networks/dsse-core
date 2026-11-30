package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// verify_the_log_store_is_one_store.go — every machine that holds the deployment's state holds every record.
//
// ★★★ WHAT IT CATCHES. Before the log store was one store, each machine kept the records that arrived while its
// control plane led, and every check above passed: the authority accepted records, the Edge delivered them,
// and the Console showed the leader's share. Nothing failed until leadership moved, and then the history the
// Console showed shrank (0.4.3 acceptance: over 200 entrance records became 39). So this reads the answer of
// the replicated table itself: whether this machine's store is the replicated one, whether a move from a local
// table is still running, and whether every member the deployment declares is an active replica.
// ★ IT WAITS FOR THE STORE TO SETTLE, BOUNDED (measured on a fresh three-region install). The machine started
// last keeps a local table until its control plane's next replication step, and the install order's closing
// check runs straight after it: one replica of three is a deployment seconds from settled, not a broken one. So
// a store that is still settling is asked again until logStoreSettleWait has passed; one that has not settled by
// then is reported exactly as it stands.
var (
	logStoreSettleWait = 3 * time.Minute
	logStoreSettlePoll = 10 * time.Second
)

func verifyLogStoreIsOneStore(client *http.Client, dir, cpAdmin, token string) []verifyResult {
	deadline := time.Now().Add(logStoreSettleWait)
	for {
		out := verifyLogStoreOnce(client, dir, cpAdmin, token)
		if len(out) != 1 || out[0].ok || out[0].skipped || !out[0].settling || time.Now().After(deadline) {
			for i := range out {
				out[i].settling = false
			}
			return out
		}
		time.Sleep(logStoreSettlePoll)
	}
}

func verifyLogStoreOnce(client *http.Client, dir, cpAdmin, token string) []verifyResult {
	const name = "every machine that holds the deployment's state holds every record"
	declared := 0
	if env, err := readEnvFile(filepath.Join(dir, "deployment.env")); err == nil {
		for _, m := range strings.Split(env["DSSE_LOG_STORE_MEMBERS"], ",") {
			if strings.TrimSpace(m) != "" {
				declared++
			}
		}
	}
	code, raw, err := get(client, cpAdmin+"/admin/hot-store/health", token)
	if err != nil || code != 200 {
		return []verifyResult{{name: name, note: fmt.Sprintf("%s/admin/hot-store/health -> %d %v", cpAdmin, code, err)}}
	}
	var health struct {
		Replication *struct {
			Mode      string `json:"mode"`
			Waiting   string `json:"waiting"`
			Moving    bool   `json:"moving"`
			LastError string `json:"last_error"`
			Replicas  []struct {
				Table          string `json:"table"`
				Replica        string `json:"replica"`
				ReadOnly       bool   `json:"read_only"`
				ActiveReplicas int    `json:"active_replicas"`
				TotalReplicas  int    `json:"total_replicas"`
				QueueSize      int    `json:"queue_size"`
			} `json:"replicas"`
		} `json:"replication"`
	}
	if err := json.Unmarshal(raw, &health); err != nil {
		return []verifyResult{{name: name, note: fmt.Sprintf("the hot-store health could not be read: %v", err)}}
	}
	r := health.Replication
	switch {
	case r == nil:
		if declared == 0 {
			return []verifyResult{{skipped: true, name: name,
				note: "this deployment declares no log store members and its control plane reports no replicated store"}}
		}
		return []verifyResult{{name: name, note: fmt.Sprintf("this deployment declares %d log store member(s), and "+
			"its control plane reports nothing about replication — it is running a release that keeps each "+
			"machine's records apart", declared)}}
	case r.LastError != "":
		return []verifyResult{{name: name, note: "the last replication step failed: " + r.LastError}}
	case r.Mode == "local" && r.Waiting == "keeper_not_configured" && declared == 0:
		return []verifyResult{{skipped: true, name: name,
			note: "this ClickHouse has no Keeper and the deployment declares no members: one machine's local store"}}
	case r.Mode != "replicated":
		return []verifyResult{{name: name, settling: true, note: fmt.Sprintf("the log store is %s, waiting for %s — records written "+
			"now are kept on this machine and move in when it is replicated", r.Mode, r.Waiting)}}
	case r.Moving:
		return []verifyResult{{name: name, settling: true, note: "records written before replication are still being copied into " +
			"the replicated store; the Console shows part of the history until that finishes"}}
	}
	var problems, seen []string
	for _, row := range r.Replicas {
		seen = append(seen, fmt.Sprintf("%s %d/%d", row.Table, row.ActiveReplicas, row.TotalReplicas))
		switch {
		case row.ReadOnly:
			problems = append(problems, row.Table+" is read-only here (its Keeper has no majority)")
		case row.ActiveReplicas < row.TotalReplicas:
			problems = append(problems, fmt.Sprintf("%s has %d of %d replicas active", row.Table, row.ActiveReplicas, row.TotalReplicas))
		case declared > 0 && row.TotalReplicas != declared:
			problems = append(problems, fmt.Sprintf("%s has %d replica(s), and the deployment declares %d member(s) — "+
				"a machine that holds state has not created its replica yet", row.Table, row.TotalReplicas, declared))
		}
	}
	if len(r.Replicas) == 0 {
		problems = append(problems, "the replicated store reports no replicas")
	}
	if len(problems) > 0 {
		return []verifyResult{{name: name, settling: true, note: strings.Join(problems, "; ")}}
	}
	return []verifyResult{{ok: true, name: name, note: "replicated on every member: " + strings.Join(seen, ", ")}}
}
