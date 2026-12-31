package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// verify_one_region_three_nodes_sync.go — on a deployment with three or more places holding its database, a write
// is not answered until another place has it.
//
// ★★★ QUORUM, NOT ONE NAMED STANDBY (2026-11-16, measured on three Regions). With the standby named
// (synchronous_mode=true), cutting the network to that one standby stopped every database write for 67 seconds:
// the primary waits for it until wal_sender_timeout (one minute) before Patroni names the other one. With
// synchronous_mode=quorum and synchronous_node_count=1, the primary waits for ANY one of its replicas, and the
// same cut stopped nothing. Each write costs the same one round trip either way. Strict mode keeps a write from
// being answered on a lone copy when no replica answers at all.
//
// It asks Patroni's live DCS configuration: the install-order command alone is not evidence that it took effect.
func verifyOneRegionThreeNodesSync(dir string, env map[string]string) verifyResult {
	const name = "each database write waits for a copy in another place (quorum)"
	address := strings.TrimSpace(env["DSSE_PG_A_API_PUBLISH"])
	if address == "" {
		return verifyResult{name: name, note: "this machine has no Patroni API address"}
	}
	// Over TLS, from an API that shows a certificate of the database CA (the_database_managers_api_asks_who.go).
	client, err := patroniAPIClient(dir, 4*time.Second)
	if err != nil {
		return verifyResult{name: name, note: err.Error()}
	}
	resp, err := client.Get(patroniAPIURL(address) + "/config")
	if err != nil {
		return verifyResult{name: name, note: fmt.Sprintf("could not read Patroni's live configuration: %v", err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return verifyResult{name: name, note: fmt.Sprintf("Patroni returned HTTP %d for its configuration", resp.StatusCode)}
	}
	var config struct {
		Mode      json.RawMessage `json:"synchronous_mode"`
		Strict    bool            `json:"synchronous_mode_strict"`
		NodeCount int             `json:"synchronous_node_count"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&config); err != nil {
		return verifyResult{name: name, note: fmt.Sprintf("could not read Patroni's live configuration: %v", err)}
	}
	mode := strings.Trim(strings.TrimSpace(string(config.Mode)), `"`)
	if mode == "" {
		mode = "off"
	}
	ok := mode == "quorum" && config.Strict && config.NodeCount == 1
	note := fmt.Sprintf("Patroni DCS reports synchronous_mode=%s, synchronous_mode_strict=%t, synchronous_node_count=%d", mode, config.Strict, config.NodeCount)
	switch {
	case ok:
		note += "; a write is answered once any one replica has it"
	case mode == "true":
		note += ". One named standby: losing it suddenly stops every write until the primary gives up on it (measured: 67 s). " +
			"Set synchronous_mode=quorum (dsse-install -upgrade does)"
	case mode == "off" || mode == "false":
		note += ". Asynchronous: a write answered just before the primary's place is lost may be missing from the replica promoted. " +
			"Set synchronous_mode=quorum (dsse-install -upgrade does)"
	}
	return verifyResult{ok: ok, name: name, note: note}
}

// databasePlaces is how many machines hold the deployment's database, read from the log store's members (the
// same machines), or 0 when this deployment does not say.
func databasePlaces(env map[string]string) int {
	n := 0
	for _, m := range strings.Split(env["DSSE_LOG_STORE_MEMBERS"], ",") {
		if strings.TrimSpace(m) != "" {
			n++
		}
	}
	return n
}

// databaseQuorumCommand sets the deployment's database to answer a write once any one replica has it, and how
// long a primary that has stopped renewing its claim keeps it. Run in a database member's container; idempotent.
//
// ★★ HOW LONG A LOST PRIMARY IS WAITED FOR (measured 2026-11-17 and 2026-11-18, three regions). The image's
// own values are ttl 30, loop_wait 10, retry_timeout 10: when the primary's machine lost power, nothing could
// be written for 38 to 39 seconds, of which 30 were the wait for its claim to lapse. With 20, 5 and 5 it was
// about 28. The price is on the other side: a primary that cannot reach the consensus store for five seconds
// stops accepting writes and another member is promoted, where before it had ten. Writes that were answered
// are held by a second member either way (the line above), so what a needless promotion costs is seconds of
// administration, not data. Patroni requires loop_wait + 2 x retry_timeout <= ttl.
//
// ★ 20 IS THE SHORTEST CLAIM PATRONI KEEPS. A smaller ttl is raised to 20 by the Patroni this deployment
// ships, without a word — so the number written here and in the documentation is the one in force, not the
// one that was wished for.
const databaseQuorumCommand = patronictl + " edit-config " + databaseScope + " " +
	"--set synchronous_mode=quorum --set synchronous_mode_strict=true --set synchronous_node_count=1 " +
	"--set ttl=20 --set loop_wait=5 --set retry_timeout=5 --force"

// databaseQuorumCommand is the command for the major this plan's deployment runs.
func (p *Plan) databaseQuorumCommand() string {
	if p.DataLayer != nil && p.DataLayer.PostgresMajor == previousDatabaseMajor {
		return strings.Replace(databaseQuorumCommand, databaseScope, previousDatabaseScope, 1)
	}
	return databaseQuorumCommand
}

// databasePlaceCount is how many machines of the plan hold a database member.
func (p *Plan) databasePlaceCount() int {
	if p.oneRegionThreeNodes() {
		n := 0
		for _, r := range p.Regions {
			for _, m := range r.Machines {
				if m.Holds.has("control-plane") {
					n++
				}
			}
		}
		return n
	}
	return len(p.stateBearingRegions())
}
