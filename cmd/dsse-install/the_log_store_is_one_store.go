package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// the_log_store_is_one_store.go — every machine that holds the deployment's state is a member of one log store.
//
// ★★★ WHAT WAS WRONG (0.4.3 acceptance, 2026-11-15). Each machine with a database ran its own ClickHouse, and
// the control plane that led wrote the records it received into its own. So the records were spread over every
// machine that had ever led: the Console showed the current leader's share (over 200 entrance records became 39
// when leadership moved from region-a to region-c), and retention and manual deletion — which only the leader
// runs — never reached the rest.
//
// ★ THE MEMBERS ARE THE CONSENSUS STORE'S MEMBERS. The Keeper built into each machine's ClickHouse coordinates
// one replicated table, and its members are exactly the machines etcd's members are on, so it loses a majority
// exactly when the database does. They present the consensus store's member certificates, which every such
// machine already holds — an upgrade does not have to issue anything, and the store's authority key never
// leaves the machine that issued it.
//
// ★ THE LIST IS FIXED AND COMPLETE ON EVERY MACHINE. etcd's joiners name the cluster as it will be when they
// join, and are added as learners first. Keeper has no learner to promote: growing it one voting member at a
// time leaves a cluster of two that a failed joiner takes down with no way to remove it. A complete list has no
// such stage. Until a majority runs, the control plane keeps records in a local table and moves them in once it
// does (hotstore.EnsureReplicated).

//go:embed clickhouse-entrypoint.sh
var clickhouseEntrypoint []byte

const clickhouseEntrypointFile = "clickhouse-entrypoint.sh"

// The ports a log store member listens on and publishes: the same number inside the container and on the
// machine, because a member's raft entry is both where it listens and where the others dial.
const (
	planLogStoreRaftPort    = 19234
	planLogStoreReplicaPort = 19010
)

type logStoreMember struct {
	Name string // the consensus store member name, also the replica name
	Host string // how the other members reach it
}

// logStoreMemberID is a member's Keeper id: from its name, so the order a plan lists machines in cannot move
// an id from one machine to another.
func logStoreMemberID(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(name))))
	id := int(h.Sum32() & 0x7fffffff)
	if id == 0 {
		id = 1
	}
	return id
}

// logStoreEnvironment is what one member's deployment.env says about the log store. local is the address this
// machine publishes the member ports on.
func logStoreEnvironment(members []logStoreMember, self, local string) (map[string]string, error) {
	if len(members) == 0 {
		return nil, fmt.Errorf("a log store needs at least one member")
	}
	ids := map[int]string{}
	var list []string
	var selfMember *logStoreMember
	for i, m := range members {
		name, host := strings.TrimSpace(m.Name), strings.TrimSpace(m.Host)
		if name == "" || host == "" || strings.ContainsAny(host, ",=<>&\"' ") {
			return nil, fmt.Errorf("log store member %q at %q cannot be named in the Keeper configuration", name, host)
		}
		id := logStoreMemberID(name)
		if other, dup := ids[id]; dup {
			return nil, fmt.Errorf("log store members %q and %q have the same Keeper id %d; rename one", other, name, id)
		}
		ids[id] = name
		list = append(list, fmt.Sprintf("%d=%s", id, host))
		if strings.EqualFold(name, strings.TrimSpace(self)) {
			selfMember = &members[i]
		}
	}
	if selfMember == nil {
		return nil, fmt.Errorf("this machine's store member %q is not a member of the log store", self)
	}
	sort.Strings(list)
	env := map[string]string{
		"DSSE_LOG_STORE_MEMBERS": strings.Join(list, ","),
		"DSSE_LOG_STORE_ID":      fmt.Sprint(logStoreMemberID(selfMember.Name)),
		"DSSE_LOG_STORE_REPLICA": strings.TrimSpace(selfMember.Name),
		"DSSE_LOG_STORE_HOST":    strings.TrimSpace(selfMember.Host),
	}
	if strings.TrimSpace(local) != "" {
		env["DSSE_LOG_STORE_RAFT_PUBLISH"] = fmt.Sprintf("%s:%d", local, planLogStoreRaftPort)
		env["DSSE_LOG_STORE_REPLICA_PUBLISH"] = fmt.Sprintf("%s:%d", local, planLogStoreReplicaPort)
	}
	return env, nil
}

// oneMachineLogStoreEnvironment is the log store of a deployment with one state-holding machine: one member,
// which nobody else dials, so it listens on loopback only.
func oneMachineLogStoreEnvironment(name string) map[string]string {
	env, _ := logStoreEnvironment([]logStoreMember{{Name: name, Host: "localhost"}}, name, "")
	return env
}

var logStoreEnvironmentKeys = []string{"DSSE_LOG_STORE_MEMBERS", "DSSE_LOG_STORE_ID", "DSSE_LOG_STORE_REPLICA",
	"DSSE_LOG_STORE_HOST", "DSSE_LOG_STORE_RAFT_PUBLISH", "DSSE_LOG_STORE_REPLICA_PUBLISH"}

func writeClickhouseEntrypoint(dir string, rewrite bool) error {
	path := filepath.Join(dir, clickhouseEntrypointFile)
	if !rewrite {
		if body, err := os.ReadFile(path); err == nil {
			if bytes.Equal(body, clickhouseEntrypoint) {
				return os.Chmod(path, 0o755)
			}
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.WriteFile(path, clickhouseEntrypoint, 0o755); err != nil {
		return err
	}
	return os.Chmod(path, 0o755)
}

// regionalIngestTargets is where this machine's Edges send the records that are only stored: the control planes
// of its own region, this machine's first, each by its per-node name at its machine's door on 443 — the door
// routes that name to that node whoever leads, and every server certificate carries *.admin.<host>. Empty for a
// region that runs no control plane: its Edges keep sending everything to the leader.
func (p *Plan) regionalIngestTargets(region PlanRegion, machine PlanMachine) string {
	var own, others []string
	for _, m := range region.Machines {
		if !m.Holds.has("control-plane") || m.reachableAt() == "" {
			continue
		}
		label := strings.ToLower(strings.TrimSpace(region.ID)) + "-control-plane-a"
		if declaredNodeMapProfile(p.Profile) {
			label = nodeAdminLabel(region.ID, m.Name, "control-plane-a")
		}
		target := "https://" + label + ".admin." + strings.TrimSpace(p.Deployment) + "@" + net.JoinHostPort(m.reachableAt(), "443")
		if strings.EqualFold(m.Name, machine.Name) {
			own = append(own, target)
		} else {
			others = append(others, target)
		}
	}
	sort.Strings(others)
	return strings.Join(append(own, others...), ",")
}
