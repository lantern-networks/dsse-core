package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// restore_addresses.go — a deployment restored onto machines with other addresses.
//
// ★★ THE NAMES WERE NOT ALL OF IT (2026-12-23, a restore onto a new machine). The document said to point the
// deployment's names at the new machines. The plan and the settings made from it also hold each machine's address:
// the address its doors bind, and the ones the machines reach each other at. A new machine rarely has the address of
// the one that was lost, and Docker then refused to start the first service of the database — after the files were
// back, with a message about a port. `-restore-address OLD=NEW` changes the address in the plan and in every file
// made from it, and a restore onto a machine that does not have its address is refused before anything starts.

// repeatedFlag is a flag given once for each value.
type repeatedFlag []string

func (f *repeatedFlag) String() string     { return strings.Join(*f, ", ") }
func (f *repeatedFlag) Set(v string) error { *f = append(*f, v); return nil }

// movedAddress is one machine's address: what the backup says, and what it is now.
type movedAddress struct{ from, to string }

// parseMovedAddresses reads the -restore-address values. A bare address is allowed for a deployment of one machine
// with one address: from is empty, and is filled in from the plan (movesIn).
func parseMovedAddresses(values []string) ([]movedAddress, error) {
	var out []movedAddress
	for _, v := range values {
		from, to, both := strings.Cut(strings.TrimSpace(v), "=")
		if !both {
			from, to = "", from
		}
		move := movedAddress{}
		for _, part := range []struct {
			text string
			into *string
		}{{from, &move.from}, {to, &move.to}} {
			if !both && part.into == &move.from {
				continue
			}
			ip := net.ParseIP(strings.TrimSpace(part.text)).To4()
			if ip == nil || ip.IsUnspecified() {
				return nil, fmt.Errorf("-restore-address %q: write it as OLD=NEW, two IPv4 addresses", v)
			}
			if ip.IsLoopback() {
				return nil, fmt.Errorf("-restore-address %q: %s is this machine's own on every machine; give the address the others reach it at", v, ip)
			}
			*part.into = ip.String()
		}
		out = append(out, move)
	}
	return out, nil
}

// planAddresses is every address the plan gives its machines, sorted. A loopback is none: it is the same on every
// machine, and it is also what the settings bind a door to that only this machine may open. Replaced by another
// address, the database's and the log store's would have been opened to the network.
func planAddresses(p *Plan) []string {
	seen := map[string]bool{}
	for _, r := range p.Regions {
		for _, m := range r.Machines {
			for _, a := range append(append([]string(nil), m.Addresses...), m.ReachableAddress) {
				if ip := net.ParseIP(strings.TrimSpace(a)).To4(); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
					seen[ip.String()] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// movesIn is the moves as a map, checked against the plan: every old address is one of the plan's, and no two
// machines end up with the same one.
func movesIn(p *Plan, moves []movedAddress) (map[string]string, error) {
	have := planAddresses(p)
	known := map[string]bool{}
	for _, a := range have {
		known[a] = true
	}
	out := map[string]string{}
	for _, m := range moves {
		if m.from == "" {
			if len(have) != 1 {
				return nil, fmt.Errorf("-restore-address %s: this deployment has the addresses %s; say which one it "+
					"replaces, as OLD=NEW", m.to, strings.Join(have, ", "))
			}
			m.from = have[0]
		}
		if !known[m.from] {
			return nil, fmt.Errorf("-restore-address: %s is not an address of this deployment. It has %s", m.from, strings.Join(have, ", "))
		}
		if _, twice := out[m.from]; twice {
			return nil, fmt.Errorf("-restore-address names %s twice", m.from)
		}
		out[m.from] = m.to
	}
	taken := map[string]string{}
	for _, a := range have {
		now := a
		if to, moved := out[a]; moved {
			now = to
		}
		if other, dup := taken[now]; dup {
			return nil, fmt.Errorf("-restore-address: %s and %s would both be %s", other, a, now)
		}
		taken[now] = a
	}
	return out, nil
}

// certificatesNaming says which certificates of the deployment name a moved address itself, "" for none. They came
// back with the backup and name the old one: what is checked against them would not start, or would be refused.
func certificatesNaming(p *Plan, moves map[string]string) string {
	for _, r := range p.Regions {
		for _, m := range r.Machines {
			if name := m.reachableName(); moves[name] != "" {
				return fmt.Sprintf("the certificates of %s name its address %s, because the plan gives it no name (reachable)", m.Name, name)
			}
		}
	}
	for _, origin := range p.DeploymentCRLOrigins {
		if u, err := url.Parse(strings.TrimSpace(origin)); err == nil && moves[u.Hostname()] != "" {
			return fmt.Sprintf("the certificates of this deployment name %s as where their revocation lists are", origin)
		}
	}
	return ""
}

// replaceAddresses replaces each address where it stands as a whole one: 10.0.0.1 is not changed inside 10.0.0.10
// or 210.0.0.1. All at once, so two machines can exchange theirs.
func replaceAddresses(text string, moves map[string]string) string {
	part := func(c byte) bool { return c == '.' || (c >= '0' && c <= '9') }
	var out strings.Builder
	for i := 0; i < len(text); {
		if !part(text[i]) {
			out.WriteByte(text[i])
			i++
			continue
		}
		j := i
		for j < len(text) && part(text[j]) {
			j++
		}
		token := text[i:j]
		// A full stop after an address, as in a comment, is not part of it.
		bare := strings.TrimRight(token, ".")
		if to, ok := moves[bare]; ok {
			token = to + token[len(bare):]
		}
		out.WriteString(token)
		i = j
	}
	return out.String()
}

// filesHoldingAddresses is what -restore changes: the plan, and the settings made from it for this machine.
func filesHoldingAddresses(dir string) ([]string, error) {
	proxies, err := filepath.Glob(filepath.Join(dir, "haproxy*.cfg"))
	if err != nil {
		return nil, err
	}
	out := proxies
	for _, name := range []string{installPlanFile, "deployment.env", composeFileName(), composeOverrideFile} {
		out = append(out, filepath.Join(dir, name))
	}
	return out, nil
}

// moveRestoredAddresses writes the new addresses into the deployment's files, keeping each file's permissions.
func moveRestoredAddresses(dir string, moves map[string]string) error {
	files, err := filesHoldingAddresses(dir)
	if err != nil {
		return err
	}
	for _, path := range files {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		changed := replaceAddresses(string(raw), moves)
		if changed == string(raw) {
			continue
		}
		if err := durablefile.Write(path, []byte(changed), info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

// addressesMissingHere is the addresses the deployment's first machine binds that this machine does not have.
func addressesMissingHere(p *Plan, interfaces func() ([]net.Addr, error)) ([]string, error) {
	if interfaces == nil {
		return nil, nil
	}
	have, err := interfaces()
	if err != nil {
		return nil, fmt.Errorf("read this machine's addresses: %w", err)
	}
	here := map[string]bool{}
	for _, a := range have {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil {
			here[ip.String()] = true
		}
	}
	var missing []string
	for _, a := range p.foundingRegion().controlPlane().Addresses {
		ip := net.ParseIP(strings.TrimSpace(a))
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || here[ip.String()] {
			continue
		}
		missing = append(missing, ip.String())
	}
	return missing, nil
}

// placeRestoredAddresses applies -restore-address to the files a restore put back and refuses a machine the
// deployment's first machine's address is not on. A backup without a plan that reads has no addresses to ask about.
func placeRestoredAddresses(dir string, values []string, interfaces func() ([]net.Addr, error)) (map[string]string, error) {
	moves, err := parseMovedAddresses(values)
	if err != nil {
		return nil, err
	}
	planPath := filepath.Join(dir, installPlanFile)
	plan, err := LoadPlan(planPath)
	if err != nil {
		if len(moves) > 0 {
			return nil, fmt.Errorf("-restore-address: the addresses of this deployment's machines are not known (%w)", err)
		}
		return nil, nil // the rest of the restore goes without a plan as well
	}
	applied, err := movesIn(plan, moves)
	if err != nil {
		return nil, err
	}
	if named := certificatesNaming(plan, applied); named != "" {
		return nil, fmt.Errorf("-restore-address: %s. Restore on machines that have the addresses of the backup", named)
	}
	if len(applied) > 0 {
		if err := moveRestoredAddresses(dir, applied); err != nil {
			return nil, err
		}
		if plan, err = LoadPlan(planPath); err != nil {
			return nil, fmt.Errorf("the plan with the new addresses: %w", err)
		}
	}
	missing, err := addressesMissingHere(plan, interfaces)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("the deployment's first machine has the address %s, and this machine does not. Restore on "+
			"a machine that has it, or give the address this one has: -restore-address %s=<this machine's address>, "+
			"once for each machine whose address changed", strings.Join(missing, ", "), missing[0])
	}
	return applied, nil
}
