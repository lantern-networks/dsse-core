package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// the_log_store_survives_going_back.go — going back to a release from before the replicated log store keeps
// this machine's log store a member of it.
//
// ★★★ WHY (review of 2026-11-16, reproduced on a real ClickHouse). An upgrade from 0.4.3 gives this machine's
// ClickHouse a Keeper, and its control plane then moves the local table into the deployment's replicated one.
// The way back the upgrade gave — copy the kept files over and start the services — started the earlier
// release's ClickHouse without its Keeper. The replicated tables came up read-only: the records already there
// could be read, and every new insert was refused (Code 667, NOT_INITIALIZED). The earlier release's own files
// cannot carry what that release never knew.
//
// ★ SO THE KEPT FILES CARRY IT. When the files an upgrade replaces have no log store Keeper and this release's
// do, the upgrade writes docker-compose.override.yml with the kept files: this release's settings for the log
// store server and its Keeper, nothing else, with this machine's own values written in, because the earlier
// deployment.env does not hold them. docker compose reads that file by its name, so going back is still one copy
// and one `up`. The earlier release's control plane writes the table it always wrote; that table is now
// replicated. The next -upgrade removes the file: this release's own compose file carries all of it.
//
// ★ AN OPERATOR'S OWN OVERRIDE IS NOT REPLACED. When the machine already has a docker-compose.override.yml of its
// own, the upgrade writes log-store.override.yml instead, and says to add its services to that file before
// going back.

const (
	composeOverrideFile  = "docker-compose.override.yml"
	logStoreGoBackFile   = "log-store.override.yml"
	logStoreGoBackMarker = "# dsse-install: this machine's log store, kept for going back"
)

// isLogStoreGoBackOverride reports whether body is an override this installer wrote for going back.
func isLogStoreGoBackOverride(body []byte) bool {
	return bytes.HasPrefix(body, []byte(logStoreGoBackMarker))
}

// logStoreGoBackOverride is the compose override that keeps the log store when the files of before (what an
// upgrade replaced) run again, or nil when before already ran the log store's Keeper or after does not.
// keptEnv is the deployment.env that goes with before; env is this release's.
func logStoreGoBackOverride(before, after []byte, keptEnv, env map[string]string, from, to string) ([]byte, error) {
	var b, a yaml.Node
	if err := yaml.Unmarshal(before, &b); err != nil {
		return nil, fmt.Errorf("read the kept compose file: %w", err)
	}
	if err := yaml.Unmarshal(after, &a); err != nil {
		return nil, fmt.Errorf("read this release's compose file: %w", err)
	}
	// ★ THE GENERATED FILE SHARES SETTINGS THROUGH ANCHORS (every service's `logging: *dsse-logging`), and an
	// override that copies a service copies the reference without the definition: docker compose refused the
	// whole file ("unknown anchor 'dsse-logging' referenced", found going back on the lab, 2026-11-16). So each
	// reference is replaced by what it refers to before anything is compared or copied.
	bRoot, aRoot := yamlWithoutAliases(yamlDocument(&b)), yamlWithoutAliases(yamlDocument(&a))
	bServices, aServices := yamlMapGet(bRoot, "services"), yamlMapGet(aRoot, "services")
	keeper := yamlMapGet(aServices, "dsse-log-keeper")
	if keeper == nil || yamlMapGet(bServices, "dsse-log-keeper") != nil {
		return nil, nil
	}
	server := yamlMapGet(bServices, "dsse-clickhouse")
	if server == nil {
		return nil, nil // this machine ran no log store before
	}
	services := &yaml.Node{Kind: yaml.MappingNode}
	if delta := yamlDelta(server, yamlMapGet(aServices, "dsse-clickhouse")); delta != nil {
		yamlMapSet(services, "dsse-clickhouse", delta)
	}
	yamlMapSet(services, "dsse-log-keeper", keeper)
	root := &yaml.Node{Kind: yaml.MappingNode}
	yamlMapSet(root, "services", services)
	if aVolumes := yamlMapGet(aRoot, "volumes"); aVolumes != nil {
		bVolumes := yamlMapGet(bRoot, "volumes")
		volumes := &yaml.Node{Kind: yaml.MappingNode}
		for i := 0; i+1 < len(aVolumes.Content); i += 2 {
			name := aVolumes.Content[i].Value
			if yamlMapGet(bVolumes, name) == nil && yamlMountsVolume(services, name) {
				volumes.Content = append(volumes.Content, aVolumes.Content[i], aVolumes.Content[i+1])
			}
		}
		if len(volumes.Content) > 0 {
			yamlMapSet(root, "volumes", volumes)
		}
	}
	writeInWhatTheKeptSettingsLack(root, keptEnv, env)
	withoutComments(root) // the template's notes are about the file they came from
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s (release %s, written by the upgrade to %s).\n", logStoreGoBackMarker, from, to)
	out.WriteString("# Release " + from + " ran this machine's log store without a Keeper. Since the upgrade it is a member of the\n" +
		"# deployment's replicated log store, and without these settings that release's log store would refuse every\n" +
		"# new record. docker compose reads this file by its name. The next dsse-install -upgrade removes it.\n")
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// keepTheLogStoreForGoingBack writes the go-back override into keepDir when the kept files need it, with this
// release's ClickHouse entrypoint beside it. It returns the name written, or "".
func keepTheLogStoreForGoingBack(dir, keepDir string, kept map[string][]byte, from, to string) (string, error) {
	after, err := os.ReadFile(filepath.Join(dir, composeFileName()))
	if err != nil {
		return "", err
	}
	keptEnv, err := readEnvFile(filepath.Join(keepDir, "deployment.env"))
	if err != nil {
		return "", err
	}
	env, err := readEnvFile(filepath.Join(dir, "deployment.env"))
	if err != nil {
		return "", err
	}
	body, err := logStoreGoBackOverride(kept[composeFileName()], after, keptEnv, env, from, to)
	if err != nil || body == nil {
		return "", err
	}
	name := composeOverrideFile
	if own, has := kept[composeOverrideFile]; has && !isLogStoreGoBackOverride(own) {
		name = logStoreGoBackFile
	}
	if err := os.WriteFile(filepath.Join(keepDir, name), body, 0o600); err != nil {
		return "", err
	}
	if _, has := kept[clickhouseEntrypointFile]; !has {
		if err := os.WriteFile(filepath.Join(keepDir, clickhouseEntrypointFile), clickhouseEntrypoint, 0o755); err != nil {
			return "", err
		}
	}
	return name, nil
}

// removeLogStoreGoBackOverride removes from dir what this installer wrote for going back, under either name: a
// machine that is upgraded again takes the log store from the release's own compose file. An operator's own
// override stays.
func removeLogStoreGoBackOverride(dir string) error {
	for _, name := range []string{composeOverrideFile, logStoreGoBackFile} {
		path := filepath.Join(dir, name)
		body, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if !isLogStoreGoBackOverride(body) {
			continue
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// goBackOverrideKeptIn names the log store override the kept files in keepDir carry for going back: the one
// docker compose reads by itself, the one beside an operator's own override, or "" for none.
func goBackOverrideKeptIn(keepDir string) string {
	for _, name := range []string{logStoreGoBackFile, composeOverrideFile} {
		if body, err := os.ReadFile(filepath.Join(keepDir, name)); err == nil && isLogStoreGoBackOverride(body) {
			return name
		}
	}
	return ""
}

// yamlWithoutAliases is a copy of n in which every alias is replaced by a copy of what it refers to, and no
// node declares an anchor.
func yamlWithoutAliases(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return yamlWithoutAliases(n.Alias)
	}
	c := *n
	c.Anchor, c.Alias = "", nil
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, x := range n.Content {
		c.Content[i] = yamlWithoutAliases(x)
	}
	return &c
}

func yamlDocument(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		return n.Content[0]
	}
	return n
}

func yamlMapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func yamlMapSet(m *yaml.Node, key string, value *yaml.Node) {
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

// yamlSame compares two nodes by what they say, not how they are written: ["a"] and a block list of "a" are the
// same list.
func yamlSame(x, y *yaml.Node) bool {
	if x == nil || y == nil {
		return x == y
	}
	if x.Kind != y.Kind {
		return false
	}
	if x.Kind == yaml.ScalarNode || x.Kind == yaml.AliasNode {
		return x.Value == y.Value
	}
	if len(x.Content) != len(y.Content) {
		return false
	}
	for i := range x.Content {
		if !yamlSame(x.Content[i], y.Content[i]) {
			return false
		}
	}
	return true
}

// yamlDelta is what after says that before does not, in the shape compose merges an override in: maps by key,
// lists by item; a command is replaced whole.
func yamlDelta(before, after *yaml.Node) *yaml.Node {
	if after == nil {
		return nil
	}
	if before == nil {
		return after
	}
	if after.Kind != yaml.MappingNode || before.Kind != yaml.MappingNode {
		if yamlSame(before, after) {
			return nil
		}
		return after
	}
	out := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(after.Content); i += 2 {
		key, av := after.Content[i], after.Content[i+1]
		bv := yamlMapGet(before, key.Value)
		var d *yaml.Node
		switch {
		case bv == nil:
			d = av
		case key.Value == "entrypoint" || key.Value == "command":
			if !yamlSame(av, bv) {
				d = av
			}
		case av.Kind == yaml.MappingNode && bv.Kind == yaml.MappingNode:
			d = yamlDelta(bv, av)
		case av.Kind == yaml.SequenceNode && bv.Kind == yaml.SequenceNode:
			added := &yaml.Node{Kind: yaml.SequenceNode}
			for _, item := range av.Content {
				found := false
				for _, had := range bv.Content {
					found = found || yamlSame(had, item)
				}
				if !found {
					added.Content = append(added.Content, item)
				}
			}
			if len(added.Content) > 0 {
				d = added
			}
		default:
			if !yamlSame(av, bv) {
				d = av
			}
		}
		if d != nil {
			out.Content = append(out.Content, key, d)
		}
	}
	if len(out.Content) == 0 {
		return nil
	}
	return out
}

// yamlMountsVolume reports whether a service in services mounts the named volume.
func yamlMountsVolume(services *yaml.Node, name string) bool {
	for i := 1; i < len(services.Content); i += 2 {
		for _, v := range yamlMapGet(services.Content[i], "volumes").Content {
			if v.Kind == yaml.ScalarNode && strings.HasPrefix(v.Value, name+":") {
				return true
			}
		}
	}
	return false
}

func withoutComments(n *yaml.Node) {
	if n == nil {
		return
	}
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	for _, c := range n.Content {
		withoutComments(c)
	}
}

var composeVariable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-?+][^}]*)?\}`)

// writeInWhatTheKeptSettingsLack replaces each ${VAR…} that the kept deployment.env does not set and this
// release's does with this release's value, escaped for compose. What neither sets keeps its default.
func writeInWhatTheKeptSettingsLack(n *yaml.Node, keptEnv, env map[string]string) {
	if n == nil {
		return
	}
	if n.Kind == yaml.ScalarNode {
		replaced := composeVariable.ReplaceAllStringFunc(n.Value, func(ref string) string {
			name := composeVariable.FindStringSubmatch(ref)[1]
			if _, kept := keptEnv[name]; kept {
				return ref
			}
			if v, ok := env[name]; ok && strings.TrimSpace(v) != "" {
				return strings.ReplaceAll(v, "$", "$$")
			}
			return ref
		})
		if replaced != n.Value {
			n.Value, n.Style = replaced, yaml.DoubleQuotedStyle
		}
		return
	}
	for _, c := range n.Content {
		writeInWhatTheKeptSettingsLack(c, keptEnv, env)
	}
}

// goBackCommand is the one command that returns dir to the files kept in keepDir and starts them. It reads the
// kept files, so every place that tells an operator how to go back — the upgrade's last lines, and the message
// of an upgrade that failed while replacing the services — names the same files (third review of 2026-11-16:
// the failure message still gave the command without the log store's file).
func goBackCommand(dir, keepDir, project string) string {
	first, then := goBackCommands(dir, keepDir, project)
	return first + " && " + then
}

// goesBackInTwoSteps says whether the database went to another major on a deployment of several machines.
// without a plan was carried to by another, so there are several.
func goesBackInTwoSteps(dir, keepDir string) bool {
	if !movedTheDatabase(dir, keepDir) {
		return false
	}
	machines := 0
	if plan, err := LoadPlan(filepath.Join(dir, installPlanFile)); err == nil {
		for _, r := range plan.Regions {
			machines += len(r.Machines)
		}
	}
	return machines != 1
}

func twoStepsBack(dir, keepDir, project string) string {
	first, then := goBackCommands(dir, keepDir, project)
	return fmt.Sprintf("Every upgraded machine goes back together, in two steps, and prints its own. First, on each of them; here:\n    %s\n"+
		"  Then, on each of them; here:\n    cd %s && %s", first, dir, then)
}

// goBackAfterAFailure is how the message of an upgrade that failed while replacing the services says it.
func goBackAfterAFailure(dir, keepDir, project string) string {
	if goesBackInTwoSteps(dir, keepDir) {
		return "do this. " + twoStepsBack(dir, keepDir, project)
	}
	return "run `" + goBackCommand(dir, keepDir, project) + "`"
}

// goBackCommands is the same in its two halves: when the database went to another major, every upgraded machine does
// the first before any does the second.
func goBackCommands(dir, keepDir, project string) (first, then string) {
	files := ""
	if goBackOverrideKeptIn(keepDir) == logStoreGoBackFile {
		files = fmt.Sprintf(" -f %s -f %s -f %s", composeFileName(), composeOverrideFile, logStoreGoBackFile)
	}
	compose := fmt.Sprintf("docker compose -p %s --env-file deployment.env%s up -d", project, files)
	// ★ GOING BACK REPLACES WHAT READS A FILE THAT IS PUT BACK, AS GOING FORWARD DOES. `up -d` replaces a
	// container when its image or its definition changed; a generated file it reads is neither. A door whose
	// configuration is the only thing that differs between the two releases would go on running this
	// release's after the previous one's file was copied back over it. The services are named from the files
	// that differ now, and only those the kept release defines too.
	recreate := ""
	if services := servicesInTheKeptRelease(servicesReadingRewrittenFiles(dir, keepDir), keepDir); len(services) > 0 {
		recreate = fmt.Sprintf(" && %s --force-recreate --no-deps %s", compose, strings.Join(services, " "))
	}
	first, then = fmt.Sprintf("cp -p %s/* %s/ && cd %s", keepDir, dir, dir), strings.TrimPrefix(recreate+" && "+compose, " && ")
	if movedTheDatabase(dir, keepDir) {
		start, open := goBackToPreviousDatabase(dir, strings.TrimSuffix(compose, " up -d"))
		first, then = first+" && "+start, open+" && "+then
	}
	return first, then
}

// servicesInTheKeptRelease keeps the services the kept release's compose file defines: naming one it does not
// would stop the command before anything was started.
func servicesInTheKeptRelease(services []string, keepDir string) []string {
	kept, err := os.ReadFile(filepath.Join(keepDir, composeFileName()))
	if err != nil {
		return nil
	}
	var out []string
	for _, service := range services {
		if strings.Contains("\n"+string(kept), "\n  "+service+":") {
			out = append(out, service)
		}
	}
	return out
}
