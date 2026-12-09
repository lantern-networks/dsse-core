package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func isComposeConfig(args []string) bool {
	joined := strings.Join(args, " ")
	return strings.HasPrefix(joined, "compose ") && strings.HasSuffix(joined, " config --format json")
}

// fakeService is one service as `docker compose config --format json` gives it, as far as the check reads.
type fakeService struct {
	Image       string            `json:"image"`
	Entrypoint  []string          `json:"entrypoint,omitempty"`
	Environment map[string]string `json:"environment,omitempty"`
	Volumes     []map[string]any  `json:"volumes,omitempty"`
	VolumesFrom []string          `json:"volumes_from,omitempty"`
	Tmpfs       any               `json:"tmpfs,omitempty"`
	Build       any               `json:"build,omitempty"`
	PullPolicy  string            `json:"pull_policy,omitempty"`
}

// withMount is the control plane with one more mount, as an override would add it.
func withMount(cp fakeService, kind, source, target string) fakeService {
	cp.Volumes = append(append([]map[string]any(nil), cp.Volumes...), map[string]any{"type": kind, "source": source, "target": target})
	return cp
}

// fakeControlPlane is the control plane as the generated compose starts it.
func fakeControlPlane(dir, image string) fakeService {
	return fakeService{
		Image:      image,
		Entrypoint: []string{"/deployment/start-control-plane.sh"},
		Environment: map[string]string{
			"DSSE_POSTGRES_DSN": "postgres://dsse:x@postgres:5432/dsse", "DSSE_EDGE_BINARY": "/usr/local/bin/dsse-edge",
		},
		Volumes: []map[string]any{{"type": "bind", "source": filepath.Join(dir, "start-control-plane.sh"),
			"target": "/deployment/start-control-plane.sh", "read_only": true}},
	}
}

func resolvedComposeJSON(services map[string]fakeService) string {
	raw, _ := json.Marshal(map[string]any{"name": "dsse", "services": services})
	return string(raw)
}

// fakeResolvedCompose is what compose says it starts in dir for the backup and restore tests: the control plane,
// with the image deployment.env names, and a Console that does not open the database.
func fakeResolvedCompose(dir string) string {
	env, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
	return resolvedComposeJSON(map[string]fakeService{
		"dsse-control-plane-a": fakeControlPlane(dir, env["DSSE_IMAGE"]),
		"dsse-console":         {Image: "dsse-console:test", Environment: map[string]string{"DSSE_ADMIN_API": "https://cp"}},
	})
}

func resolvedBy(config string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) { return []byte(config), nil }
}

// What is asked is what compose starts — overrides included — not what deployment.env says. An operator's
// docker-compose.override.yml that pins an earlier control plane, a binary changed by DSSE_BINARY, a service
// started another way or from another script: each is refused before a backup is taken or a restore starts.
func TestTheControlPlaneAskedIsTheOneComposeStarts(t *testing.T) {
	dir := t.TempDir()
	var asked []string
	capabilities := func(ctx context.Context, image, binary string, mayFetch bool) (string, error) {
		asked = append(asked, image+" "+binary)
		return fakeImageCapabilities(ctx, image, binary, mayFetch)
	}
	standard := fakeControlPlane(dir, "dsse:restore-aware")
	publisher := fakeControlPlane(dir, "dsse:restore-aware")
	publisher.Entrypoint = []string{"/deployment/start-archive-alert-publisher.sh"}
	publisher.Volumes = []map[string]any{{"type": "bind", "source": filepath.Join(dir, "start-archive-alert-publisher.sh"),
		"target": "/deployment/start-archive-alert-publisher.sh"}}

	if err := requireARestoreAwareControlPlane(context.Background(), dir, resolvedBy(resolvedComposeJSON(map[string]fakeService{
		"dsse-control-plane-a": standard, "dsse-archive-alert-publisher": publisher,
	})), capabilities); err != nil {
		t.Fatalf("the standard deployment was refused: %v", err)
	}
	if len(asked) != 1 || asked[0] != "dsse:restore-aware /usr/local/bin/dsse-edge" {
		t.Fatalf("asked %q; one image and binary is asked once", asked)
	}
	// Mounts beside the binary, not over it, are the deployment's own and change nothing it runs.
	beside := withMount(withMount(withMount(standard, "bind", dir, "/deployment"), "volume", "state", "/usr/local/binaries"),
		"bind", dir, "/usr/local/bin/dsse-edge-data")
	beside = withMount(beside, "bind", dir, "/usr/local/bin/dsse")
	beside.PullPolicy = "missing"
	beside.Tmpfs = []string{"/tmp", "/run:size=1m"}
	if err := requireARestoreAwareControlPlane(context.Background(), dir, resolvedBy(resolvedComposeJSON(map[string]fakeService{
		"dsse-control-plane-a": beside})), capabilities); err != nil {
		t.Fatalf("mounts beside the binary were refused: %v", err)
	}

	overridden := fakeControlPlane(dir, "dsse:0.5.0")
	changedBinary := fakeControlPlane(dir, "dsse:restore-aware")
	changedBinary.Environment["DSSE_EDGE_BINARY"] = "/usr/local/bin/dsse-edge-0.5.0"
	startedOtherwise := fakeControlPlane(dir, "dsse:restore-aware")
	startedOtherwise.Entrypoint = []string{"/usr/local/bin/dsse-edge", "-control-plane"}
	otherScript := fakeControlPlane(dir, "dsse:restore-aware")
	otherScript.Volumes = []map[string]any{{"type": "bind", "source": filepath.Join(t.TempDir(), "start-control-plane.sh"),
		"target": "/deployment/start-control-plane.sh"}}
	relative := fakeControlPlane(dir, "dsse:restore-aware")
	relative.Environment["DSSE_EDGE_BINARY"] = "dsse-edge"
	tmpfsOver := fakeControlPlane(dir, "dsse:restore-aware")
	tmpfsOver.Tmpfs = []string{"/usr/local/bin:size=1m"}
	tmpfsOne := fakeControlPlane(dir, "dsse:restore-aware")
	tmpfsOne.Tmpfs = "/usr/local"
	borrowed := fakeControlPlane(dir, "dsse:restore-aware")
	borrowed.VolumesFrom = []string{"service:old-control-plane"}
	built := fakeControlPlane(dir, "dsse:restore-aware")
	built.Build = map[string]any{"context": "."}
	pulled := fakeControlPlane(dir, "dsse:restore-aware")
	pulled.PullPolicy = "always"
	loadedOnly := fakeControlPlane(dir, "dsse:restore-aware")
	loadedOnly.PullPolicy = "never"
	old := filepath.Join(t.TempDir(), "dsse-edge-0.5.0")
	for name, tc := range map[string]struct {
		services map[string]fakeService
		says     string
	}{
		"an override pins an earlier control plane": {map[string]fakeService{"dsse-control-plane-a": overridden},
			"dsse-control-plane-a runs /usr/local/bin/dsse-edge from dsse:0.5.0, which does not close"},
		"the second control plane alone is earlier": {map[string]fakeService{"dsse-control-plane-a": standard,
			"dsse-control-plane-b": overridden},
			"dsse-control-plane-b runs /usr/local/bin/dsse-edge from dsse:0.5.0"},
		"the publisher alone is earlier": {map[string]fakeService{"dsse-control-plane-a": standard,
			"dsse-archive-alert-publisher": {Image: "dsse:0.5.0", Entrypoint: publisher.Entrypoint, Environment: publisher.Environment, Volumes: publisher.Volumes}},
			"dsse-archive-alert-publisher runs /usr/local/bin/dsse-edge from dsse:0.5.0"},
		"DSSE_BINARY names another binary": {map[string]fakeService{"dsse-control-plane-a": changedBinary},
			"runs /usr/local/bin/dsse-edge-0.5.0 from dsse:restore-aware, which does not close"},
		"started without the start script": {map[string]fakeService{"dsse-control-plane-a": startedOtherwise},
			"not with the deployment's own start script"},
		"the start script is another file": {map[string]fakeService{"dsse-control-plane-a": otherScript},
			"from somewhere other than this deployment's start-control-plane.sh"},
		"nothing opens the database": {map[string]fakeService{"dsse-console": {Image: "dsse-console:test"}},
			"no service compose starts here opens the deployment's database"},
		"an override mounts an earlier binary over it": {map[string]fakeService{"dsse-control-plane-a": withMount(standard,
			"bind", old, "/usr/local/bin/dsse-edge")}, "mounts /usr/local/bin/dsse-edge over /usr/local/bin/dsse-edge"},
		"an override mounts the directory it is in": {map[string]fakeService{"dsse-control-plane-a": withMount(standard,
			"bind", filepath.Dir(old), "/usr/local/bin/")}, "mounts /usr/local/bin/ over /usr/local/bin/dsse-edge"},
		"a volume over a directory above it": {map[string]fakeService{"dsse-control-plane-a": withMount(standard,
			"volume", "old-usr", "/usr")}, "mounts /usr over"},
		"a mount over the whole filesystem": {map[string]fakeService{"dsse-control-plane-a": withMount(standard,
			"bind", "/", "/")}, "mounts / over"},
		"the publisher alone has the binary mounted": {map[string]fakeService{"dsse-control-plane-a": standard,
			"dsse-archive-alert-publisher": withMount(publisher, "bind", old, "/usr/local/bin/dsse-edge")},
			"dsse-archive-alert-publisher mounts /usr/local/bin/dsse-edge over"},
		"a tmpfs over its directory":            {map[string]fakeService{"dsse-control-plane-a": tmpfsOver}, "a tmpfs at /usr/local/bin over"},
		"one tmpfs over a directory above":      {map[string]fakeService{"dsse-control-plane-a": tmpfsOne}, "a tmpfs at /usr/local over"},
		"mounts from another container":         {map[string]fakeService{"dsse-control-plane-a": borrowed}, "(volumes_from)"},
		"a binary its PATH resolves":            {map[string]fakeService{"dsse-control-plane-a": relative}, "which its own PATH resolves"},
		"an image compose builds as it starts":  {map[string]fakeService{"dsse-control-plane-a": built}, "built by compose"},
		"an image compose fetches as it starts": {map[string]fakeService{"dsse-control-plane-a": pulled}, "pull_policy always"},
	} {
		err := requireARestoreAwareControlPlane(context.Background(), dir, resolvedBy(resolvedComposeJSON(tc.services)), capabilities)
		if err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v, want it refused saying %q", name, err, tc.says)
		}
	}
	// A service compose is not to fetch for is asked without fetching; one whose image is not here is refused,
	// saying to load it. Every other is asked as compose starts it, fetching what is missing.
	var fetching []bool
	notHere := func(_ context.Context, image, binary string, mayFetch bool) (string, error) {
		fetching = append(fetching, mayFetch)
		if !mayFetch {
			return "", errImageNotHere
		}
		return fakeImageCapabilities(context.Background(), image, binary, mayFetch)
	}
	err := requireARestoreAwareControlPlane(context.Background(), dir, resolvedBy(resolvedComposeJSON(map[string]fakeService{
		"dsse-control-plane-a": loadedOnly})), notHere)
	if err == nil || !strings.Contains(err.Error(), "not to fetch it (pull_policy never): load the image here (docker load)") ||
		len(fetching) != 1 || fetching[0] {
		t.Errorf("a service not to fetch for, its image not here: %v (asked fetching %v)", err, fetching)
	}
	fetching = nil
	if err := requireARestoreAwareControlPlane(context.Background(), dir, resolvedBy(resolvedComposeJSON(map[string]fakeService{
		"dsse-control-plane-a": standard})), notHere); err != nil || len(fetching) != 1 || !fetching[0] {
		t.Errorf("a service compose fetches for: %v (asked fetching %v)", err, fetching)
	}
	if err := requireARestoreAwareControlPlane(context.Background(), dir, func(context.Context) ([]byte, error) {
		return nil, errors.New("services.dsse-control-plane-a.image: required variable DSSE_IMAGE is missing a value")
	}, capabilities); err == nil || !strings.Contains(err.Error(), "compose could not say what it starts here") {
		t.Errorf("a directory compose cannot resolve was not refused: %v", err)
	}
}

// And against compose itself, on the files the installer writes: the image an override names is the one read.
func TestComposeItselfSaysWhichControlPlaneStarts(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not on PATH — this asks compose itself and cannot run without it")
	}
	if out, err := exec.Command("docker", "compose", "version").CombinedOutput(); err != nil {
		t.Skipf("docker compose is not usable here (%v): %s", err, out)
	}
	dir := t.TempDir()
	if err := writeComposeFileFor(dir, foundingShape); err != nil {
		t.Fatal(err)
	}
	if err := writeEnvironment(dir, []string{"localhost"}, nil); err != nil {
		t.Fatal(err)
	}
	env, err := os.ReadFile(filepath.Join(dir, "deployment.env"))
	if err != nil {
		t.Fatal(err)
	}
	cohort := candidateDataLayer()
	extra := "\nDSSE_IMAGE=dsse:restore-aware\nDSSE_CONSOLE_IMAGE=dsse-console:test\n" +
		"DSSE_ETCD_IMAGE=" + cohort.EtcdImage + "\nDSSE_POSTGRES_IMAGE=" + cohort.PostgresImage +
		"\nDSSE_PSQL_IMAGE=" + cohort.PostgresToolsImage + "\nDSSE_HAPROXY_IMAGE=" + cohort.HAProxyImage + "\n"
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"), append(env, []byte(extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
	run := realBackupDeps().run
	resolve := func(ctx context.Context) ([]byte, error) {
		var out, errs bytes.Buffer
		if err := run(ctx, dir, &out, &errs, "compose", "-p", "dsse", "--env-file", "deployment.env", "config", "--format", "json"); err != nil {
			return nil, errors.New(err.Error() + ": " + errs.String())
		}
		return out.Bytes(), nil
	}
	config, err := resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	services, err := databaseServicesOf(dir, config)
	if err != nil {
		t.Fatalf("the generated deployment's own services were refused: %v", err)
	}
	found := false
	for _, s := range services {
		found = found || s.Name == "dsse-control-plane-a"
		if s.Image != "dsse:restore-aware" || s.Binary != "/usr/local/bin/dsse-edge" {
			t.Errorf("%s runs %s from %s", s.Name, s.Binary, s.Image)
		}
	}
	if !found {
		t.Fatalf("the control plane is not among %v", services)
	}
	if err := requireARestoreAwareControlPlane(context.Background(), dir, resolve, fakeImageCapabilities); err != nil {
		t.Fatalf("the generated deployment was refused: %v", err)
	}

	override := "services:\n  dsse-control-plane-a:\n    image: dsse:0.5.0\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.override.yml"), []byte(override), 0o600); err != nil {
		t.Fatal(err)
	}
	err = requireARestoreAwareControlPlane(context.Background(), dir, resolve, fakeImageCapabilities)
	if err == nil || !strings.Contains(err.Error(), "dsse-control-plane-a runs /usr/local/bin/dsse-edge from dsse:0.5.0") {
		t.Fatalf("an override that pins an earlier control plane was not refused: %v", err)
	}

	// A service the operator keeps from fetching: compose's own resolution says so, and the question will not fetch.
	override = "services:\n  dsse-control-plane-a:\n    pull_policy: never\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.override.yml"), []byte(override), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err = resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	services, err = databaseServicesOf(dir, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range services {
		if s.MayFetch != (s.Name != "dsse-control-plane-a") {
			t.Errorf("%s may fetch its image: %v", s.Name, s.MayFetch)
		}
	}

	// The image the deployment names, and an earlier binary mounted over the one in it.
	override = "services:\n  dsse-control-plane-a:\n    volumes:\n      - ./dsse-edge-0.5.0:/usr/local/bin/dsse-edge:ro\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.override.yml"), []byte(override), 0o600); err != nil {
		t.Fatal(err)
	}
	err = requireARestoreAwareControlPlane(context.Background(), dir, resolve, fakeImageCapabilities)
	if err == nil || !strings.Contains(err.Error(), "dsse-control-plane-a mounts /usr/local/bin/dsse-edge over /usr/local/bin/dsse-edge") {
		t.Fatalf("an override that mounts an earlier binary over the control plane's was not refused: %v", err)
	}
}

// The question is put to docker as compose would start the service: fetching a missing image only where compose
// would, never where the service is not to fetch (pull_policy never) — there the image must already be here.
func TestTheCapabilityQuestionFetchesOnlyWhereComposeWould(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "docker.log")
	script := "#!/bin/sh\necho \"$*\" >> \"$FAKE_DOCKER_LOG\"\n" +
		"if [ \"$1 $2\" = \"image inspect\" ]; then\n" +
		"  case \"$FAKE_IMAGE\" in here) echo sha256:abc; exit 0;; gone) echo \"Error response from daemon: No such image: $5\" >&2; exit 1;;" +
		" *) echo \"Cannot connect to the Docker daemon\" >&2; exit 1;; esac\nfi\n" +
		"echo closes-a-restored-database\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_DOCKER_LOG", log)
	asked := func(image string, mayFetch bool) ([]string, string, error) {
		_ = os.Remove(log)
		said, err := imageCapabilities(context.Background(), image, "/usr/local/bin/dsse-edge", mayFetch)
		raw, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(raw)), "\n"), said, err
	}

	t.Setenv("FAKE_IMAGE", "gone")
	calls, said, err := asked("dsse:0.5.1", true)
	if err != nil || len(calls) != 1 || calls[0] != "run --rm --network none --entrypoint /usr/local/bin/dsse-edge dsse:0.5.1 -capabilities" ||
		!saysLine(said, capabilityClosesARestoredDatabase) {
		t.Fatalf("a service compose fetches for: %q, %v", calls, err)
	}
	t.Setenv("FAKE_IMAGE", "here")
	calls, said, err = asked("dsse:0.5.1", false)
	if err != nil || len(calls) != 2 || !strings.HasPrefix(calls[0], "image inspect ") ||
		calls[1] != "run --rm --network none --pull=never --entrypoint /usr/local/bin/dsse-edge dsse:0.5.1 -capabilities" ||
		!saysLine(said, capabilityClosesARestoredDatabase) {
		t.Fatalf("a service not to fetch for, its image here: %q, %v", calls, err)
	}
	t.Setenv("FAKE_IMAGE", "gone")
	calls, _, err = asked("dsse:0.5.1", false)
	if !errors.Is(err, errImageNotHere) || len(calls) != 1 {
		t.Fatalf("a service not to fetch for, its image not here: %q, %v", calls, err)
	}
	t.Setenv("FAKE_IMAGE", "down")
	calls, _, err = asked("dsse:0.5.1", false)
	if err == nil || errors.Is(err, errImageNotHere) || !strings.Contains(err.Error(), "Cannot connect") || len(calls) != 1 {
		t.Fatalf("docker not answering is not an image that is not here: %q, %v", calls, err)
	}
}

// ★ AN IMAGE THAT COULD NOT BE STARTED IS NOT ONE THAT ANSWERED NO (2026-12-09 lab). The restore onto new machines
// was given the previous candidate's images; docker could not start the image the backup names (exit 125, its
// reason on stderr), and the restore said the control plane "does not close what a restore brings back", with an
// empty answer — sending the reader to the release, not to the machine.
func TestAnImageDockerCouldNotStartIsSaidSo(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"docker: Error response from daemon: pull access denied for dsse\" >&2\nexit 125\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, err := imageCapabilities(context.Background(), "dsse:0.5.1", "/usr/local/bin/dsse-edge", true)
	if !errors.Is(err, errImageCouldNotStart) || !strings.Contains(err.Error(), "pull access denied") {
		t.Fatalf("docker's refusal to start the image was not told apart, with its reason: %v", err)
	}
	dir := t.TempDir()
	rerr := requireARestoreAwareControlPlane(context.Background(), dir, resolvedBy(resolvedComposeJSON(map[string]fakeService{
		"dsse-control-plane-a": fakeControlPlane(dir, "dsse:0.5.1")})),
		func(context.Context, string, string, bool) (string, error) { return "", err })
	if rerr == nil || !strings.Contains(rerr.Error(), "could not start") || strings.Contains(rerr.Error(), "does not close") {
		t.Fatalf("the restore blamed the release for an image this machine could not start: %v", rerr)
	}
}
