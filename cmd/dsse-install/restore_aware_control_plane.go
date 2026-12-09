package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// capabilityClosesARestoredDatabase is what a control plane binary says (dsse-edge -capabilities) when it
// closes what a restored database brings back before it serves (after_a_restore.go in dsse-edge).
const capabilityClosesARestoredDatabase = "closes-a-restored-database"

// databaseStartScripts are the entrypoints of this deployment's own services that open its database, and the
// files in the deployment's directory they are. Each runs DSSE_EDGE_BINARY (launch.go).
var databaseStartScripts = map[string]string{
	"/deployment/start-control-plane.sh":           "start-control-plane.sh",
	"/deployment/start-archive-alert-publisher.sh": "start-archive-alert-publisher.sh",
}

// databaseService is a service compose starts that opens the deployment's database with the product's binary.
// MayFetch: compose may fetch its image when it is not on this machine (every pull policy kept but "never").
type databaseService struct {
	Name, Image, Binary string
	MayFetch            bool
}

// imageCapabilitiesFunc asks a binary in an image what it does (dsse-edge -capabilities), fetching the image only
// if mayFetch — as compose starts the service.
type imageCapabilitiesFunc func(ctx context.Context, image, binary string, mayFetch bool) (string, error)

// errImageNotHere: the image is not on this machine, and the service is not to fetch it.
var errImageNotHere = errors.New("the image is not on this machine")

// resolvedCompose is the part of `docker compose config --format json` this check reads.
type resolvedCompose struct {
	Services map[string]struct {
		Image       string             `json:"image"`
		Entrypoint  []string           `json:"entrypoint"`
		Environment map[string]*string `json:"environment"`
		Volumes     []struct {
			Type   string `json:"type"`
			Source string `json:"source"`
			Target string `json:"target"`
		} `json:"volumes"`
		VolumesFrom []string        `json:"volumes_from"`
		Tmpfs       json.RawMessage `json:"tmpfs"`
		Build       json.RawMessage `json:"build"`
		PullPolicy  string          `json:"pull_policy"`
	} `json:"services"`
}

// imageKeptAsItIs are the pull policies under which compose starts the image already here — the one this
// installer asks — rather than one it fetches or builds as it starts.
var imageKeptAsItIs = map[string]bool{"": true, "missing": true, "if_not_present": true, "never": true}

// covers says whether a mount at target replaces file, as the container sees it: the file itself, or a directory
// above it.
func covers(target, file string) bool {
	t := path.Clean("/" + strings.TrimSpace(target))
	return t == "/" || t == file || strings.HasPrefix(file, t+"/")
}

// tmpfsTargets reads compose's tmpfs entry, a list or one string, each "path[:options]".
func tmpfsTargets(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		var one string
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, err
		}
		list = []string{one}
	}
	for i, entry := range list {
		list[i], _, _ = strings.Cut(entry, ":")
	}
	return list, nil
}

// databaseServicesOf reads, from compose's own resolution of the deployment's directory, every service that
// opens the deployment's database (DSSE_POSTGRES_DSN): which image it runs, and which binary in it. What
// deployment.env says is not enough: compose also reads docker-compose.override.yml, which an operator may keep
// (operations.md), and an image or binary named there is what starts.
//
// Only a service started by the deployment's own script, from the deployment's own file, can be asked: the
// script runs DSSE_EDGE_BINARY and nothing else. One started another way is refused rather than guessed at.
func databaseServicesOf(dir string, config []byte) ([]databaseService, error) {
	var resolved resolvedCompose
	if err := json.Unmarshal(config, &resolved); err != nil {
		return nil, fmt.Errorf("compose's resolution of the deployment cannot be read: %v", err)
	}
	var out []databaseService
	for name, s := range resolved.Services {
		if dsn, ok := s.Environment["DSSE_POSTGRES_DSN"]; !ok || dsn == nil {
			continue
		}
		entrypoint := strings.Join(s.Entrypoint, " ")
		script, known := databaseStartScripts[entrypoint]
		if len(s.Entrypoint) != 1 || !known {
			return nil, fmt.Errorf("the service %s opens the deployment's database but starts with %q, not with "+
				"the deployment's own start script, so this installer cannot ask what it runs", name, entrypoint)
		}
		mounted := false
		for _, v := range s.Volumes {
			if v.Target == entrypoint {
				mounted = v.Type == "bind" && isTheDeploymentsFile(dir, v.Source, script)
			}
		}
		if !mounted {
			return nil, fmt.Errorf("the service %s starts %s from somewhere other than this deployment's %s, so this "+
				"installer cannot ask what it runs", name, entrypoint, script)
		}
		binary := ""
		if b := s.Environment["DSSE_EDGE_BINARY"]; b != nil {
			binary = strings.TrimSpace(*b)
		}
		if strings.TrimSpace(s.Image) == "" || binary == "" {
			return nil, fmt.Errorf("the service %s opens the deployment's database without naming its image and binary "+
				"(image %q, DSSE_EDGE_BINARY %q)", name, s.Image, binary)
		}
		// ★ THE IMAGE'S BINARY IS THE ONE ASKED, SO IT MUST BE THE ONE THAT RUNS (review 2026-12-03, third). The
		// question runs the binary inside the image, with none of the service's mounts; a mount over the binary or
		// a directory above it — kept in an override — would start another file at the same path. So would a
		// name the service's PATH resolves, an image compose builds or fetches as it starts, or mounts taken from
		// another container. Each is refused: what runs could not be asked.
		if !path.IsAbs(binary) {
			return nil, fmt.Errorf("the service %s names its binary as %q, which its own PATH resolves, so this installer "+
				"cannot ask what it runs: name it by its full path", name, binary)
		}
		binary = path.Clean(binary)
		for _, v := range s.Volumes {
			if covers(v.Target, binary) {
				return nil, fmt.Errorf("the service %s mounts %s over %s, the binary it runs, so what it runs is not the "+
					"image's and this installer cannot ask it", name, v.Target, binary)
			}
		}
		tmpfs, err := tmpfsTargets(s.Tmpfs)
		if err != nil {
			return nil, fmt.Errorf("the service %s has a tmpfs entry this installer cannot read: %v", name, err)
		}
		for _, target := range tmpfs {
			if covers(target, binary) {
				return nil, fmt.Errorf("the service %s mounts a tmpfs at %s over %s, the binary it runs", name, target, binary)
			}
		}
		if len(s.VolumesFrom) > 0 {
			return nil, fmt.Errorf("the service %s takes mounts from %s (volumes_from), so this installer cannot tell "+
				"whether what it runs is the image's", name, strings.Join(s.VolumesFrom, ", "))
		}
		if len(s.Build) > 0 && string(s.Build) != "null" {
			return nil, fmt.Errorf("the service %s is built by compose as it starts, so the image asked is not the "+
				"one that runs", name)
		}
		if !imageKeptAsItIs[strings.TrimSpace(s.PullPolicy)] {
			return nil, fmt.Errorf("the service %s fetches its image as it starts (pull_policy %s), so the image asked "+
				"may not be the one that runs", name, s.PullPolicy)
		}
		out = append(out, databaseService{Name: name, Image: strings.TrimSpace(s.Image), Binary: binary,
			MayFetch: strings.TrimSpace(s.PullPolicy) != "never"})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no service compose starts here opens the deployment's database")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// isTheDeploymentsFile says whether source, as compose resolved it, is name in the deployment's directory.
func isTheDeploymentsFile(dir, source, name string) bool {
	real := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return filepath.Clean(p)
	}
	return filepath.Base(source) == name && real(filepath.Dir(source)) == real(dir)
}

// requireARestoreAwareControlPlane asks every service compose starts here that opens the deployment's database —
// its own image, its own binary — whether it closes what a restore brings back. A control plane without that
// would serve, after a restore, the sessions and tokens revoked since the backup. resolve is compose's
// resolution of the directory, made the way the services are started.
func requireARestoreAwareControlPlane(ctx context.Context, dir string, resolve func(context.Context) ([]byte, error),
	capabilities imageCapabilitiesFunc) error {
	config, err := resolve(ctx)
	if err != nil {
		return fmt.Errorf("compose could not say what it starts here (%v)", err)
	}
	services, err := databaseServicesOf(dir, config)
	if err != nil {
		return err
	}
	asked := map[databaseService]bool{}
	for _, s := range services {
		key := databaseService{Image: s.Image, Binary: s.Binary, MayFetch: s.MayFetch}
		if asked[key] {
			continue
		}
		asked[key] = true
		said, err := capabilities(ctx, s.Image, s.Binary, s.MayFetch)
		if err == nil && saysLine(said, capabilityClosesARestoredDatabase) {
			continue
		}
		if errors.Is(err, errImageNotHere) {
			return fmt.Errorf("the service %s runs %s, which is not on this machine, and is not to fetch it "+
				"(pull_policy never): load the image here (docker load) and run this again", s.Name, s.Image)
		}
		// Docker could not start the image at all: nothing was asked, so nothing is known about the release. The
		// machine is what to look at (2026-12-09: the image the backup names had not been put on the new machine).
		if errors.Is(err, errImageCouldNotStart) {
			return fmt.Errorf("the service %s runs %s, and docker could not start it on this machine (%v): put the "+
				"image the backup names on this machine, or let it be fetched, and run this again", s.Name, s.Image, err)
		}
		return fmt.Errorf("the service %s runs %s from %s, which does not close what a restore brings back "+
			"(it said %q, %v)", s.Name, s.Binary, s.Image, lastLines(said, 3), err)
	}
	return nil
}

func saysLine(text, line string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

// imageCapabilities runs a binary of an image with -capabilities. It touches nothing.
//
// ★ AND FETCHES THE IMAGE ONLY WHERE COMPOSE WOULD (review 2026-12-04). docker run fetches an image that is not
// here by default; a service compose is not to fetch for (pull_policy never) waits for its image to be loaded,
// and the question must not fetch it first and let the restore go on with what it fetched. So for one: the image
// must already be here (docker image inspect), and the run is told never to fetch.
func imageCapabilities(ctx context.Context, image, binary string, mayFetch bool) (string, error) {
	args := []string{"run", "--rm", "--network", "none"}
	if !mayFetch {
		var errs bytes.Buffer
		inspect := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", image)
		inspect.Stderr = &errs
		if err := inspect.Run(); err != nil {
			if strings.Contains(strings.ToLower(errs.String()), "no such image") {
				return "", errImageNotHere
			}
			return "", fmt.Errorf("docker image inspect %s: %v: %s", image, err, lastLines(errs.String(), 1))
		}
		args = append(args, "--pull=never")
	}
	args = append(args, "--entrypoint", binary, image, "-capabilities")
	var errs bytes.Buffer
	run := exec.CommandContext(ctx, "docker", args...)
	run.Stderr = &errs
	out, err := run.Output()
	// 125 is docker's own failure, before the binary ran: no such image to fetch, no access to it, no daemon.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == dockerRunFailedItself {
		return string(out), fmt.Errorf("%w: %s", errImageCouldNotStart, lastLines(errs.String(), 1))
	}
	return string(out), err
}

// dockerRunFailedItself is the exit status of `docker run` when docker, not the command, failed.
const dockerRunFailedItself = 125

// errImageCouldNotStart is docker failing to start the image, before anything in it could answer.
var errImageCouldNotStart = errors.New("docker could not start the image")
