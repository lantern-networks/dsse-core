package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A node that pulls its configuration takes the device CA registry from the config bundle and keeps a cache file
// of it in its state directory. Started with -transport-tenant-ca-registry=postgres, it resolved that cache file
// for loading, but the config bundle apply and the device-identity install were handed the raw flag as a path:
// each apply wrote a file named "postgres" in the working directory, and the cache it reads at start-up was never
// written.
func TestANodeThatPullsItsConfigurationKeepsItsDeviceCACacheWhereItReadsIt(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	state := filepath.Join(dir, "state")
	for _, d := range []string{work, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy.json", map[string]any{"id": "pol-startup", "tenant_id": "startup-own", "name": "local startup check", "priority": 100, "status": "active", "conditions": map[string]any{"actor_type": "human"}, "action": map[string]any{"decision": "allow"}})
	write("bundle.json", map[string]any{"id": "pb-startup", "tenant_id": "startup-own", "version": "1", "policy_schema_version": "2026.05.22", "checksum": "sha256:mock-checksum", "signature": "mock-signature", "signing_key_id": "mock-local-signing-key", "target_scope": map[string]any{"target_type": "local_edge", "edge_region_id": "region-a", "edge_cluster_id": "local-edge-001"}, "policy_ids": []string{"pol-startup"}, "compiled_policy_ref": "policy.json", "bundle_type": "standard", "created_at": "2026-01-01T00:00:00Z", "expires_at": "2036-01-01T00:00:00Z", "status": "active"})

	// The control plane's config bundle carries one organization's device CA.
	section := deviceCABundleSection(registryWith(t, map[string][][]byte{"tenant_cache": {makeBundleTestCA(t, "org-cache")}}), nil)
	body, err := json.Marshal(map[string]any{"generation": 1, "device_cas": section})
	if err != nil {
		t.Fatal(err)
	}
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/config-bundle" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write(body)
	}))
	defer cp.Close()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	module, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-listen", addr, "-no-control-plane", "-lab-mode",
		"-policy", filepath.Join(dir, "policy.json"), "-bundle", filepath.Join(dir, "bundle.json"),
		"-schema-dir", filepath.Join(module, "schemas"), "-log-dir", filepath.Join(dir, "logs"),
		"-edge-region-id", "region-a", "-admin-token", "startup-test-token", "-admin-token-break-glass-armed",
		"-state-dir", state, "-config-source-url", cp.URL, "-config-source-poll", "200ms", "-allow-unsigned-config-bundle",
		"-transport-tenant-ca-registry", "postgres"}
	argsPath := filepath.Join(dir, "args.json")
	b, _ := json.Marshal(args)
	if err := os.WriteFile(argsPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	// The startup test's subprocess branch runs main with the arguments in the file.
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCertPinProductionStartupKeepsAuthoredIntent$")
	cmd.Env = append(os.Environ(), "DSSE_CERTPIN_STARTUP_ARGS="+argsPath)
	cmd.Dir = work
	logFile, err := os.Create(filepath.Join(dir, "process.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	stop := func() {
		_ = cmd.Process.Kill()
		<-exited
	}
	processLog := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "process.log"))
		return string(b)
	}

	cache := filepath.Join(state, "tenant_ca_registry.json")
	deadline := time.Now().Add(30 * time.Second)
	for {
		if b, err := os.ReadFile(cache); err == nil && strings.Contains(string(b), "tenant_cache") {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("the node stopped before writing its device CA cache: %v\n%s", err, processLog())
		default:
		}
		if time.Now().After(deadline) {
			stop()
			entries, _ := os.ReadDir(work)
			names := []string{}
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("the device CA cache %s was never written; working directory holds %v\n%s", cache, names, processLog())
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	if _, err := os.Stat(filepath.Join(work, "postgres")); err == nil {
		t.Fatal(`applying the config bundle wrote a file named "postgres" in the working directory`)
	}
}
