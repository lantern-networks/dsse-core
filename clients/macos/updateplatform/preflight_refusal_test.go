package updateplatform

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

var refusalSince = time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)

func refusalJSON(version, code string, at time.Time) []byte {
	return []byte(fmt.Sprintf(`{"schema":%q,"agent_version":%q,"code":%q,"at":%q}`+"\n",
		PreflightRefusalSchema, version, code, at.UTC().Format(time.RFC3339)))
}

// A record excuses an attempt only when every part of it binds it to that attempt. Each case below changes one
// part of a record that otherwise matches.
func TestARefusalRecordMatchesOnlyTheAttemptItBelongsTo(t *testing.T) {
	const target = "0.5.2+20261210"
	good := refusalJSON(target, RefusalPendingSystemExtensions, refusalSince.Add(3*time.Second))
	if code, ok := matchPreflightRefusal(good, target, refusalSince); !ok || code != RefusalPendingSystemExtensions {
		t.Fatalf("a record of this attempt was not believed: %q %v", code, ok)
	}
	// The same second as the hand-over is this installer's: both sides write whole seconds.
	if _, ok := matchPreflightRefusal(refusalJSON(target, RefusalPFMainRuleset, refusalSince), target,
		refusalSince.Add(400*time.Millisecond)); !ok {
		t.Fatal("a record in the same second as the hand-over was refused")
	}
	// The same release under the other platform's build label is the same release (agentupdate.SameVersion).
	if _, ok := matchPreflightRefusal(refusalJSON("0.5.2+other", RefusalPFMainRuleset, refusalSince), target,
		refusalSince); !ok {
		t.Fatal("the same release with another build label was not matched")
	}
	for name, c := range map[string]struct {
		raw    []byte
		target string
		since  time.Time
	}{
		"older than the hand-over": {refusalJSON(target, RefusalPendingSystemExtensions, refusalSince.Add(-time.Second)), target, refusalSince},
		"another release":          {refusalJSON("0.5.3+20261210", RefusalPendingSystemExtensions, refusalSince), target, refusalSince},
		"an unknown condition":     {refusalJSON(target, "disk_full", refusalSince), target, refusalSince},
		"no condition":             {refusalJSON(target, "", refusalSince), target, refusalSince},
		"another schema": {[]byte(strings.Replace(string(good), PreflightRefusalSchema, "dsse_preflight_refusal.v2", 1)),
			target, refusalSince},
		"a time that is not one": {[]byte(strings.Replace(string(good), refusalSince.Add(3*time.Second).Format(time.RFC3339),
			"tomorrow", 1)), target, refusalSince},
		"no time at all":     {[]byte(`{"schema":"dsse_preflight_refusal.v1","agent_version":"0.5.2+20261210","code":"pf_main_ruleset"}`), target, refusalSince},
		"not JSON":           {[]byte("pending_system_extensions"), target, refusalSince},
		"no hand-over time":  {good, target, time.Time{}},
		"no release offered": {good, " ", refusalSince},
	} {
		if code, ok := matchPreflightRefusal(c.raw, c.target, c.since); ok {
			t.Errorf("%s: believed (%q)", name, code)
		}
	}
}

// The preinstall writes the record and the updater reads it, two programs in two languages; nothing but this test
// holds the path, the schema, the field names and the codes together.
func TestThePreinstallWritesTheRecordTheUpdaterReads(t *testing.T) {
	data, err := os.ReadFile("../../macos-network-extension/packaging/build_macos_ne_pkg.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	start := strings.Index(script, "cat > \"$scripts/preinstall\" <<'PRE'\n")
	end := strings.Index(script[start:], "\nPRE\n")
	if start < 0 || end < 0 {
		t.Fatal("the preinstall heredoc is not where it was")
	}
	pre := script[start : start+end]
	if want := `PREFLIGHT_REFUSAL="` + PreflightRefusalPath() + `"`; !strings.Contains(pre, want) {
		t.Fatalf("the preinstall does not write the record to %s, where the updater reads it", PreflightRefusalPath())
	}
	format := regexp.MustCompile(`printf '(\{"schema":[^']*\})\\n'`).FindStringSubmatch(pre)
	if format == nil {
		t.Fatal("the preinstall no longer prints the record")
	}
	var fields []string
	for _, m := range regexp.MustCompile(`"(\w+)":"([^"]*)"`).FindAllStringSubmatch(format[1], -1) {
		fields = append(fields, m[1])
		if m[1] == "schema" && m[2] != PreflightRefusalSchema {
			t.Fatalf("the preinstall writes schema %q, the updater reads %q", m[2], PreflightRefusalSchema)
		}
	}
	var tags []string
	rt := reflect.TypeOf(preflightRefusalRecord{})
	for i := 0; i < rt.NumField(); i++ {
		tags = append(tags, rt.Field(i).Tag.Get("json"))
	}
	if !reflect.DeepEqual(fields, tags) {
		t.Fatalf("the preinstall writes fields %v, the updater reads %v", fields, tags)
	}
	if !strings.Contains(pre, `date -u +%Y-%m-%dT%H:%M:%SZ`) {
		t.Fatal("the record's time is no longer UTC RFC 3339, which is what the updater parses")
	}
	calls := regexp.MustCompile(`dsse_record_preflight_refusal (\w+)`).FindAllStringSubmatch(pre, -1)
	var codes []string
	for _, c := range calls {
		codes = append(codes, c[1])
	}
	if want := []string{RefusalPendingSystemExtensions, RefusalPFMainRuleset}; !reflect.DeepEqual(codes, want) {
		t.Fatalf("the preinstall records %v, the updater believes %v", codes, want)
	}
}
