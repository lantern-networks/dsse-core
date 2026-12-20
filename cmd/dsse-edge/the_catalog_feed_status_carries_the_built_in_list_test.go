package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/catalogfeed"
	"github.com/lantern-networks/dsse-core/knownbypass"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/signedconfig"
)

// The Built-in Bypass List shows what each signed update changed from the version before it. The history holds only
// the updates, so the first one had nothing to be compared with: the feed status carries the list this release
// ships, beside the status fields it always had.
func TestTheCatalogFeedStatusCarriesTheBuiltInList(t *testing.T) {
	now := time.Now().UTC()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x24}, ed25519.SeedSize))
	key := "ed25519-public:fixture"
	feed := catalogfeed.NewStore(map[string]ed25519.PublicKey{key: priv.Public().(ed25519.PublicKey)})
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, CatalogFeed: feed})
	read := func() map[string]json.RawMessage {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/predefined-catalog/feed", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("feed status: %d %s", rec.Code, rec.Body.String())
		}
		out := map[string]json.RawMessage{}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	builtIn := func(body map[string]json.RawMessage) knownbypass.CatalogDocument {
		t.Helper()
		var doc knownbypass.CatalogDocument
		if err := json.Unmarshal(body["builtin"], &doc); err != nil {
			t.Fatalf("builtin: %v in %s", err, body["builtin"])
		}
		return doc
	}

	before := read()
	if got := builtIn(before); got.Version != knownbypass.CatalogVersion || len(got.Entries) != len(knownbypass.Catalog().Entries) {
		t.Fatalf("built-in list = v%d with %d entries, want v%d with %d", got.Version, len(got.Entries), knownbypass.CatalogVersion, len(knownbypass.Catalog().Entries))
	}
	if string(before["source"]) != `"builtin"` {
		t.Fatalf("source = %s, want the status fields where they were", before["source"])
	}

	payload, _ := json.Marshal(knownbypass.CatalogDocument{Version: knownbypass.CatalogVersion + 1, Entries: []knownbypass.Group{{ID: "service", Patterns: []string{"service.example"}, Risk: "low"}}})
	sum, _ := signedconfig.PayloadChecksum(payload)
	env, err := signedconfig.Sign(signedconfig.Envelope{Type: catalogfeed.FeedType, Version: "fixture", Payload: payload, Checksum: sum, SigningKeyID: key, Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	if _, err := feed.Apply(raw, now); err != nil {
		t.Fatal(err)
	}
	after := read()
	if string(after["source"]) != `"feed"` || len(after["history"]) == 0 || string(after["history"]) == "null" {
		t.Fatalf("status after an update: source %s, history %s", after["source"], after["history"])
	}
	if got := builtIn(after); got.Version != knownbypass.CatalogVersion || len(got.Entries) != len(knownbypass.Catalog().Entries) {
		t.Fatalf("with an update in use, the built-in list = v%d with %d entries; it is still the shipped one", got.Version, len(got.Entries))
	}
}
