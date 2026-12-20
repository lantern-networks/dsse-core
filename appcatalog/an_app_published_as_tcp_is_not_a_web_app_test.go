package appcatalog

import (
	"context"
	"testing"
	"time"
)

// An app published as TCP on a port with no well-known family was given the family "https", and its connection
// test then tried TLS and HTTP on it. A web app, and an app published with no type, keep "https".
func TestAnAppPublishedAsTCPIsNotGivenTheWebFamily(t *testing.T) {
	store := NewStore()
	ctx := context.Background()
	now := time.Now()
	cases := []struct {
		id, publishProtocol string
		port                int
		want                string
	}{
		{"postgres", "tcp", 5432, "tcp"},
		{"tcp-on-443", "tcp", 443, "tcp"},
		{"ssh", "tcp", 22, "ssh"},
		{"wiki", "web", 443, "https"},
		{"wiki-on-8080", "web", 8080, "https"},
		{"untyped", "", 5432, "https"},
	}
	for _, c := range cases {
		got, err := store.Upsert(ctx, Entry{ApplicationID: c.id, ApplicationType: "private_app", Destination: "app.internal",
			DestinationPort: c.port, PublishProtocol: c.publishProtocol, Published: true, Status: "active"}, "t1", now)
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if got.ServiceFamily != c.want {
			t.Errorf("%s (publish_protocol %q, port %d): service_family = %q, want %q", c.id, c.publishProtocol, c.port, got.ServiceFamily, c.want)
		}
	}
	// A family the administrator gave is kept as given.
	given, err := store.Upsert(ctx, Entry{ApplicationID: "db", ApplicationType: "private_app", ServiceFamily: "database", Destination: "db.internal",
		DestinationPort: 5432, PublishProtocol: "tcp", Published: true, Status: "active"}, "t1", now)
	if err != nil {
		t.Fatal(err)
	}
	if given.ServiceFamily != "database" {
		t.Errorf("a given family was replaced: %q", given.ServiceFamily)
	}
}
