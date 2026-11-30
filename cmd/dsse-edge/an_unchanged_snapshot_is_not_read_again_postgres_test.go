package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/blobstore"
	migrationstore "github.com/lantern-networks/dsse-core/migrations"
)

func stateBlobTableForTest(t *testing.T, withNumber bool) *sql.DB {
	t.Helper()
	dsn := os.Getenv("DSSE_ROLLING_TEST_DSN")
	if dsn == "" {
		t.Skip("dedicated DSSE_ROLLING_TEST_DSN not set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	drop := func() {
		_, _ = db.Exec(`DROP TABLE IF EXISTS cp_state_blobs`)
		_, _ = db.Exec(`DROP FUNCTION IF EXISTS dsse_stamp_state_blob_revision()`)
		_, _ = db.Exec(`DROP SEQUENCE IF EXISTS dsse_state_blob_revision_seq`)
	}
	drop()
	t.Cleanup(func() { drop(); db.Close(); stateBlobRevisions.Store(false) })
	if _, err := db.Exec(`CREATE TABLE cp_state_blobs (store_key TEXT PRIMARY KEY,payload BYTEA NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	if withNumber {
		ddl, err := os.ReadFile("../../migrations/062_state_blob_revision.sql")
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range migrationstore.SplitSQLStatements(string(ddl)) {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("%v\n%s", err, statement)
			}
		}
	}
	noteStateBlobRevisions(context.Background(), db)
	if stateBlobRevisions.Load() != withNumber {
		t.Fatalf("the column was reported present=%v, want %v", stateBlobRevisions.Load(), withNumber)
	}
	return db
}

func catalogOn(t *testing.T, db *sql.DB) *assetcatalog.Store {
	t.Helper()
	s := assetcatalog.NewStore()
	if err := s.SetPersister(postgresBlobPersister{db: db, key: "asset_catalog"}); err != nil {
		t.Fatal(err)
	}
	return s
}

func destinationOn(t *testing.T, s *assetcatalog.Store, name, address string) {
	t.Helper()
	if _, err := s.UpsertEndpointContext(context.Background(), assetcatalog.Endpoint{TenantID: "tenant_x", Alias: name, Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: address}); err != nil {
		t.Fatal(err)
	}
}

func destinationNames(s *assetcatalog.Store) []string {
	var out []string
	for _, e := range s.ListEndpoints("tenant_x") {
		if !e.BuiltIn {
			out = append(out, e.Alias)
		}
	}
	return out
}

func TestTheDatabaseNumbersEveryWriteOfASnapshot(t *testing.T) {
	db := stateBlobTableForTest(t, true)
	p := postgresBlobPersister{db: db, key: "asset_catalog"}
	ctx := context.Background()
	if n, err := p.Revision(ctx); err != nil || n != 0 {
		t.Fatalf("an absent snapshot has number %d (%v), want 0", n, err)
	}
	first, err := p.UpdateRevisionContext(ctx, func(number int64, load func() ([]byte, error)) ([]byte, bool, error) {
		raw, lerr := load()
		if number != 0 || raw != nil || lerr != nil {
			t.Errorf("an absent snapshot was presented as number %d, %q, %v", number, raw, lerr)
		}
		return []byte(`{"v":1}`), true, nil
	})
	if err != nil || first == 0 {
		t.Fatalf("first write: number %d, %v", first, err)
	}
	if n, _ := p.Revision(ctx); n != first {
		t.Fatalf("the number read back is %d, the write returned %d", n, first)
	}
	// A write that stores nothing leaves the number where it was.
	same, err := p.UpdateRevisionContext(ctx, func(number int64, _ func() ([]byte, error)) ([]byte, bool, error) {
		if number != first {
			t.Errorf("the locked row carries %d, want %d", number, first)
		}
		return nil, false, nil
	})
	if err != nil || same != first {
		t.Fatalf("a write that stored nothing returned %d, %v; want %d", same, err, first)
	}
	// A release that does not know the column writes the row, and the number moves.
	if _, err := db.Exec(`UPDATE cp_state_blobs SET payload=$2,updated_at=now() WHERE store_key=$1`, "asset_catalog", []byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	raw, after, err := p.LoadWithRevision(ctx)
	if err != nil || after == first || string(raw) != `{"v":2}` {
		t.Fatalf("after a write that does not know the column: number %d (was %d), %q, %v", after, first, raw, err)
	}
	// Deleted and written again, it is never given a number it had before.
	if _, err := db.Exec(`DELETE FROM cp_state_blobs WHERE store_key=$1`, "asset_catalog"); err != nil {
		t.Fatal(err)
	}
	if err := p.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	if n, _ := p.Revision(ctx); n == after || n == first || n == 0 {
		t.Fatalf("a snapshot deleted and written again carries %d, a number it had before or none", n)
	}
	// A refusal by the caller stores nothing.
	refused := errors.New("refused")
	if _, err := p.UpdateRevisionContext(ctx, func(int64, func() ([]byte, error)) ([]byte, bool, error) { return nil, false, refused }); !errors.Is(err, refused) {
		t.Fatalf("a refusal came back as %v", err)
	}
}

func TestTwoControlPlanesOnOneDatabaseNeitherFetchWhatIsUnchangedNorLoseAWrite(t *testing.T) {
	db := stateBlobTableForTest(t, true)
	one, two := catalogOn(t, db), catalogOn(t, db)
	destinationOn(t, one, "from-one", "10.0.0.1")
	destinationOn(t, two, "from-two", "10.0.0.2")
	destinationOn(t, one, "from-one-again", "10.0.0.3")
	for _, s := range []*assetcatalog.Store{one, two, catalogOn(t, db)} {
		if err := s.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if got := destinationNames(s); len(got) != 3 {
			t.Fatalf("a control plane holds %v, want the three written", got)
		}
	}
	// With the row made unreadable, a refresh that fetched would fail. An unchanged one does not fetch. The
	// trigger is held off for this one statement so that the damage is not itself a numbered write.
	var number int64
	if err := db.QueryRow(`SELECT blob_revision FROM cp_state_blobs WHERE store_key='asset_catalog'`).Scan(&number); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE cp_state_blobs DISABLE TRIGGER dsse_state_blob_revision_stamp`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE cp_state_blobs SET payload='not a catalog' WHERE store_key='asset_catalog'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE cp_state_blobs ENABLE TRIGGER dsse_state_blob_revision_stamp`); err != nil {
		t.Fatal(err)
	}
	if err := two.RefreshShared(); err != nil {
		t.Fatalf("a control plane fetched a snapshot whose number had not changed: %v", err)
	}
}

func TestWithoutTheColumnAControlPlaneWorksAsItAlwaysDid(t *testing.T) {
	db := stateBlobTableForTest(t, false)
	p := postgresBlobPersister{db: db, key: "asset_catalog"}
	if _, err := p.Revision(context.Background()); !errors.Is(err, blobstore.ErrRevisionUnavailable) {
		t.Fatalf("a table without the column answered %v", err)
	}
	one, two := catalogOn(t, db), catalogOn(t, db)
	destinationOn(t, one, "a", "10.0.0.1")
	destinationOn(t, two, "b", "10.0.0.2")
	if err := one.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := destinationNames(one); len(got) != 2 {
		t.Fatalf("holds %v, want both", got)
	}
}
