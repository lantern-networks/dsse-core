package main

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

// 2026-12-08 lab, three Regions: a Windows agent package of about 40 MB was published through the Console twice,
// and both times its save on the deployment's shelf was cut off six seconds after the bytes were stored — one
// record's budget and the driver's grace. The control plane gave up its lead each time and the release stayed
// "waiting for the package". A package of the same size had been saved in three seconds that morning.
//
// Here the shelf is made slower than one record's budget on purpose: the save must still finish, the bytes must
// be the ones sent, and the control plane must still lead.
//
// Set DSSE_TEST_POSTGRES_DSN to a database this test may take advisory locks in.
func TestAPackageSlowerThanOneRecordIsShelvedInPostgresAndLeadershipStays(t *testing.T) {
	dsn := os.Getenv("DSSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DSSE_TEST_POSTGRES_DSN not set")
	}
	e, err := newCPLeaderElector(dsn)
	if err != nil {
		t.Fatal(err)
	}
	saved := cpLeaderElectorInstance
	cpLeaderElectorInstance = e
	t.Cleanup(func() { e.release(); cpLeaderElectorInstance = saved })

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	const key = "agent_update_artifact|test|windows|amd64|slow-shelf"
	var existed bool
	if err := db.QueryRow(`SELECT to_regclass('cp_state_blobs') IS NOT NULL`).Scan(&existed); err != nil {
		t.Fatal(err)
	}
	if !existed {
		if _, err := db.Exec(`CREATE TABLE cp_state_blobs (store_key TEXT PRIMARY KEY, payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
			t.Fatal(err)
		}
	}
	// Slower than one record's budget (cpStateBlobDBTimeout, 5 s), for this key only.
	for _, statement := range []string{
		`CREATE OR REPLACE FUNCTION dsse_test_slow_package_shelf() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN IF NEW.store_key = '` + key + `' THEN PERFORM pg_sleep(5.5); END IF; RETURN NEW; END $$`,
		`DROP TRIGGER IF EXISTS dsse_test_slow_package_shelf ON cp_state_blobs`,
		`CREATE TRIGGER dsse_test_slow_package_shelf BEFORE INSERT OR UPDATE ON cp_state_blobs
		 FOR EACH ROW EXECUTE FUNCTION dsse_test_slow_package_shelf()`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%v\n%s", err, statement)
		}
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP TRIGGER IF EXISTS dsse_test_slow_package_shelf ON cp_state_blobs`)
		_, _ = db.Exec(`DROP FUNCTION IF EXISTS dsse_test_slow_package_shelf()`)
		_, _ = db.Exec(`DELETE FROM cp_state_blobs WHERE store_key = $1`, key)
		if !existed {
			_, _ = db.Exec(`DROP TABLE IF EXISTS cp_state_blobs`)
		}
	})

	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership of an uncontended lock")
	}
	pkg := bytes.Repeat([]byte("MSI-"), 256*1024) // 1 MiB; the slowness is the shelf's, not the size's
	if err := (postgresBlobPersister{db: db, key: key}).saveArtifactContext(
		captureCPWriteLease(context.Background()), pkg); err != nil {
		t.Fatalf("a package whose save took longer than one record's budget was not shelved: %v", err)
	}
	var got []byte
	if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key = $1`, key).Scan(&got); err != nil {
		t.Fatalf("the shelved package could not be read back: %v", err)
	}
	if !bytes.Equal(got, pkg) {
		t.Fatalf("the shelf holds %d bytes, not the %d that were sent", len(got), len(pkg))
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("saving a package cost this control plane its leadership")
	}
}

// postgresShelfForTest is a leading control plane on DSSE_TEST_POSTGRES_DSN with cp_state_blobs, and a trigger
// body run BEFORE INSERT OR UPDATE on it (fourteenth review, R14-8).
func postgresShelfForTest(t *testing.T, triggerBody string) (*sql.DB, *cpLeaderElector) {
	t.Helper()
	dsn := os.Getenv("DSSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DSSE_TEST_POSTGRES_DSN not set")
	}
	e, err := newCPLeaderElector(dsn)
	if err != nil {
		t.Fatal(err)
	}
	saved := cpLeaderElectorInstance
	cpLeaderElectorInstance = e
	t.Cleanup(func() { e.release(); cpLeaderElectorInstance = saved })
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS cp_state_blobs (store_key TEXT PRIMARY KEY, payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE OR REPLACE FUNCTION dsse_test_r14_8_shelf() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` +
			triggerBody + ` RETURN NEW; END $$`,
		`DROP TRIGGER IF EXISTS dsse_test_r14_8_shelf ON cp_state_blobs`,
		`CREATE TRIGGER dsse_test_r14_8_shelf BEFORE INSERT OR UPDATE ON cp_state_blobs
		 FOR EACH ROW EXECUTE FUNCTION dsse_test_r14_8_shelf()`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%v\n%s", err, statement)
		}
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP TRIGGER IF EXISTS dsse_test_r14_8_shelf ON cp_state_blobs`)
		_, _ = db.Exec(`DROP FUNCTION IF EXISTS dsse_test_r14_8_shelf()`)
		_, _ = db.Exec(`DELETE FROM cp_state_blobs WHERE left(store_key, 27) = 'agent_update_artifact|r14-8' OR store_key = 'r14-8-other'`)
	})
	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership of an uncontended lock")
	}
	return db, e
}

// ★★ A PACKAGE ON ITS WAY DOES NOT HOLD THE LEADER'S WRITES (fourteenth review, R14-8). Every control-plane write
// goes through the leader's one session, and a writer waits for it at most cpStateBlobDBTimeout. While a package's
// bytes were arriving on that session an administrator's revocation in those seconds was answered 503. Here the
// bytes take longer than that wait to arrive, and another write made meanwhile must be saved.
func TestAnotherWriteIsNotHeldWhileAPackageArrives(t *testing.T) {
	const key = "agent_update_artifact|r14-8|windows|amd64|slow-arrival"
	db, e := postgresShelfForTest(t, `IF strpos(NEW.store_key, '`+artifactStagedKeyInfix+`') > 0
		AND left(NEW.store_key, 27) = 'agent_update_artifact|r14-8' THEN PERFORM pg_sleep(6.5); END IF;`)
	pkg := bytes.Repeat([]byte("MSI-"), 256*1024)
	saved := make(chan error, 1)
	go func() {
		saved <- (postgresBlobPersister{db: db, key: key}).saveArtifactContext(captureCPWriteLease(context.Background()), pkg)
	}()
	time.Sleep(500 * time.Millisecond)
	started := time.Now()
	if err := (postgresBlobPersister{db: db, key: "r14-8-other"}).UpdateContext(captureCPWriteLease(context.Background()),
		func([]byte) ([]byte, error) { return []byte(`{"revoked":["laptop-1"]}`), nil }); err != nil {
		t.Fatalf("a write made while a package was arriving was refused after %s: %v", time.Since(started).Round(time.Millisecond), err)
	}
	if err := <-saved; err != nil {
		t.Fatalf("the package was not published: %v", err)
	}
	var got []byte
	if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key = $1`, key).Scan(&got); err != nil || !bytes.Equal(got, pkg) {
		t.Fatalf("the release does not hold the bytes sent (%d bytes, %v)", len(got), err)
	}
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM cp_state_blobs WHERE strpos(store_key, $1) > 0 AND left(store_key, 27) = 'agent_update_artifact|r14-8'`,
		artifactStagedKeyInfix).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d staged copies were left on the shelf (%v)", left, err)
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("publishing a package cost this control plane its leadership")
	}
}

// The staged copy is published only if it is the bytes that were sent: the digest is checked by the statement
// that publishes it.
func TestAStagedCopyThatIsNotTheBytesSentIsNotPublished(t *testing.T) {
	const key = "agent_update_artifact|r14-8|windows|amd64|altered"
	db, _ := postgresShelfForTest(t, `IF strpos(NEW.store_key, '`+artifactStagedKeyInfix+`') > 0
		AND left(NEW.store_key, 27) = 'agent_update_artifact|r14-8' THEN NEW.payload := '\x00'::bytea; END IF;`)
	err := (postgresBlobPersister{db: db, key: key}).saveArtifactContext(captureCPWriteLease(context.Background()),
		bytes.Repeat([]byte("MSI-"), 1024))
	if err == nil {
		t.Fatal("a staged copy that is not the bytes sent was published")
	}
	var n int
	if qerr := db.QueryRow(`SELECT count(*) FROM cp_state_blobs WHERE store_key = $1`, key).Scan(&n); qerr != nil || n != 0 {
		t.Fatalf("the release key holds something after a refused publish: %d (%v)", n, qerr)
	}
}

// ★★ UNDER THE LOCK, ONLY NAMES CHANGE (fifteenth review, R14-8; and the lock is given back before the previous
// bytes are deleted, sixteenth review). The first fix still hashed and copied the whole
// package inside the leader's transaction, so a revocation could still wait past cpStateBlobDBTimeout. Here
// writing the package's bytes INTO the release's key, and deleting the release's previous bytes, each take longer
// than that wait — and a publish that replaces a release must do neither under the lock: another write made
// throughout it is saved every time.
func TestAPublishUnderTheLockMovesNoBytes(t *testing.T) {
	const key = "agent_update_artifact|r14-8|windows|amd64|republished"
	db, e := postgresShelfForTest(t, `IF TG_OP = 'INSERT' AND NEW.store_key = '`+key+`' THEN PERFORM pg_sleep(6.5); END IF;`)
	if _, err := db.Exec(`CREATE OR REPLACE FUNCTION dsse_test_r14_8_delete() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF OLD.store_key = '` + key + `' OR left(OLD.store_key, length('` + key + artifactRetiredKeyInfix + `')) = '` + key + artifactRetiredKeyInfix + `'
		THEN PERFORM pg_sleep(6.5); END IF; RETURN OLD; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TRIGGER IF EXISTS dsse_test_r14_8_delete ON cp_state_blobs; CREATE TRIGGER dsse_test_r14_8_delete
		BEFORE DELETE ON cp_state_blobs FOR EACH ROW EXECUTE FUNCTION dsse_test_r14_8_delete()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP TRIGGER IF EXISTS dsse_test_r14_8_delete ON cp_state_blobs`)
		_, _ = db.Exec(`DROP FUNCTION IF EXISTS dsse_test_r14_8_delete()`)
	})
	// The release already holds earlier bytes: this publish replaces them.
	if _, err := db.Exec(`ALTER TABLE cp_state_blobs DISABLE TRIGGER dsse_test_r14_8_shelf`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cp_state_blobs (store_key, payload) VALUES ($1, $2)`, key, []byte("the earlier release")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE cp_state_blobs ENABLE TRIGGER dsse_test_r14_8_shelf`); err != nil {
		t.Fatal(err)
	}
	pkg := bytes.Repeat([]byte("MSI-"), 256*1024)
	saved := make(chan error, 1)
	go func() {
		saved <- (postgresBlobPersister{db: db, key: key}).saveArtifactContext(captureCPWriteLease(context.Background()), pkg)
	}()
	writes := 0
	for done := false; !done; {
		select {
		case err := <-saved:
			if err != nil {
				t.Fatalf("the package was not published: %v", err)
			}
			done = true
		case <-time.After(300 * time.Millisecond):
			started := time.Now()
			if err := (postgresBlobPersister{db: db, key: "r14-8-other"}).UpdateContext(captureCPWriteLease(context.Background()),
				func([]byte) ([]byte, error) { return []byte(`{"revoked":["laptop-1"]}`), nil }); err != nil {
				t.Fatalf("a write made while the release was being replaced was refused after %s: %v", time.Since(started).Round(time.Millisecond), err)
			}
			writes++
		}
	}
	var got []byte
	if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key = $1`, key).Scan(&got); err != nil || !bytes.Equal(got, pkg) {
		t.Fatalf("the release does not hold the bytes sent (%d bytes, %v)", len(got), err)
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("replacing a release cost this control plane its leadership")
	}
	// Sixteenth review, R14-8: the previous bytes' deletion takes longer than the writer's wait, so at least one
	// other write must have been made, and saved, while it ran — the lock was given back before it.
	if writes < 1 {
		t.Fatal("no other write was made while the previous bytes were being deleted: the test measured nothing")
	}
	t.Logf("%d other writes were saved during the publish", writes)
}
