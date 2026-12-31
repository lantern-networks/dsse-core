package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	migrationstore "github.com/lantern-networks/dsse-core/migrations"
)

// The database round trip -backup and -restore make, against a real PostgreSQL in a container: every migration
// applied as the deployment's own role, rows written the way the product writes them, pg_dump writing to a
// pipe (as it does through `docker compose exec`), pg_restore reading from one, and the restore record.
//
// Needs DSSE_TEST_POSTGRES_DSN (a superuser) and DSSE_RESTORE_TEST_PG_CONTAINER (the container that database
// runs in, reached with the docker CLI; set DOCKER_CONTEXT if it is not the default).
func TestADatabaseComesBackWhole(t *testing.T) {
	admin := os.Getenv("DSSE_TEST_POSTGRES_DSN")
	container := os.Getenv("DSSE_RESTORE_TEST_PG_CONTAINER")
	if admin == "" || container == "" {
		t.Skip("DSSE_TEST_POSTGRES_DSN and DSSE_RESTORE_TEST_PG_CONTAINER are not set")
	}
	ctx := context.Background()
	root, err := sql.Open("postgres", admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() }) // registered first, so it closes after the databases are dropped
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	src, dst := "restore_src_"+suffix, "restore_dst_"+suffix
	for _, stmt := range []string{
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dsse') THEN CREATE ROLE dsse LOGIN; END IF; END $$`,
		`CREATE DATABASE ` + src + ` OWNER dsse`, `CREATE DATABASE ` + dst + ` OWNER dsse`,
	} {
		if _, err := root.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, db := range []string{src, dst} {
			_, _ = root.Exec(`DROP DATABASE IF EXISTS ` + db + ` WITH (FORCE)`)
		}
	})
	asDSSE := func(db string) *sql.DB {
		u, err := url.Parse(admin)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.User("dsse")
		u.Path = "/" + db
		conn, err := sql.Open("postgres", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}

	// The source: every migration, as the control plane applies them, and rows behind its guards.
	source := asDSSE(src)
	all, err := migrationstore.LoadDir("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := migrationstore.Apply(ctx, source, all); err != nil {
		t.Fatalf("the migrations do not apply as the deployment's role: %v", err)
	}
	tx, err := source.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`SET LOCAL dsse.credential_write_protocol = '1'`,
		`INSERT INTO admin_local_credentials (email, principal_id, tenant_id, status, recovery_code_hashes, last_totp_counter) VALUES ('a@example.test', 'admin-1', 'tenant_a', 'active', '["r1"]', 7)`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO cp_state_blobs (store_key, payload, updated_at) VALUES ('grants', '\x7b7d', now())`,
		`INSERT INTO enrolment_tokens (id, token_hash, tenant_id, issued_by, issued_at, expires_at) VALUES ('t1', 'h1', 'tenant_a', 'admin-1', now(), now() + interval '1 day')`,
	} {
		if _, err := source.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}

	// The dump, through a pipe; the restore, from one.
	docker := func(stdin []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command("docker", append([]string{"exec", "-i", container}, args...)...)
		cmd.Stdin = bytes.NewReader(stdin)
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, errs.String())
		}
		return out.Bytes()
	}
	dump := docker(nil, "pg_dump", "-U", "postgres", "--format=custom", "--dbname="+src)
	docker(dump, "pg_restore", "-U", "postgres", "--clean", "--if-exists", "--exit-on-error", "--dbname="+dst)
	taken := time.Now().Add(-time.Hour).UTC()
	docker(nil, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "--dbname="+dst, "-c", restoreRecordSQL("restore-test", taken))

	// A backup's time, written twice, stays at the later one, and the deployment's role can read it.
	for _, at := range []time.Time{taken, taken.Add(-time.Hour)} {
		docker(nil, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "--dbname="+src, "-c", backupRecordSQL(at))
	}
	var recorded time.Time
	if err := source.QueryRowContext(ctx, `SELECT taken_at FROM deployment_backup`).Scan(&recorded); err != nil || recorded.Sub(taken).Abs() > time.Millisecond {
		t.Fatalf("the backup's time reads %v, want %v (%v)", recorded, taken, err)
	}
	docker(nil, "psql", "-U", "postgres", "--dbname="+src, "-c", "DELETE FROM deployment_backup")

	// Every table holds what it held, the guards are in place again, and the deployment's role owns what it
	// must write.
	restored := asDSSE(dst)
	tables := func(db *sql.DB) map[string]int64 {
		rows, err := db.QueryContext(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for rows.Next() {
			var n string
			_ = rows.Scan(&n)
			names = append(names, n)
		}
		rows.Close()
		out := map[string]int64{}
		for _, n := range names {
			var c int64
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM "`+n+`"`).Scan(&c); err != nil {
				t.Fatal(err)
			}
			out[n] = c
		}
		return out
	}
	before, after := tables(source), tables(restored)
	for name, count := range before {
		if name == "deployment_restores" {
			continue // the restore adds its own record, checked below
		}
		if after[name] != count {
			t.Fatalf("%s held %d rows and came back with %d", name, count, after[name])
		}
	}
	if after["deployment_restores"] != 1 {
		t.Fatal("the restore was not recorded")
	}
	if _, err := restored.ExecContext(ctx, `UPDATE admin_local_credentials SET failed_attempts = 1`); err == nil {
		t.Fatal("the credential table's writer guard did not come back: a write without its protocol was accepted")
	}
	if _, err := restored.ExecContext(ctx, `UPDATE deployment_restores SET first_stage_done_at = now()`); err != nil {
		t.Fatalf("the deployment's role cannot write the restore record: %v", err)
	}
	var floor string
	if err := restored.QueryRowContext(ctx, `SELECT encode(payload, 'escape') FROM cp_state_blobs WHERE store_key = 'grants'`).Scan(&floor); err != nil || floor != "{}" {
		t.Fatalf("a state blob came back as %q (%v)", floor, err)
	}
}
