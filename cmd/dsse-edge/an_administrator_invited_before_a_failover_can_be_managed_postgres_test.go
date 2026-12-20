package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Each call opens one more control plane's connection pool over a credential schema of its own, migrated by
// the production component selection.
func postgresCredentialControlPlanesForTest(t *testing.T) (func() credentialPersistence, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("POSTGRES_QUEUE_E2E_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_QUEUE_E2E_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("credential_failover_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Error(err)
		}
		admin.Close()
	})
	scoped := dsn + " search_path=" + schema
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		scoped = u.String()
	}
	open := func(migrate bool) credentialPersistence {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		persistence, closeDB, err := setupLocalCredentialPersistence(ctx, "postgres", scoped, "../../migrations", migrate)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = closeDB() })
		return persistence
	}
	first := open(true)
	return func() credentialPersistence { return open(false) }, first.(postgresCredentialPersistence).db
}

func TestAnAdministratorTheNewLeaderNeverCachedCanBeManagedOnPostgreSQL(t *testing.T) {
	open, _ := postgresCredentialControlPlanesForTest(t)
	exerciseAnAdministratorTheNewLeaderNeverCached(t, open)
}

func TestAnAdministratorRemovedOnThePreviousLeaderIsNotCountedOnPostgreSQL(t *testing.T) {
	open, _ := postgresCredentialControlPlanesForTest(t)
	exerciseAnAdministratorRemovedOnThePreviousLeader(t, open)
}

func TestAnOrganizationDeletedAfterAFailoverTakesEveryAdministratorOnPostgreSQL(t *testing.T) {
	open, db := postgresCredentialControlPlanesForTest(t)
	exerciseAnOrganizationDeletedAfterAFailover(t, open, func(refuse bool) {
		t.Helper()
		statement := `DROP TRIGGER reject_credential_write ON admin_local_credentials; DROP FUNCTION reject_credential_write()`
		if refuse {
			statement = `CREATE FUNCTION reject_credential_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected write refusal'; END $$;
 CREATE TRIGGER reject_credential_write BEFORE INSERT OR UPDATE OR DELETE ON admin_local_credentials FOR EACH ROW EXECUTE FUNCTION reject_credential_write()`
		}
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAnInvitationMadeBeforeAFailoverCountsAsAnAdministratorOnPostgreSQL(t *testing.T) {
	open, _ := postgresCredentialControlPlanesForTest(t)
	exerciseAnInvitationMadeBeforeAFailoverCounts(t, open)
}
