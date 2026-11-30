package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/lib/pq"
)

// Measured on three Regions 100 ms apart (2026-11-16): a control plane that led from another Region than the
// database's primary lost leadership about every 25 seconds — "cp_leader: lost lock connection; stepping
// down" — with no packet lost, in asynchronous and synchronous replication alike.
//
// A write admitted over HTTP runs its transaction on the session that holds the advisory lock. When the
// request's context ends while one of its statements is in flight, lib/pq marks that connection bad "so it
// does not get reused" — and the next check of the lock connection fails. A caller giving up cost the whole
// deployment its leader. At 100 ms a request is far more likely to end mid-statement.
//
// Set DSSE_TEST_POSTGRES_DSN to a database this test may take advisory locks in.
func TestARequestCancelledMidStatementDoesNotCostLeadership(t *testing.T) {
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

	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership of an uncontended lock")
	}
	request, cancel := context.WithCancel(context.Background())
	request = captureCPWriteLease(request)
	tx, finish, err := beginCPWriteTransaction(request, e.db)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, cancel) // the client gives up while the statement runs
	_, _ = tx.ExecContext(request, "SELECT pg_sleep(0.5)")
	_ = tx.Rollback()
	finish()

	e.tick()
	if !e.IsLeader() {
		t.Fatal("a request cancelled in the middle of a statement cost this control plane its leadership")
	}
	// And the lock connection still does what it holds the lock for.
	tx, finish, err = beginCPWriteTransaction(captureCPWriteLease(context.Background()), e.db)
	if err != nil {
		t.Fatalf("the next write could not begin: %v", err)
	}
	if _, err := tx.ExecContext(context.Background(), "SELECT 1"); err != nil {
		t.Fatalf("the next write failed on the lock connection: %v", err)
	}
	_ = tx.Rollback()
	finish()
}

// What the caller gave up on is not saved: the transaction is rolled back once its statement has finished.
func TestAWriteWhoseCallerGaveUpIsNotCommitted(t *testing.T) {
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
	if _, err := e.db.Exec("CREATE TABLE IF NOT EXISTS leader_session_probe (n int)"); err != nil {
		t.Fatal(err)
	}
	_, _ = e.db.Exec("DELETE FROM leader_session_probe")
	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership")
	}
	request, cancel := context.WithCancel(context.Background())
	request = captureCPWriteLease(request)
	tx, finish, err := beginCPWriteTransaction(request, e.db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(request, "INSERT INTO leader_session_probe VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, cancel)
	_, _ = tx.ExecContext(request, "SELECT pg_sleep(0.5)")
	commitErr := tx.Commit()
	finish()
	var n int
	if err := e.db.QueryRow("SELECT count(*) FROM leader_session_probe").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 || commitErr == nil {
		t.Fatalf("a write whose caller gave up: commit error %v, %d row(s) saved", commitErr, n)
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("leadership lost")
	}
}

// A transaction that outlasts its caller's deadline fails; the leader's session does not. Re-walked at 100 ms, a
// first version of the fix still lost leadership once ("driver: bad connection") in a burst of organization
// creations whose transactions outlasted their callers' deadlines.
func TestATransactionThatOutlastsItsCallersDeadlineFailsAndLeadershipStays(t *testing.T) {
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
	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership")
	}
	request, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	request = captureCPWriteLease(request)
	tx, finish, err := beginCPWriteTransaction(request, e.db)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, execErr := tx.ExecContext(context.Background(), "SELECT pg_sleep(3)")
	took := time.Since(started)
	_ = tx.Rollback()
	finish()
	if execErr == nil || took > 2*time.Second {
		t.Fatalf("a 3 s statement in a transaction whose caller had 1 s returned %v after %s, want the server's timeout near 1 s",
			execErr, took.Round(100*time.Millisecond))
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("a transaction that outlasted its caller's deadline cost this control plane its leadership")
	}
	tx, finish, err = beginCPWriteTransaction(captureCPWriteLease(context.Background()), e.db)
	if err != nil {
		t.Fatalf("the next write could not begin: %v", err)
	}
	if _, err := tx.ExecContext(context.Background(), "SELECT pg_sleep(1.5)"); err != nil {
		t.Fatalf("the next write, with no deadline of its own, inherited the last one's: %v", err)
	}
	_ = tx.Rollback()
	finish()
}

// A statement that hangs past the ceiling is a session in trouble: leadership is given up then.
func TestAStatementPastTheCeilingStillGivesUpLeadership(t *testing.T) {
	dsn := os.Getenv("DSSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DSSE_TEST_POSTGRES_DSN not set")
	}
	savedCeiling := leaderSessionStatementCeiling
	leaderSessionStatementCeiling = 2 * time.Second
	t.Cleanup(func() { leaderSessionStatementCeiling = savedCeiling })
	e, err := newCPLeaderElector(dsn)
	if err != nil {
		t.Fatal(err)
	}
	saved := cpLeaderElectorInstance
	cpLeaderElectorInstance = e
	t.Cleanup(func() { e.release(); cpLeaderElectorInstance = saved })
	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership")
	}
	tx, finish, err := beginCPWriteTransaction(captureCPWriteLease(context.Background()), e.db)
	if err != nil {
		t.Fatal(err)
	}
	_, execErr := tx.ExecContext(context.Background(), "SELECT pg_sleep(5)")
	_ = tx.Rollback()
	finish()
	if execErr == nil {
		t.Fatal("a statement past the ceiling succeeded")
	}
	e.tick()
	if e.IsLeader() {
		t.Fatal("a session whose statement hung past the ceiling kept the leadership")
	}
}

// When a transaction's own context ends, database/sql rolls it back on another goroutine and Rollback() returns
// "already rolled back" before the ROLLBACK has run. On the lock session the next writer then met the aborted
// transaction ("unexpected transaction status in a failed transaction"), or two goroutines used the session at
// once and it was closed (measured: 11 of 12 iterations). The transaction is now ended before the next writer.
func TestTheNextWriterNeverMeetsAnAbortedTransactionOnTheLockSession(t *testing.T) {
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
	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership")
	}
	for i := 0; i < 8; i++ {
		request, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		tx, finish, err := beginCPWriteTransaction(captureCPWriteLease(request), e.db)
		if err != nil {
			cancel()
			t.Fatalf("iteration %d: the next writer could not begin: %v", i, err)
		}
		_, _ = tx.ExecContext(context.Background(), "SELECT pg_sleep(1)")
		_ = tx.Rollback()
		finish()
		cancel()
		var one int
		if err := e.conn.QueryRowContext(context.Background(), "SELECT 1").Scan(&one); err != nil {
			t.Fatalf("iteration %d: the lock session after the writer finished: %v", i, err)
		}
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("leadership lost")
	}
}

// leaderSessionForTest takes leadership on DSSE_TEST_POSTGRES_DSN and gives a table of its own.
func leaderSessionForTest(t *testing.T) (*cpLeaderElector, string) {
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
	table := fmt.Sprintf("leader_session_%d", time.Now().UnixNano())
	if _, err := e.db.Exec("CREATE TABLE " + table + " (n int)"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.db.Exec("DROP TABLE IF EXISTS " + table) })
	e.tick()
	if !e.IsLeader() {
		t.Fatal("did not take leadership")
	}
	return e, table
}

// slowCommit makes every COMMIT that inserted into table run a deferred constraint for the given seconds.
// PostgreSQL turns statement_timeout off before it runs deferred constraints, so only the driver can bound it.
func slowCommit(t *testing.T, e *cpLeaderElector, table string, seconds float64) {
	t.Helper()
	fn := table + "_slow"
	if _, err := e.db.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(%g); RETURN NEW; END $$;
		CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON %s DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION %s()`,
		fn, seconds, fn, table, fn)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.db.Exec("DROP FUNCTION IF EXISTS " + fn + " CASCADE") })
}

// Review of 2026-11-16: with every deadline taken off the driver, a COMMIT ran as long as its deferred constraints
// did, holding the session and the writer lock. A COMMIT is bounded by its caller's deadline plus the grace.
func TestAHungCommitIsBoundedByItsCallersDeadline(t *testing.T) {
	e, table := leaderSessionForTest(t)
	slowCommit(t, e, table, 3)
	request, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	tx, finish, err := beginCPWriteTransaction(captureCPWriteLease(request), e.db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(request, "INSERT INTO "+table+" VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	commitErr := tx.Commit()
	took := time.Since(started)
	finish()
	if commitErr == nil || took > 300*time.Millisecond+cpStatementCancelGrace+500*time.Millisecond {
		t.Fatalf("a COMMIT held 3 s by its constraints returned %v after %s, want an error near the deadline plus %s",
			commitErr, took.Round(10*time.Millisecond), cpStatementCancelGrace)
	}
}

// With no deadline at all, a COMMIT is bounded by the ceiling.
func TestAHungCommitWithoutADeadlineIsBoundedByTheCeiling(t *testing.T) {
	savedCeiling := leaderSessionStatementCeiling
	leaderSessionStatementCeiling = time.Second
	t.Cleanup(func() { leaderSessionStatementCeiling = savedCeiling })
	e, table := leaderSessionForTest(t)
	slowCommit(t, e, table, 4)
	tx, finish, err := beginCPWriteTransaction(captureCPWriteLease(context.Background()), e.db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), "INSERT INTO "+table+" VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	commitErr := tx.Commit()
	took := time.Since(started)
	finish()
	if commitErr == nil || took > 2*time.Second {
		t.Fatalf("a COMMIT held 4 s with a 1 s ceiling returned %v after %s", commitErr, took.Round(10*time.Millisecond))
	}
}

// A database operator's shorter statement_timeout is kept when a transaction is bounded by its caller's
// deadline (review of 2026-11-16: it was overwritten by the time the caller had left).
func TestAStricterServerTimeoutIsKeptForACallersDeadline(t *testing.T) {
	e, table := leaderSessionForTest(t)
	if _, err := e.conn.ExecContext(context.Background(), "SET statement_timeout = '30ms'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.conn.ExecContext(context.Background(), "RESET statement_timeout") })
	request, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, finish, err := beginCPWriteTransaction(captureCPWriteLease(request), e.db)
	if err != nil {
		t.Fatal(err)
	}
	_, execErr := tx.ExecContext(request, "SELECT pg_sleep(0.2)")
	_ = tx.Rollback()
	finish()
	var pgErr *pq.Error
	if !errors.As(execErr, &pgErr) || pgErr.Code != "57014" {
		t.Fatalf("a 200 ms statement under the operator's 30 ms returned %v, want 57014", execErr)
	}
	var setting string
	if err := e.conn.QueryRowContext(context.Background(), "SHOW statement_timeout").Scan(&setting); err != nil || setting != "30ms" {
		t.Fatalf("the session's own setting after the transaction: %q %v", setting, err)
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("leadership lost")
	}
	_ = table
}

// Once the caller has ended, nothing more is sent on its transaction, whatever context a statement names.
func TestNothingIsSentForACallerThatHasEnded(t *testing.T) {
	e, table := leaderSessionForTest(t)
	request, cancel := context.WithCancel(context.Background())
	tx, finish, err := beginCPWriteTransaction(captureCPWriteLease(request), e.db)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	_, execErr := tx.ExecContext(context.Background(), "INSERT INTO "+table+" VALUES (1)")
	commitErr := tx.Commit()
	finish()
	if !errors.Is(execErr, context.Canceled) || commitErr == nil {
		t.Fatalf("after the caller ended: statement %v, commit %v", execErr, commitErr)
	}
	var n int
	if err := e.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows saved for a caller that had ended: %d %v", n, err)
	}
	e.tick()
	if !e.IsLeader() {
		t.Fatal("leadership lost")
	}
}
