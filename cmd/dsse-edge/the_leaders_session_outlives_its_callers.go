package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"time"

	"github.com/lib/pq"
)

// the_leaders_session_outlives_its_callers.go — the session that holds the leader's advisory lock is not ended by
// a caller that gives up.
//
// ★★★ MEASURED (2026-11-16, three Regions 100 ms apart). A control plane leading from another Region than the
// database's primary lost leadership about every 25 seconds — "cp_leader: lost lock connection; stepping
// down" — with no packet lost. Writes admitted over HTTP run on the lock session, so that losing the session
// aborts them before another control plane can take the lock. lib/pq watches the context of every statement and
// of every transaction for its whole life, and when that context ends while the session is in use it marks the
// connection bad "so it does not get reused". So a request whose client gave up — far likelier when each
// statement crosses an ocean — poisoned the session, the next lock check failed, and the deployment changed
// leader. Reproduced locally: one request cancelled during a 0.5 s statement cost the leadership at once.
//
// ★ THE FIX IS TO STOP PASSING THE CALLER'S CANCELLATION TO THE DRIVER, AND TO KEEP ITS DEADLINE PER OPERATION.
// A first version kept the caller's deadline on the driver for the whole transaction: re-walked at 100 ms the
// leader then held for 16 minutes and lost it once, "driver: bad connection", when a transaction outlasted its
// caller's deadline — the same poisoning by another route. A second version took every deadline off the driver,
// and with it the bound on COMMIT that the statement budget had (review of 2026-11-16: a COMMIT whose deferred
// constraints ran 3 s finished 3 s later on an 80 ms budget, with the session and the writer lock held). So:
//
//   - Each transaction has a budget: a statement budget's deadline (cp_statement_budget.go marks it on its
//     context), else the caller's deadline, else none.
//   - Statements are bounded by the server. A statement budget sets statement_timeout before its statements;
//     otherwise BeginTx sets it to the time left (never above the ceiling), keeping a shorter non-zero value the
//     database already has. A statement that overruns it fails with an ordinary error and the session stays.
//     (Not transaction_timeout: that one ends the session, which is the failure being removed.)
//   - The driver keeps a backstop one cpStatementCancelGrace past the server's bound — the budget's deadline, or
//     the statement's start plus the bound BeginTx set — and leaderSessionStatementCeiling when there is no
//     budget. It fires only when the server did not end the statement itself: the session is in trouble then, and
//     giving leadership up is right.
//   - COMMIT is not bounded by the server: PostgreSQL turns statement_timeout off before it runs deferred
//     constraints and waits for synchronous replication. Its backstop is the budget's deadline plus the grace, as
//     before; with no budget, the ceiling. ROLLBACK's is the ceiling. Past a backstop the outcome is unknown and
//     the session is given up. (lib/pq watches no context while it sends BEGIN, before and after this change.)
//   - Once the caller has ended, no further statement is sent and the commit is refused and rolled back, so
//     nothing it gave up on is committed. A transaction is always ended before the next writer may use the
//     session (cp_leader_write.go).
//   - The lock check itself (Ping) keeps its own deadline: a check that cannot finish is exactly when leadership
//     must be given up.
var leaderSessionStatementCeiling = 2 * time.Minute

// leaderSessionBudgetKey marks the SQL context of a cpStatementBudget; its value is the budget's deadline, which
// the budget keeps on the server before each statement.
type leaderSessionBudgetKey struct{}

func withLeaderSessionBudget(ctx context.Context, deadline time.Time) context.Context {
	return context.WithValue(ctx, leaderSessionBudgetKey{}, deadline)
}

// leaderSessionCallerKey carries the caller's own context into BeginTx when database/sql is given one that never
// ends (cp_leader_write.go).
type leaderSessionCallerKey struct{}

func withLeaderSessionCaller(ctx context.Context) context.Context {
	return context.WithValue(context.WithoutCancel(ctx), leaderSessionCallerKey{}, ctx)
}

// leaderCallerEnded reads the caller's end without waiting for its deadline to propagate.
func leaderCallerEnded(caller context.Context) error {
	if err := caller.Err(); err != nil {
		return err
	}
	if d, ok := caller.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}

func earliestTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// openLeaderSessionPool is openPostgresBounded for the elector's pool, with every connection wrapped.
func openLeaderSessionPool(dsn string) (*sql.DB, error) {
	cfg, err := boundedPostgresConfig(dsn)
	if err != nil {
		return nil, err
	}
	c, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(leaderSessionConnector{inner: c}), nil
}

type leaderSessionConnector struct{ inner driver.Connector }

func (c leaderSessionConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &leaderSessionConn{inner: conn}, nil
}

func (c leaderSessionConnector) Driver() driver.Driver { return c.inner.Driver() }

type leaderSessionConn struct {
	inner driver.Conn
	tx    *leaderSessionTxState // the transaction in progress; nil outside one
}

// leaderSessionTxState is what bounds one transaction on the session.
type leaderSessionTxState struct {
	caller   context.Context // whoever began it: once it ends, nothing more is sent and nothing commits
	deadline time.Time       // the budget it was begun with; zero when there is none
	budgeted bool            // a cpStatementBudget keeps statement_timeout on the server itself
	// serverBound is the statement_timeout BeginTx set; zero when a budget manages it or there is no deadline.
	serverBound time.Duration
	cancel      context.CancelFunc // ends the context lib/pq watches for the whole transaction
}

func (st *leaderSessionTxState) statementBackstop(start time.Time) time.Time {
	limit := start.Add(leaderSessionStatementCeiling)
	switch {
	case st.budgeted:
		limit = earliestTime(limit, st.deadline.Add(cpStatementCancelGrace))
	case st.serverBound > 0:
		limit = earliestTime(limit, start.Add(st.serverBound+cpStatementCancelGrace))
	}
	return limit
}

func (st *leaderSessionTxState) commitBackstop(start time.Time) time.Time {
	limit := start.Add(leaderSessionStatementCeiling)
	if !st.deadline.IsZero() {
		limit = earliestTime(limit, st.deadline.Add(cpStatementCancelGrace))
	}
	return limit
}

// statementContext is what the driver sees for one statement: the caller's values, none of its cancellation, and
// the backstop. Inside a transaction whose caller has ended, the statement is not sent.
func (c *leaderSessionConn) statementContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	now := time.Now()
	limit := now.Add(leaderSessionStatementCeiling)
	if st := c.tx; st != nil {
		if err := leaderCallerEnded(st.caller); err != nil {
			return nil, nil, err
		}
		limit = st.statementBackstop(now)
	} else if b, ok := ctx.Value(leaderSessionBudgetKey{}).(time.Time); ok {
		limit = earliestTime(limit, b.Add(cpStatementCancelGrace))
	} else if d, ok := ctx.Deadline(); ok {
		// Outside a transaction nothing bounds a statement on the server: the caller's deadline is the driver's.
		limit = earliestTime(limit, d)
	}
	sctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), limit)
	return sctx, cancel, nil
}

func (c *leaderSessionConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *leaderSessionConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	sctx, cancel, err := c.statementContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	var st driver.Stmt
	if p, ok := c.inner.(driver.ConnPrepareContext); ok {
		st, err = p.PrepareContext(sctx, query)
	} else {
		st, err = c.inner.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return &leaderSessionStmt{inner: st, conn: c}, nil
}

func (c *leaderSessionConn) Close() error { return c.inner.Close() }

func (c *leaderSessionConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *leaderSessionConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	b, ok := c.inner.(driver.ConnBeginTx)
	if !ok {
		return nil, fmt.Errorf("the leader's session needs a driver that begins transactions with a context")
	}
	caller := ctx
	if v, ok := ctx.Value(leaderSessionCallerKey{}).(context.Context); ok {
		caller = v
	}
	if err := leaderCallerEnded(caller); err != nil {
		return nil, err
	}
	st := &leaderSessionTxState{caller: caller}
	if d, ok := caller.Value(leaderSessionBudgetKey{}).(time.Time); ok {
		st.deadline, st.budgeted = d, true
	} else if d, ok := caller.Deadline(); ok {
		st.deadline = d
	}
	// lib/pq watches this context until the transaction ends; only the commit and rollback backstops end it.
	tctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	st.cancel = cancel
	tx, err := b.BeginTx(tctx, opts)
	if err != nil {
		cancel()
		return nil, err
	}
	c.tx = st
	ltx := &leaderSessionTx{conn: c, inner: tx, st: st}
	if st.budgeted || st.deadline.IsZero() {
		return ltx, nil
	}
	bound := time.Until(st.deadline)
	if bound > leaderSessionStatementCeiling {
		bound = leaderSessionStatementCeiling
	}
	if bound < time.Millisecond {
		bound = time.Millisecond // PostgreSQL's zero means no timeout
	}
	st.serverBound = bound
	e, ok := c.inner.(driver.ExecerContext)
	if !ok {
		_ = ltx.Rollback()
		return nil, fmt.Errorf("the leader's session cannot bound a transaction by its caller's deadline")
	}
	sctx, scancel, err := c.statementContext(ctx)
	if err == nil {
		_, err = e.ExecContext(sctx, cpPreserveStricterStatementTimeoutSQL,
			[]driver.NamedValue{{Ordinal: 1, Value: fmt.Sprintf("%dms", bound.Milliseconds())}})
		scancel()
	}
	if err != nil {
		_ = ltx.Rollback()
		return nil, err
	}
	return ltx, nil
}

func (c *leaderSessionConn) endTx(st *leaderSessionTxState) {
	st.cancel()
	if c.tx == st {
		c.tx = nil
	}
}

func (c *leaderSessionConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	sctx, cancel, err := c.statementContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return e.ExecContext(sctx, query, args)
}

func (c *leaderSessionConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.inner.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	// Rows are read after this returns: the driver's context is released when they are closed.
	sctx, cancel, err := c.statementContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(sctx, query, args)
	if err != nil {
		cancel()
		return nil, err
	}
	return leaderSessionRows{Rows: rows, cancel: cancel}, nil
}

// Ping keeps the caller's deadline: it is the lock check, and a check that cannot finish must fail.
func (c *leaderSessionConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *leaderSessionConn) ResetSession(ctx context.Context) error {
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *leaderSessionConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *leaderSessionConn) CheckNamedValue(nv *driver.NamedValue) error {
	if ch, ok := c.inner.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

type leaderSessionTx struct {
	conn  *leaderSessionConn
	inner driver.Tx
	st    *leaderSessionTxState
}

func (t *leaderSessionTx) Commit() error {
	defer t.conn.endTx(t.st)
	if err := leaderCallerEnded(t.st.caller); err != nil {
		_ = t.endWithin(time.Now().Add(leaderSessionStatementCeiling), t.inner.Rollback)
		return err
	}
	return t.endWithin(t.st.commitBackstop(time.Now()), t.inner.Commit)
}

func (t *leaderSessionTx) Rollback() error {
	defer t.conn.endTx(t.st)
	return t.endWithin(time.Now().Add(leaderSessionStatementCeiling), t.inner.Rollback)
}

// endWithin ends the transaction while lib/pq watches its context, which is ended at limit: past it the session
// is in trouble — the driver cancels the command and gives the session up, and the outcome is unknown.
func (t *leaderSessionTx) endWithin(limit time.Time, end func() error) error {
	timer := time.AfterFunc(time.Until(limit), t.st.cancel)
	defer timer.Stop()
	return end()
}

type leaderSessionStmt struct {
	inner driver.Stmt
	conn  *leaderSessionConn
}

func (s *leaderSessionStmt) Close() error  { return s.inner.Close() }
func (s *leaderSessionStmt) NumInput() int { return s.inner.NumInput() }

func (s *leaderSessionStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.inner.Exec(args) //nolint:staticcheck // the driver's own fallback
}

func (s *leaderSessionStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.inner.Query(args) //nolint:staticcheck // the driver's own fallback
}

func (s *leaderSessionStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	e, ok := s.inner.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	sctx, cancel, err := s.conn.statementContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return e.ExecContext(sctx, args)
}

func (s *leaderSessionStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := s.inner.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	sctx, cancel, err := s.conn.statementContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(sctx, args)
	if err != nil {
		cancel()
		return nil, err
	}
	return leaderSessionRows{Rows: rows, cancel: cancel}, nil
}

func (s *leaderSessionStmt) CheckNamedValue(nv *driver.NamedValue) error {
	if ch, ok := s.inner.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

// leaderSessionRows releases a query's detached context when its rows are closed.
type leaderSessionRows struct {
	driver.Rows
	cancel context.CancelFunc
}

func (r leaderSessionRows) Close() error {
	defer r.cancel()
	return r.Rows.Close()
}
