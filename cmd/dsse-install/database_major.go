package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Moving a deployment's database to another PostgreSQL major.
//
// A data directory is read by the major that wrote it and by no other, so the new major gets a directory and a
// cluster of its own, and the data is written out of the one and into the other. The previous directory is never
// written to again and never removed: going back is starting it.
//
// The first machine upgraded moves the data, for the whole deployment. Every client reaches the database by asking
// each member whether it is the primary, at the addresses the members have always had, so the control planes that
// still run the earlier release follow the data without being told. Each later machine replaces its member with a
// new one, which copies the data from the primary.
//
// ★ THERE IS NEVER A SECOND PRIMARY, AND NEVER A HALF-FILLED ONE THAT ANSWERS. The previous cluster's leadership is
// brought to this machine and the cluster paused, so stopping that member promotes no other; and the deployment's
// role cannot sign in to the new database until its contents have been compared with the previous one's.
const (
	databaseMajor          = 19
	databaseScope          = "dsse-pg19"
	databaseVolume         = "pg19-a"
	previousDatabaseMajor  = 18
	previousDatabaseScope  = "dsse"
	previousDatabaseVolume = "pg-a"

	databaseMemberService = "dsse-postgres-a"
	databaseWentBack      = "gone-back" // the holder of the new cluster's leader lock while the previous database serves
	patronictl            = "patronictl -c /home/postgres/postgres.yml"
	databaseMovePause     = 2 * time.Second
)

type databaseMove struct {
	dir, project, keepDir string
	env                   map[string]string
	// run is `docker <args>` for this deployment directory.
	run   func(ctx context.Context, dir string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error
	pause func(ctx context.Context, d time.Duration)
	// at and mark read and write how far this machine is, where a run that was cut short finds it.
	at   func() string
	mark func(step string) error
	say  func(format string, args ...any)
}

// The data is being moved: nothing has been served from the new database, and going back loses nothing. Then it is
// being opened: it holds everything, and may already have taken a write, so from there the only way is forward.
const (
	databaseMoving  = "moving"
	databaseOpening = "opening"
)

type clusterMember struct {
	Member string `json:"Member"`
	Role   string `json:"Role"`
	State  string `json:"State"`
}

func leaderOf(members []clusterMember) string {
	for _, m := range members {
		if strings.EqualFold(m.Role, "Leader") && strings.EqualFold(m.State, "running") {
			return m.Member
		}
	}
	return ""
}

// compose runs a compose command on the files of this directory, or on the ones kept from the previous release.
func (m *databaseMove) compose(ctx context.Context, previous bool, stdin io.Reader, stdout io.Writer, args ...string) error {
	from, files := m.dir, []string{}
	if previous {
		from = m.keepDir
		files = append(files, "--project-directory", m.dir, "-f", filepath.Join(from, composeFileName()))
		for _, name := range []string{composeOverrideFile, logStoreGoBackFile} {
			if _, err := os.Stat(filepath.Join(from, name)); err == nil {
				files = append(files, "-f", filepath.Join(from, name))
			}
		}
	}
	all := append([]string{"compose", "-p", m.project, "--env-file", filepath.Join(from, "deployment.env")}, files...)
	var errs bytes.Buffer
	if err := m.run(ctx, from, stdin, stdout, &errs, append(all, args...)...); err != nil {
		if said := lastLines(withoutRows(errs.String()), 6); said != "" {
			return fmt.Errorf("%w: %s", err, said)
		}
		return err
	}
	return nil
}

// withoutRows leaves out what PostgreSQL quotes of the row it stopped at, up to the next message: a row may hold a
// secret, and line breaks.
func withoutRows(said string) string {
	kept, quoting := []string{}, false
	for _, line := range strings.Split(said, "\n") {
		if strings.HasPrefix(line, "DETAIL:") || strings.HasPrefix(line, "CONTEXT:") {
			quoting = true
		} else if strings.HasPrefix(line, "pg_restore: ") || strings.HasPrefix(line, "pg_dump: ") {
			quoting = false
		}
		if !quoting {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// member runs a command in this machine's database member, whichever major it is.
func (m *databaseMove) member(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	return m.compose(ctx, false, stdin, stdout, append([]string{"exec", "-T", "-u", "postgres", databaseMemberService}, args...)...)
}

func (m *databaseMove) sql(ctx context.Context, database, text string) (string, error) {
	var out bytes.Buffer
	err := m.member(ctx, strings.NewReader(text), &out, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "--dbname="+database)
	return strings.TrimSpace(out.String()), err
}

func (m *databaseMove) patroni(ctx context.Context, stdin string, args ...string) (string, error) {
	var out bytes.Buffer
	err := m.member(ctx, strings.NewReader(stdin), &out, append(strings.Fields(patronictl), args...)...)
	return out.String(), err
}

func (m *databaseMove) members(ctx context.Context, scope string) ([]clusterMember, error) {
	out, err := m.patroni(ctx, "", "list", scope, "-f", "json")
	if err != nil {
		return nil, err
	}
	var members []clusterMember
	if at := strings.Index(out, "["); at >= 0 {
		if err := json.Unmarshal([]byte(out[at:]), &members); err != nil {
			return nil, fmt.Errorf("the members of the database cluster could not be read: %v", err)
		}
	}
	return members, nil
}

func (m *databaseMove) localName() string {
	if name := unquotedEnv(m.env["DSSE_PG_A_NAME"]); name != "" {
		return name
	}
	return databaseMemberService
}

// runningMajor is the major of the member running here, or 0.
func (m *databaseMove) runningMajor(ctx context.Context) int {
	var out bytes.Buffer
	if err := m.member(ctx, nil, &out, "postgres", "--version"); err != nil {
		return 0
	}
	major := 0
	_, _ = fmt.Sscanf(strings.TrimSpace(out.String()), "postgres (PostgreSQL) %d", &major)
	return major
}

// until asks again until ready says yes. What it was last told is in the error.
func (m *databaseMove) until(ctx context.Context, what string, ready func() (bool, error)) error {
	for {
		ok, err := ready()
		if ok {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%s (last answer: %v)", what, err)
		}
		m.pause(ctx, databaseMovePause)
	}
}

// databaseMoveStepTimeout bounds each wait for the cluster, so that a move that cannot go on goes back while the
// command still has time to do it.
const databaseMoveStepTimeout = 5 * time.Minute

func (m *databaseMove) untilWithin(ctx context.Context, what string, ready func(context.Context) (bool, error)) error {
	brief, stop := context.WithTimeout(ctx, databaseMoveStepTimeout)
	defer stop()
	return m.until(brief, what, func() (bool, error) { return ready(brief) })
}

// moved says whether the data is already in the new cluster: it has a primary, and the deployment's role may sign in.
func (m *databaseMove) moved(ctx context.Context) (bool, error) {
	members, err := m.members(ctx, databaseScope)
	if err != nil {
		return false, err
	}
	if leaderOf(members) == "" {
		return false, nil
	}
	// Asked of whichever member takes writes, by address. Before the move that is the previous major; its version says so.
	var out bytes.Buffer
	if err := m.compose(ctx, false, nil, &out, databasePrimarySQL(m.dir, "postgres",
		"SELECT current_setting('server_version_num')::int / 10000 || ' ' || coalesce((SELECT rolcanlogin FROM pg_roles WHERE rolname = 'dsse'), false)")...); err != nil {
		return false, err
	}
	return strings.TrimSpace(out.String()) == fmt.Sprintf("%d true", databaseMajor), nil
}

// databasePrimarySQL runs a statement on whichever member takes writes. This machine's member asks, because every
// machine that holds the database has one; libpq chooses among the members' addresses.
func databasePrimarySQL(dir, database, statement string) []string {
	return []string{"exec", "-T", "-u", "postgres", databaseMemberService, "sh", "-c",
		`PGPASSWORD="$PGPASSWORD_SUPERUSER" exec psql -X -q -At -v ON_ERROR_STOP=1 "$1" -c "$2"`, "psql",
		databasePrimaryURL(dir, database), statement}
}

func databasePrimaryURL(dir, database string) string {
	hosts := unquotedEnv(readDeploymentEnv(dir)["DSSE_PG_HOSTS"])
	if hosts == "" {
		hosts = databaseHostList(dir)
	}
	return "postgres://postgres@" + hosts + "/" + database +
		"?target_session_attrs=read-write&sslmode=verify-full&sslrootcert=/run/dsse-postgres-tls/database-ca.pem"
}

// standsAlone says whether this machine's member is the cluster's only one. A member that joins is waited for until
// it copies from the primary: before that it cannot be the second place a write waits for.
func (m *databaseMove) standsAlone(ctx context.Context) (bool, error) {
	alone := false
	err := m.untilWithin(ctx, "this machine's database member is not running", func(ctx context.Context) (bool, error) {
		members, err := m.members(ctx, databaseScope)
		if err != nil {
			return false, err
		}
		alone = len(members) == 1
		for _, one := range members {
			if one.Member == m.localName() {
				if strings.EqualFold(one.State, "running") || strings.EqualFold(one.State, "streaming") {
					return leaderOf(members) != "", nil
				}
				return false, fmt.Errorf("%s is %s", one.Member, one.State)
			}
		}
		return false, errors.New("it has not joined")
	})
	return alone, err
}

// tableCountsSQL counts every table that is the deployment's own: not the system's, not an extension's.
const tableCountsSQL = `SELECT n.nspname || '.' || c.relname || ' ' ||
  (xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
ORDER BY 1;`

// extensionsSQL names each extension of a database as the statement that creates it.
const extensionsSQL = `SELECT format('CREATE EXTENSION IF NOT EXISTS %I WITH SCHEMA %I;', e.extname, n.nspname)
FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace ORDER BY 1;`

// ownExtensions is what the deployment itself added, for an index of its log store for one: what its database has and
// the image does not put into every database.
func (m *databaseMove) ownExtensions(ctx context.Context) (string, error) {
	all, err := m.sql(ctx, "dsse", extensionsSQL)
	if err != nil {
		return "", err
	}
	images, err := m.sql(ctx, "template1", extensionsSQL)
	if err != nil {
		return "", err
	}
	own := ""
	for _, line := range strings.Split(all, "\n") {
		if line != "" && !slices.Contains(strings.Split(images, "\n"), line) {
			own += line + "\n"
		}
	}
	return own, nil
}

// databaseDump writes out what is the deployment's own. The image puts its helpers and extensions into every database
// it makes, in the form its major has: the earlier ones do not load into this one, and the new database has its own.
// The extensions the deployment added are created before its data is written, in the form the new major has.
var databaseDump = []string{"pg_dump", "--format=custom", "--exclude-schema=metric_helpers", "--exclude-schema=user_management", "--exclude-extension=*", "--dbname=dsse"}

// move brings the data to the new major. dataMoved is true once the new database is the deployment's: from then on
// a failure is not a reason to go back. Before that, whatever failed, the previous database serves again.
func (m *databaseMove) move(ctx context.Context) (dataMoved bool, err error) {
	// An earlier run was cut short here: the machine lost power, or the command was killed.
	switch m.at() {
	case databaseOpening:
		// Its container may be off, or be one this release's image replaces.
		if err := m.compose(ctx, false, nil, io.Discard, "up", "-d", "--no-deps", databaseMemberService); err != nil {
			return true, fmt.Errorf("PostgreSQL %d did not start: %w", databaseMajor, err)
		}
		return true, m.open(ctx)
	case databaseMoving:
		if err := m.goBack(ctx); err != nil {
			return false, fmt.Errorf("the database of the previous release could not be started again: %w", err)
		}
	}
	// ★ A MEMBER THAT IS NOT RUNNING IS NOT STARTED FROM THE PREVIOUS DIRECTORY WITHOUT THAT RECORD. The data may have
	// moved on another machine, and a member of the previous cluster brought back here could become a second primary.
	major := m.runningMajor(ctx)
	if major == 0 {
		return false, errors.New("this machine's database member (" + databaseMemberService + ") is not running. Start it first")
	}
	if major == previousDatabaseMajor {
		if err := m.previousAnswers(ctx); err != nil {
			return false, err
		}
	}
	if done, err := m.moved(ctx); err != nil {
		return false, err
	} else if done {
		// This machine may have been upgraded once and gone back. Its new volume is then of a cluster that is no more,
		// and a member that starts on it is refused by the one that serves. While it runs the previous major, no member uses it.
		if major == previousDatabaseMajor {
			if err := m.removeNewVolume(ctx); err != nil {
				return true, err
			}
		}
		m.say("the data is already in PostgreSQL %d; this machine's member copies it", databaseMajor)
		return true, nil
	}
	// A member of the new major that runs elsewhere has not gone back with the others. Its data is older than what serves
	// now, and it would answer in place of the member that is to be made here.
	left, err := m.members(ctx, databaseScope)
	if err != nil {
		return false, err
	}
	for _, member := range left {
		if member.Member != m.localName() {
			return false, fmt.Errorf("the database member %s still runs PostgreSQL %d and does not serve: go back to the previous release on its machine first, or start the machine that holds the primary", member.Member, databaseMajor)
		}
	}
	// Nothing is undone when there is no primary: another machine, now off, may hold data that has already moved.
	if err := m.leadHere(ctx); err != nil {
		return false, err
	}
	// Not sooner: that machine could not serve again if its lock were taken while it is off.
	if err := m.holdNewCluster(ctx); err != nil {
		return false, err
	}
	defer func() {
		if err == nil || dataMoved {
			return
		}
		// The time the command was given may be what ran out.
		back, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*databaseMoveStepTimeout)
		defer stop()
		if backErr := m.goBack(back); backErr != nil {
			err = fmt.Errorf("%w. ★ The database of the previous release could not be started again either (%v)", err, backErr)
		}
	}()
	if err := m.mark(databaseMoving); err != nil {
		return false, err
	}
	m.say("the Console takes no changes until the data has moved")
	if _, err := m.patroni(ctx, "", "pause", previousDatabaseScope, "--wait"); err != nil {
		return false, fmt.Errorf("the database cluster could not be paused: %w", err)
	}
	if err := m.closePrevious(ctx); err != nil {
		return false, err
	}
	counts, err := m.sql(ctx, "dsse", tableCountsSQL)
	if err != nil {
		return false, fmt.Errorf("the previous database could not be counted: %w", err)
	}
	if counts == "" {
		return false, errors.New("the previous database holds no table of this deployment")
	}
	extensions, err := m.ownExtensions(ctx)
	if err != nil {
		return false, fmt.Errorf("the extensions of the previous database could not be read: %w", err)
	}
	dump, err := os.CreateTemp(filepath.Dir(m.keepDir), "database-*.dump") // private to its owner
	if err != nil {
		return false, err
	}
	defer dump.Close()
	// It has no name from here on, so nothing is left of it whatever ends this run, a power cut included.
	if err := os.Remove(dump.Name()); err != nil {
		return false, err
	}
	if err := m.member(ctx, nil, dump, databaseDump...); err != nil {
		return false, fmt.Errorf("the previous database could not be written out: %w", err)
	}
	if err := dump.Sync(); err != nil {
		return false, err
	}
	if _, err := dump.Seek(0, io.SeekStart); err != nil {
		return false, err
	}

	// What an attempt that did not finish left of the new cluster is not data: nothing was ever served from it.
	if err := m.forgetNewCluster(ctx); err != nil {
		return false, err
	}
	if err := m.compose(ctx, false, nil, io.Discard, "rm", "-s", "-f", databaseMemberService); err != nil {
		return false, fmt.Errorf("the previous database could not be stopped: %w", err)
	}
	if err := m.removeNewVolume(ctx); err != nil {
		return false, err
	}
	m.say("PostgreSQL %d is starting", databaseMajor)
	if err := m.compose(ctx, false, nil, io.Discard, "up", "-d", "--no-deps", databaseMemberService); err != nil {
		return false, fmt.Errorf("PostgreSQL %d did not start: %w", databaseMajor, err)
	}
	if err := m.untilWithin(ctx, fmt.Sprintf("PostgreSQL %d did not become ready", databaseMajor), func(ctx context.Context) (bool, error) {
		members, err := m.members(ctx, databaseScope)
		return err == nil && leaderOf(members) == m.localName(), err
	}); err != nil {
		return false, err
	}
	password := unquotedEnv(m.env["PG_PASSWORD"])
	if password == "" {
		return false, errors.New("deployment.env has no PG_PASSWORD")
	}
	if _, err := m.sql(ctx, "postgres", "SET log_statement = 'none';\nSET log_min_duration_statement = -1;\nSET log_min_error_statement = 'panic';\n"+
		"CREATE ROLE dsse NOLOGIN PASSWORD '"+strings.ReplaceAll(password, "'", "''")+"';\n"+
		"CREATE DATABASE dsse OWNER dsse;\nGRANT pg_read_all_stats TO dsse;"); err != nil {
		return false, fmt.Errorf("the deployment's database could not be made: %w", err)
	}
	if extensions != "" {
		if _, err := m.sql(ctx, "dsse", extensions); err != nil {
			return false, fmt.Errorf("an extension the deployment uses could not be created in PostgreSQL %d: %w", databaseMajor, err)
		}
	}
	m.say("the data is being written into it")
	if err := m.member(ctx, dump, io.Discard, "pg_restore", "--exit-on-error", "--dbname=dsse"); err != nil {
		return false, fmt.Errorf("the data could not be written into PostgreSQL %d: %w", databaseMajor, err)
	}
	got, err := m.sql(ctx, "dsse", tableCountsSQL)
	if err != nil {
		return false, fmt.Errorf("the new database could not be counted: %w", err)
	}
	if got != counts {
		return false, fmt.Errorf("the new database does not hold what the previous one held: %s", firstCountThatDiffers(counts, got))
	}
	// The next machine's copy starts at a checkpoint. Left to the server's own pace, the first one takes minutes, and the
	// database has one place until it ends.
	if _, err := m.sql(ctx, "dsse", "ANALYZE;\nCHECKPOINT;"); err != nil {
		return false, err
	}
	if err := m.mark(databaseOpening); err != nil {
		return false, err
	}
	m.say("%d tables moved and compared", len(strings.Split(counts, "\n")))
	return true, m.open(ctx)
}

// closePrevious keeps every write out of the previous database before its contents are read. A read-only default does
// not: the control plane's driver begins its transactions READ WRITE, and what it was told is saved after the data was
// written out, a revoked device for one, would be missing from the new database with nothing to show it. The role
// itself is refused, and the sessions it has are ended until none is left.
func (m *databaseMove) closePrevious(ctx context.Context) error {
	if _, err := m.sql(ctx, "postgres", "ALTER ROLE dsse NOLOGIN;"); err != nil {
		return fmt.Errorf("the previous database could not be closed: %w", err)
	}
	none := 0
	return m.untilWithin(ctx, "sessions of the previous database did not end", func(ctx context.Context) (bool, error) {
		// A session that was signing in as the role was closed may show only on the next look.
		left, err := m.sql(ctx, "postgres", endSessionsSQL)
		if err != nil || left != "0" {
			none = 0
			return false, errors.Join(err, fmt.Errorf("%q left", left))
		}
		none++
		return none == 2, nil
	})
}

const endSessionsSQL = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE (datname = 'dsse' OR usename = 'dsse') AND pid <> pg_backend_pid();"

// open lets the deployment's role sign in to the new database. An answer that was lost may have been a yes, so it is
// asked again, never undone.
func (m *databaseMove) open(ctx context.Context) error {
	if err := m.untilWithin(ctx, "the new database holds the data and could not be opened", func(ctx context.Context) (bool, error) {
		_, err := m.sql(ctx, "postgres", "ALTER ROLE dsse LOGIN;")
		return err == nil, err
	}); err != nil {
		return err
	}
	return m.mark("")
}

// leadHere brings the previous cluster's leadership to this machine. Its member is the one about to be stopped, and
// a primary left on another machine would go on answering beside the new one.
func (m *databaseMove) leadHere(ctx context.Context) error {
	here := m.localName()
	members, err := m.members(ctx, previousDatabaseScope)
	if err != nil {
		return err
	}
	leader := leaderOf(members)
	if leader == "" {
		return errors.New("the deployment's database has no primary now. Bring it back first")
	}
	if leader == here {
		return nil
	}
	m.say("the database's primary moves from %s to this machine", leader)
	if _, err := m.patroni(ctx, "", "switchover", previousDatabaseScope, "--leader", leader, "--candidate", here, "--force"); err != nil {
		return fmt.Errorf("the database's primary could not be moved to this machine: %w", err)
	}
	return m.untilWithin(ctx, "the database's primary did not come to this machine", func(ctx context.Context) (bool, error) {
		members, err := m.members(ctx, previousDatabaseScope)
		return err == nil && leaderOf(members) == here, err
	})
}

// storeShell lets a shell in a member's container ask the consensus store, with what the member itself uses.
const storeShell = `export ETCDCTL_API=3 ETCDCTL_CACERT="$ETCD3_CACERT" ETCDCTL_CERT="$ETCD3_CERT" ETCDCTL_KEY="$ETCD3_KEY"; lock=/service/` + databaseScope + `/leader; ` +
	`store() { etcdctl --endpoints="$(echo "$ETCD3_HOSTS" | tr -d "\047 " | sed "s#[^,]*#$ETCD3_PROTOCOL://&#g")" "$@"; }; ` +
	`held() { [ "$(store get --print-value-only $lock)" = ` + databaseWentBack + ` ]; }; ` +
	`take() { printf "create(\"$lock\") = \"0\"\n\nput $lock ` + databaseWentBack + `\n\n\n" | store txn > /dev/null && held; }; `

// holdNewCluster takes the new cluster's leader lock for this move. A machine that once ran the new major and was off
// while the others went back holds older data on which the deployment's role may sign in; without the lock it would
// be a primary. From here until the new member has made its cluster, nothing takes writes on the new major.
func (m *databaseMove) holdNewCluster(ctx context.Context) error {
	return m.untilWithin(ctx, "another member holds the new database's leader lock", func(ctx context.Context) (bool, error) {
		// An empty holder is what a move that was cut short left; see forgetNewCluster.
		err := m.member(ctx, nil, io.Discard, "sh", "-c", storeShell+
			`held || take || { printf "value(\"$lock\") = \"\"\n\nput $lock `+databaseWentBack+`\n\n\n" | store txn > /dev/null && held; }`)
		return err == nil, err
	})
}

// forgetNewCluster removes what an earlier attempt left of the new cluster in the consensus store, and leaves the lock
// with an empty holder, in one step. To the cluster manager a lock with an empty holder means that there is no leader,
// so the new member makes a new cluster, and that is the one thing that takes the lock whatever it holds. A member
// that comes back with older data may only create the lock, which exists, and once the new cluster has its identity
// the cluster manager refuses that member for good.
func (m *databaseMove) forgetNewCluster(ctx context.Context) error {
	forget := ""
	for _, key := range []string{"initialize", "config", "status", "sync", "history", "failover", "failsafe"} {
		forget += "del /service/" + databaseScope + "/" + key + `\n`
	}
	if err := m.member(ctx, nil, io.Discard, "sh", "-c", storeShell+
		`printf "value(\"$lock\") = \"`+databaseWentBack+`\"\n\nput $lock \"\"\n`+forget+`\n\n" | store txn | grep -q SUCCESS`); err != nil {
		return fmt.Errorf("what an unfinished move left in the consensus store could not be removed: %w", err)
	}
	return nil
}

func (m *databaseMove) removeNewVolume(ctx context.Context) error {
	var said bytes.Buffer
	if err := m.run(ctx, m.dir, nil, io.Discard, &said, "volume", "rm", "-f", m.project+"_"+databaseVolume); err != nil {
		return fmt.Errorf("the PostgreSQL %d volume of an earlier attempt could not be removed: %w: %s", databaseMajor, err, lastLines(said.String(), 3))
	}
	return nil
}

// goBack starts the previous database again, from its own directory, and takes writes on it.
func (m *databaseMove) goBack(ctx context.Context) error {
	if m.runningMajor(ctx) != previousDatabaseMajor {
		if err := m.recreatePrevious(ctx); err != nil {
			return err
		}
	} else if err := m.previousAnswers(ctx); err != nil {
		return err
	}
	if err := m.untilWithin(ctx, "the previous database did not come back", func(ctx context.Context) (bool, error) {
		// Resuming a cluster that is not paused is refused by patronictl and is no failure here: the primary is asked.
		_, _ = m.patroni(ctx, "", "resume", previousDatabaseScope)
		err := m.compose(ctx, false, nil, io.Discard, databasePrimarySQL(m.dir, "postgres", openPreviousDatabaseSQL)...)
		return err == nil, err
	}); err != nil {
		return err
	}
	return m.mark("")
}

func (m *databaseMove) recreatePrevious(ctx context.Context) error {
	return m.compose(ctx, true, nil, io.Discard, "up", "-d", "--no-deps", "--force-recreate", databaseMemberService)
}

// previousAnswers makes the running container of the previous major usable. Power lost just after a container was
// made leaves its settings file empty, and the image does not write a file that exists: only a new container helps. It
// is the same member on the same directory, so nothing about who is the primary changes.
func (m *databaseMove) previousAnswers(ctx context.Context) error {
	if _, err := m.members(ctx, previousDatabaseScope); err == nil {
		return nil
	}
	if err := m.recreatePrevious(ctx); err != nil {
		return err
	}
	return m.untilWithin(ctx, "the previous database's member does not answer", func(ctx context.Context) (bool, error) {
		_, err := m.members(ctx, previousDatabaseScope)
		return err == nil, err
	})
}

// openPreviousDatabaseSQL is asked of whichever member takes writes: once resumed, the previous cluster chooses
// its primary among all its members. It fails on the new major, and does not wait for a second place, which may
// still be off.
var openPreviousDatabaseSQL = fmt.Sprintf("SET synchronous_commit = local; SELECT 1 / (current_setting('server_version_num')::int / 10000 = %d)::int; "+
	"ALTER ROLE dsse LOGIN;", previousDatabaseMajor)

// goBackToPreviousDatabase starts this machine's previous member, and opens the previous database: the two halves of
// going back. On several machines every upgraded one does the first before any does the second: the previous cluster
// was left paused, chooses its primary among its members, and what else runs on a machine waits for a database that
// takes writes. Opening is the same on every machine and may be done more than once.
//
// ★ IT IS OPENED ONLY WHILE THIS SIDE HOLDS THE NEW CLUSTER'S LEADER LOCK. One machine that goes back alone would
// otherwise give the deployment two databases, each taking changes the other does not have. Whether a machine can be
// reached from here is no answer, and neither is a list of members or a pause: a member may come back between the
// question and the opening. A member takes writes only with the lock, which it creates in the consensus store when
// there is none; the same creation is made here, without an expiry. The store grants one of the two, so once it is
// ours no member of the new major becomes primary, whenever it comes back. While the store does not answer nothing is
// opened. The next move goes on from the same lock.
func goBackToPreviousDatabase(dir, compose string) (start, open string) {
	script := storeShell + fmt.Sprintf(`none_left() { left=$(%[1]s list %[2]s -f json) && case "$left" in *Member*) echo "PostgreSQL %[3]d still runs on: $(echo "$left" | grep -o "\"Host\": \"[^\"]*\"" | cut -d\" -f4 | tr "\n" " ")- go back on every upgraded machine"; return 1;; "["*) ;; *) return 1;; esac; }; `+
		`until held || { none_left && take; }; do sleep 5; done; `+
		`until %[1]s resume %[4]s; PGPASSWORD="$PGPASSWORD_SUPERUSER" psql -X -q -v ON_ERROR_STOP=1 "%[5]s" -c "%[6]s" > /dev/null; do sleep 3; done`,
		patronictl, databaseScope, databaseMajor, previousDatabaseScope, databasePrimaryURL(dir, "postgres"), openPreviousDatabaseSQL)
	return fmt.Sprintf("%s up -d --no-deps %s", compose, databaseMemberService),
		fmt.Sprintf("%s exec -T -u postgres %s sh -c '%s'", compose, databaseMemberService, strings.ReplaceAll(script, "'", `'\''`))
}

// databaseOfItsMajor renders a deployment an earlier release made, and nobody has upgraded, with the major its data
// has: a restored one whose other machines are being joined, for instance. The template is this release's.
func databaseOfItsMajor(dir, compose string) string {
	if unquotedEnv(readDeploymentEnv(dir)["DSSE_POSTGRES_MAJOR"]) != fmt.Sprint(previousDatabaseMajor) {
		return compose
	}
	return strings.NewReplacer("      SCOPE: "+databaseScope+"\n", "      SCOPE: "+previousDatabaseScope+"\n",
		fmt.Sprintf("      PGVERSION: %d\n", databaseMajor), fmt.Sprintf("      PGVERSION: %d\n", previousDatabaseMajor),
		databaseVolume+":/home/postgres/pgdata", previousDatabaseVolume+":/home/postgres/pgdata",
		"\n  "+databaseVolume+":\n", "\n  "+previousDatabaseVolume+":\n").Replace(compose)
}

// movedTheDatabase says whether the files kept in keepDir run the previous major and dir's run this one. The compose
// files are asked, not the settings: they are what says which directory a member starts on.
func movedTheDatabase(dir, keepDir string) bool {
	return runsDatabase(keepDir, previousDatabaseScope, previousDatabaseVolume) && holdsTheDatabase(dir)
}

// holdsTheDatabase says whether this machine's files run a member of this release's cluster.
func holdsTheDatabase(dir string) bool { return runsDatabase(dir, databaseScope, databaseVolume) }

func runsDatabase(dir, scope, volume string) bool {
	body, err := os.ReadFile(filepath.Join(dir, composeFileName()))
	return err == nil && bytes.Contains(body, []byte("SCOPE: "+scope+"\n")) && bytes.Contains(body, []byte(volume+":/home/postgres/pgdata"))
}

func firstCountThatDiffers(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range w {
		if i >= len(g) || w[i] != g[i] {
			other := "nothing"
			if i < len(g) {
				other = g[i]
			}
			return fmt.Sprintf("%q was %q", w[i], other)
		}
	}
	return fmt.Sprintf("%d tables became %d", len(w), len(g))
}
