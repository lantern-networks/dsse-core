package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeCluster answers what `docker compose` would for a deployment's database: which major runs here, which
// cluster has which primary, and what each database holds.
type fakeCluster struct {
	running        int    // the major of this machine's member, 0 when none runs
	oldLeader      string // the previous cluster's primary
	newLeader      string
	lock           string // who holds the new cluster's leader lock before it has a primary
	aside          string // a member of the new cluster on another machine, with no primary
	paused, closed bool   // closed: the deployment's role may not sign in to the previous database
	sessions       int    // of the deployment, on the previous database
	newOpen        bool   // the deployment's role may sign in to the new database
	loseRows       bool
	emptySettings  bool   // power was lost just after the container was made
	emptied        bool   // the new volume holds nothing of an earlier attempt
	failOn         string // the first command that contains it fails, once
	did            []string
}

const here = "dsse-pg-region-a-a"

func (f *fakeCluster) run(_ context.Context, _ string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	line := strings.Join(args, " ")
	in := ""
	if stdin != nil {
		body, _ := io.ReadAll(stdin)
		in = string(body)
	}
	note := func(s string) { f.did = append(f.did, s) }
	if f.failOn != "" && strings.Contains(line+" "+in, f.failOn) {
		f.failOn = ""
		if strings.Contains(line, "pg_restore") {
			fmt.Fprint(stderr, "pg_restore: error: COPY failed\nDETAIL:  Failing row contains (a\na-secret).\nCONTEXT:  COPY t, line 1: \"a-secret\"\n")
		}
		return errors.New("exit status 1")
	}
	exec := strings.Contains(line, " exec ")
	if exec && f.running == 0 {
		return errors.New("service is not running")
	}
	if exec && f.emptySettings && strings.Contains(line, "patronictl") {
		return errors.New("postgres.yml does not contain a dict")
	}
	list := func(leader string) {
		if leader == "" {
			fmt.Fprint(stdout, "[]")
			return
		}
		fmt.Fprintf(stdout, `[{"Cluster":"x","Member":%q,"Role":"Leader","State":"running"}]`, leader)
	}
	switch {
	case strings.Contains(line, "held || take"):
		if f.newLeader != "" {
			return errors.New("the new cluster's primary holds the lock")
		}
		note("hold")
		f.lock = databaseWentBack
	case strings.Contains(line, "del /service/dsse-pg19/initialize"):
		if f.newOpen || f.lock != databaseWentBack {
			return errors.New("forgot a cluster whose lock is not held")
		}
		f.lock = "nobody"
	case strings.Contains(in, "FROM pg_extension"):
		fmt.Fprintln(stdout, "CREATE EXTENSION IF NOT EXISTS set_user WITH SCHEMA public;")
		if !strings.Contains(line, "template1") {
			fmt.Fprintln(stdout, "CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;")
		}
	case strings.HasPrefix(in, "CREATE EXTENSION"):
		if f.running != 19 || strings.Contains(in, "set_user") {
			return errors.New("not the deployment's own, or not the new database")
		}
		note("extension")
	case strings.Contains(line, "postgres --version"):
		fmt.Fprintf(stdout, "postgres (PostgreSQL) %d.0", f.running)
	case strings.Contains(line, "list dsse-pg19") && f.aside != "":
		fmt.Fprintf(stdout, `[{"Cluster":"x","Member":%q,"Role":"Replica","State":"running"}]`, f.aside)
	case strings.Contains(line, "list dsse-pg19"):
		list(f.newLeader)
	case strings.Contains(line, "list dsse "):
		list(f.oldLeader)
	case strings.Contains(line, "switchover dsse"):
		note("switchover")
		f.oldLeader = here
	case strings.Contains(line, "pause dsse"):
		note("pause")
		f.paused = true
	case strings.Contains(line, "resume dsse"):
		f.paused = false
	case strings.Contains(line, "ALTER ROLE dsse LOGIN"):
		if !strings.Contains(line, "target_session_attrs=read-write") {
			return errors.New("asked of this machine's member, and another may be the primary")
		}
		if f.running != 18 || f.paused {
			return errors.New("division by zero")
		}
		f.closed = false
	case strings.Contains(line, "target_session_attrs=read-write"):
		if f.newOpen {
			fmt.Fprint(stdout, "19 true")
		} else if f.newLeader != "" {
			fmt.Fprint(stdout, "19 false")
		} else {
			fmt.Fprint(stdout, "18 true")
		}
	case strings.Contains(line, "pg_dump"):
		if !f.closed || f.sessions != 0 || !f.paused || f.running != 18 {
			return errors.New("written out while it could change")
		}
		if !strings.Contains(line, "--exclude-schema=metric_helpers") || !strings.Contains(line, "--exclude-extension=*") {
			return errors.New("wrote out the image's own helpers")
		}
		note("dump")
		fmt.Fprint(stdout, "the data")
	case strings.Contains(line, "pg_restore"):
		if in != "the data" || f.running != 19 || f.newOpen {
			return errors.New("not the data, or not where it belongs")
		}
		note("restore")
	case strings.Contains(line, " rm -s -f dsse-postgres-a"):
		note("stop")
		f.running, f.oldLeader = 0, ""
	case strings.HasPrefix(line, "volume rm"):
		if !strings.HasSuffix(line, " dsse_pg19-a") {
			return errors.New("removed another volume: " + line)
		}
		if f.running == 19 {
			return errors.New("volume is in use")
		}
		f.emptied = true
	case strings.Contains(line, "up -d --no-deps --force-recreate dsse-postgres-a"):
		if !strings.Contains(line, "/upgrade-kept/") {
			return errors.New("the previous database was started from this release's files")
		}
		note("previous again")
		f.emptySettings = false
		f.running, f.oldLeader, f.newLeader = 18, here, ""
	case strings.Contains(line, "up -d --no-deps dsse-postgres-a"):
		note("start 19")
		if f.running != 19 && f.lock != "nobody" {
			return errors.New("the new member does not make a cluster, or an older member may become the primary first")
		}
		f.running, f.newLeader = 19, here
	case strings.Contains(line, "psql"):
		switch {
		case strings.Contains(in, "ALTER ROLE dsse NOLOGIN"):
			note("closed")
			f.closed, f.sessions = true, 3
		case strings.Contains(in, "pg_terminate_backend"):
			if !f.closed {
				return errors.New("ended sessions that sign in again")
			}
			fmt.Fprintln(stdout, f.sessions)
			if f.sessions > 0 {
				f.sessions--
			}
		case strings.Contains(in, "query_to_xml"):
			rows := "public.a 3\npublic.b 5"
			if f.running == 19 && f.loseRows {
				rows = "public.a 3\npublic.b 4"
			}
			fmt.Fprintln(stdout, rows)
		case strings.Contains(in, "CREATE ROLE dsse NOLOGIN"):
			note("role that cannot sign in")
		case strings.Contains(in, "ALTER ROLE dsse LOGIN"):
			note("open")
			f.newOpen = true
		}
	default:
		return errors.New("not expected: " + line)
	}
	return nil
}

func machineWithDatabase(t *testing.T) string {
	t.Helper()
	dir := installedMachine(t, true)
	path := filepath.Join(dir, "deployment.env")
	body, _ := os.ReadFile(path)
	body = append(body, []byte("DSSE_PG_A_NAME='"+here+"'\nPG_PASSWORD='it''s'\n")...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, composeFileName()), []byte(databaseOfItsMajor(dir, composeDatabaseWith("")+"volumes:\n  pg19-a:\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func upgradeTheDatabase(t *testing.T, dir string, cluster *fakeCluster) (code int, out, errs string) {
	t.Helper()
	rec := &recordedUpgrade{}
	deps := rec.deps(composeDatabaseWith("") + "volumes:\n  pg19-a:\n")
	deps.run = cluster.run
	var stdout, stderr bytes.Buffer
	code = runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestAnUpgradeMovesTheDataToTheNewMajor(t *testing.T) {
	for _, leader := range []string{here, "dsse-pg-region-b-a"} {
		dir := machineWithDatabase(t)
		f := &fakeCluster{running: 18, oldLeader: leader}
		code, out, errs := upgradeTheDatabase(t, dir, f)
		want := "hold,pause,closed,dump,stop,start 19,role that cannot sign in,extension,restore,open"
		if leader != here {
			want = "switchover," + want
		}
		if code != 0 || strings.Join(f.did, ",") != want {
			t.Fatalf("exit %d: %s\n%s\n%v", code, out, errs, f.did)
		}
		env, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
		if env["DSSE_POSTGRES_MAJOR"] != "19" {
			t.Errorf("major %q", env["DSSE_POSTGRES_MAJOR"])
		}
		if !strings.Contains(out, "what was changed since is not in it") {
			t.Errorf("going back does not say what it loses: %s", out)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "upgrade-kept", "*.dump")); len(left) != 0 {
			t.Errorf("the written-out data was left behind: %v", left)
		}
		if last := strings.LastIndex(out, "--env-file deployment.env up -d\n"); last < strings.Index(out, "resume dsse") {
			t.Errorf("the services that wait for the database are started before it takes writes: %s", out)
		}
		if !strings.Contains(out, "resume dsse") || !strings.Contains(out, "ALTER ROLE dsse LOGIN") {
			t.Errorf("the way back does not open the previous database: %s", out)
		}
	}
}

// Whatever fails before the new database is opened, the previous one serves again and the files are its own.
func TestAMoveThatFailsLeavesThePreviousDatabaseServing(t *testing.T) {
	for _, at := range []string{"pause dsse", "dsse NOLOGIN;", "query_to_xml", "pg_dump", "del /service/dsse-pg19/initialize", " rm -s -f",
		"volume rm", "up -d --no-deps dsse-postgres-a", "CREATE ROLE", "CREATE EXTENSION IF", "pg_restore", "ANALYZE", "rows lost"} {
		dir := machineWithDatabase(t)
		before, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
		f := &fakeCluster{running: 18, oldLeader: here, failOn: at, loseRows: at == "rows lost"}
		code, _, errs := upgradeTheDatabase(t, dir, f)
		if code == 0 || f.running != 18 || f.paused || f.closed || f.newOpen || f.oldLeader != here {
			t.Errorf("%s: exit %d, %+v\n%s", at, code, f, errs)
		}
		if strings.Contains(errs, "a-secret") {
			t.Errorf("%s: a row of the database is shown: %s", at, errs)
		}
		after, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
		if !bytes.Equal(before, after) || !runsDatabase(dir, previousDatabaseScope, previousDatabaseVolume) {
			t.Errorf("%s: the previous files are not back", at)
		}
		if _, unfinished := readUpgradeUnfinished(dir); unfinished {
			t.Errorf("%s: an upgrade that changed nothing is recorded as unfinished", at)
		}
		f.loseRows = false
		if code, _, errs := upgradeTheDatabase(t, dir, f); code != 0 || !f.newOpen {
			t.Errorf("%s: run again: exit %d %s", at, code, errs)
		}
	}
}

// A machine that lost power in the middle has the new release's files, and no database that serves.
func TestAMoveCutShortStartsAgainFromThePreviousDatabase(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 18, oldLeader: here}
	rec := &recordedUpgrade{}
	deps := rec.deps(composeDatabaseWith("") + "volumes:\n  pg19-a:\n")
	deps.run = func(ctx context.Context, d string, in io.Reader, out, errs io.Writer, args ...string) error {
		if strings.Contains(strings.Join(args, " "), "pg_restore") {
			panic("power lost")
		}
		return f.run(ctx, d, in, out, errs, args...)
	}
	func() {
		defer func() { _ = recover() }()
		runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, io.Discard, io.Discard)
	}()
	if left, _ := filepath.Glob(filepath.Join(dir, "upgrade-kept", "*.dump")); len(left) != 0 {
		t.Errorf("the database that was written out is left behind: %v", left)
	}
	f.did = nil
	code, out, errs := upgradeTheDatabase(t, dir, f)
	if code != 0 || !f.newOpen || len(f.did) == 0 || f.did[0] != "previous again" {
		t.Fatalf("exit %d: %s\n%s\n%v", code, out, errs, f.did)
	}
}

// Cut short while it was being opened, the new database may already have taken a write: it is opened, not undone.
func TestAMoveCutShortWhileOpeningGoesForward(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 18, oldLeader: here}
	rec := &recordedUpgrade{}
	deps := rec.deps(composeDatabaseWith("") + "volumes:\n  pg19-a:\n")
	deps.run = func(ctx context.Context, d string, in io.Reader, out, errs io.Writer, args ...string) error {
		err := f.run(ctx, d, in, out, errs, args...)
		if f.newOpen {
			panic("power lost") // the role was opened and the command never heard so
		}
		return err
	}
	func() {
		defer func() { _ = recover() }()
		runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, io.Discard, io.Discard)
	}()
	if u, _ := readUpgradeUnfinished(dir); u.Database != databaseOpening {
		t.Fatalf("the record says %q", u.Database)
	}
	f.did = nil
	if code, _, errs := upgradeTheDatabase(t, dir, f); code != 0 || f.running != 19 || strings.Join(f.did, ",") != "start 19,open" {
		t.Fatalf("exit %d: %s\n%v", code, errs, f.did)
	}
}

// Without a record that this machine was moving the data, a member that is not running is not brought back from the
// previous directory: the data may have moved on another machine.
// The release that finishes a move need not be the one that began it: a corrected one may.
func TestAnotherReleaseFinishesAMoveThatWasCutShort(t *testing.T) {
	for _, at := range []string{"pull", "pause dsse", "pg_restore", "ALTER ROLE dsse LOGIN"} {
		dir := machineWithDatabase(t)
		f := &fakeCluster{running: 18, oldLeader: here}
		derived := composeDatabaseWith("") + "volumes:\n  pg19-a:\n"
		deps := (&recordedUpgrade{}).deps(derived)
		lost := func(in string, args []string) {
			if strings.Contains(strings.Join(args, " ")+in, at) {
				panic("power lost")
			}
		}
		compose := deps.compose
		deps.compose = func(ctx context.Context, d string, out io.Writer, args ...string) error {
			lost("", args)
			return compose(ctx, d, out, args...)
		}
		deps.run = func(ctx context.Context, d string, in io.Reader, out, errs io.Writer, args ...string) error {
			body := ""
			if in != nil {
				raw, _ := io.ReadAll(in)
				body = string(raw)
			}
			lost(body, args)
			return f.run(ctx, d, strings.NewReader(body), out, errs, args...)
		}
		func() {
			defer func() { _ = recover() }()
			runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, io.Discard, io.Discard)
			t.Fatalf("%s: not cut short", at)
		}()
		corrected := upgradeManifest(t, t.TempDir(), 19)
		body, _ := os.ReadFile(corrected)
		other := strings.NewReplacer("newrevision", "corrected", newDigest, strings.Repeat("c", 64)).Replace(string(body))
		if err := os.WriteFile(corrected, []byte(other), 0o600); err != nil {
			t.Fatal(err)
		}
		again := (&recordedUpgrade{}).deps(derived)
		again.run = f.run
		var out, errs bytes.Buffer
		if code := runUpgrade(upgradeInput{Dir: dir, Manifest: corrected, Timeout: time.Minute}, again, &out, &errs); code != 0 || !f.newOpen || f.running != 19 {
			t.Errorf("%s: exit %d, %+v\n%s", at, code, f, errs.String())
		}
		if !strings.Contains(out.String(), "resume dsse") {
			t.Errorf("%s: going back does not lead to the previous major: %s", at, out.String())
		}
	}
}

// Services that fail to be replaced after the data moved: the way back it names must not wait for ever on one machine.
func TestAFailureAfterTheMoveNamesTheTwoStepsOnSeveralMachines(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 18, oldLeader: here}
	deps := (&recordedUpgrade{}).deps(composeDatabaseWith("") + "volumes:\n  pg19-a:\n")
	deps.run = f.run
	compose := deps.compose
	deps.compose = func(ctx context.Context, d string, out io.Writer, args ...string) error {
		if strings.Contains(strings.Join(args, " "), "--remove-orphans") {
			return errors.New("exit status 1")
		}
		return compose(ctx, d, out, args...)
	}
	var errs bytes.Buffer
	code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, io.Discard, &errs)
	first, then := strings.Index(errs.String(), "First, on each of them"), strings.Index(errs.String(), "Then, on each of them")
	if code == 0 || first < 0 || then < first || strings.Contains(errs.String()[first:then], "resume dsse") {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
}

// The printed script itself is run, against a stand-in for the consensus store: the members it shows to each question
// in turn, and who holds the new cluster's leader lock.
func TestThePreviousDatabaseIsOpenedOnlyWithTheNewClustersLock(t *testing.T) {
	const member = `[{"Cluster": "dsse-pg19", "Member": "b", "Host": "node-b:15433", "Role": "Replica", "State": "running"}]`
	for name, c := range map[string]struct {
		answers []string // the last one for ever; "" is a store that does not answer
		race    bool     // a member takes the lock after the first empty answer, and leaves later
		held    bool     // another machine went back before
		says    string
	}{
		"no member":              {answers: []string{"[]"}},
		"a member, then none":    {answers: []string{member, member, "[]"}, says: "node-b:15433"},
		"no answer, then none":   {answers: []string{"", "", "[]"}},
		"no answer, then member": {answers: []string{"", member, "[]"}, says: "node-b:15433"},
		"a member is faster":     {answers: []string{"[]", member, "[]"}, race: true, says: "node-b:15433"},
		"the second machine":     {answers: []string{member}, held: true},
	} {
		dir := t.TempDir()
		write := func(name, body string, mode os.FileMode) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
				t.Fatal(err)
			}
		}
		for i, a := range c.answers {
			write(fmt.Sprint(i+1), a, 0o600)
		}
		if c.race {
			write("race", "", 0o600)
		}
		if c.held {
			write("lock", databaseWentBack+"\n", 0o600)
		}
		for n, body := range map[string]string{
			"docker": `while [ "$1" != -c ]; do shift; done; exec sh -c "$2"`,
			"sleep":  "exit 0",
			"psql":   `echo "open $(cat lock)" >> log`,
			"etcdctl": `[ "$1" = --endpoints=https://a:1,https://b:2 ] || exit 1
case "$*" in
*" get "*) cat lock 2>/dev/null; exit 0;;
*" txn") q=$(cat); case "$q" in 'create("/service/dsse-pg19/leader") = "0"'*"put /service/dsse-pg19/leader gone-back") ;; *) echo "bad: $q" >> log; exit 1;; esac
  [ -e race ] && { rm race; echo b > lock; }
  if [ -e lock ]; then echo FAILURE; else echo gone-back > lock; echo SUCCESS; fi;;
esac`,
			"patronictl": fmt.Sprintf(`case "$*" in
*" list "*) n=$(($(cat n 2>/dev/null || echo 0)+1)); [ $n -gt %[1]d ] && n=%[1]d; echo $n > n; [ $n -gt 2 ] && [ "$(cat lock 2>/dev/null)" = b ] && rm lock; [ -s $n ] || exit 1; cat $n;;
*" resume dsse") echo "resume $(cat lock)" >> log;; *) echo "bad: $*" >> log;; esac`, len(c.answers)),
		} {
			write(n, "#!/bin/sh\n"+body+"\n", 0o700)
		}
		_, open := goBackToPreviousDatabase(dir, "docker compose")
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, "sh", "-c", open)
		cmd.Dir, cmd.Env = dir, []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "ETCD3_PROTOCOL=https", "ETCD3_HOSTS='a:1','b:2'"}
		out, err := cmd.CombinedOutput()
		stop()
		log, _ := os.ReadFile(filepath.Join(dir, "log"))
		if err != nil || !strings.Contains(string(out), c.says) || string(log) != "resume gone-back\nopen gone-back\n" {
			t.Errorf("%s: %v\n%s\n%s", name, err, out, log)
		}
	}
}

func TestAMoveIsNotMadeWhileAnotherMachineRunsTheNewMajorAside(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 18, oldLeader: here, aside: "dsse-pg-region-c-a"}
	if code, _, errs := upgradeTheDatabase(t, dir, f); code == 0 || !strings.Contains(errs, "dsse-pg-region-c-a still runs PostgreSQL 19") || f.running != 18 || f.closed {
		t.Fatalf("exit %d, %+v\n%s", code, f, errs)
	}
}

func TestAMemberThatIsNotRunningIsNotStartedFromThePreviousDirectory(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 0}
	if code, _, errs := upgradeTheDatabase(t, dir, f); code == 0 || len(f.did) != 0 || !strings.Contains(errs, "is not running") {
		t.Fatalf("exit %d: %s\n%v", code, errs, f.did)
	}
}

func TestALaterMachineJoinsTheDatabaseThatMoved(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 18, newLeader: "dsse-pg-region-b-a", newOpen: true}
	if code, out, errs := upgradeTheDatabase(t, dir, f); code != 0 || len(f.did) != 0 {
		t.Fatalf("exit %d: %s\n%s\n%v", code, out, errs, f.did)
	} else if !f.emptied {
		t.Error("the member joins on a volume that an earlier upgrade of this machine left")
	} else if first, then := strings.Index(out, "First, on each of them"), strings.Index(out, "Then, on each of them"); first < 0 || then < first ||
		strings.Contains(out[first:then], "resume dsse") || !strings.Contains(out[then:], "PostgreSQL 19 still runs on") {
		t.Errorf("several machines are not told to start every previous member before one opens the database: %s", out)
	}
}

func TestAMemberWhoseSettingsWereLostWithThePowerIsMadeAgain(t *testing.T) {
	f := &fakeCluster{running: 18, oldLeader: here, emptySettings: true}
	code, out, errs := upgradeTheDatabase(t, machineWithDatabase(t), f)
	if code != 0 || !f.newOpen || f.did[0] != "previous again" {
		t.Fatalf("exit %d: %s\n%s\n%v", code, out, errs, f.did)
	}
}

// Neither cluster has a primary: the machine that holds the moved data may be off. Nothing is moved from here.
func TestAMoveIsNotMadeWithoutAPrimary(t *testing.T) {
	dir := machineWithDatabase(t)
	f := &fakeCluster{running: 18, paused: true, closed: true}
	if code, _, errs := upgradeTheDatabase(t, dir, f); code == 0 || len(f.did) != 0 || !strings.Contains(errs, "no primary") {
		t.Fatalf("exit %d: %s\n%v", code, errs, f.did)
	}
	if !f.paused || !f.closed {
		t.Error("the previous database was opened while the data may already be in the new one")
	}
}

func TestAnUpgradeRefusesAComposeFileThatKeepsThePreviousDatabase(t *testing.T) {
	dir := machineWithDatabase(t)
	rec := &recordedUpgrade{}
	f := &fakeCluster{running: 18, oldLeader: here}
	deps := rec.deps("")
	deps.run = f.run
	var errs bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, io.Discard, &errs); code == 0 ||
		len(f.did)+len(rec.composed) != 0 || !strings.Contains(errs.String(), "edited by hand") {
		t.Fatalf("%s %v", errs.String(), rec.composed)
	}
	if env, _ := readEnvFile(filepath.Join(dir, "deployment.env")); env["DSSE_POSTGRES_MAJOR"] != "18" {
		t.Error("the settings were left changed")
	}
}

// Asked for a second place before there is one, the database would answer no write: the machine that moved the data
// leaves that to the next one.
func TestTheFirstOfThreeMachinesDoesNotWaitForASecondPlace(t *testing.T) {
	dir := machineWithDatabase(t)
	path := filepath.Join(dir, "deployment.env")
	body, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(body, []byte("DSSE_LOG_STORE_MEMBERS='1=a,2=b,3=c'\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeCluster{running: 18, oldLeader: here}
	rec := &recordedUpgrade{}
	deps := rec.deps(composeDatabaseWith("") + "volumes:\n  pg19-a:\n")
	deps.run = f.run
	var out, errs bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute}, deps, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if strings.Contains(strings.Join(rec.composed, "\n"), "synchronous_mode") || !strings.Contains(out.String(), "one place until the next machine") {
		t.Errorf("%v\n%s", rec.composed, out.String())
	}
}
