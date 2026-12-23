package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// restore.go — `dsse-install -restore`: a deployment made again from a backup, on its first machine: the same
// machine, or a new one the deployment's name now leads to.
//
// It works on an empty directory and a machine with none of the deployment's volumes: the same place a
// deployment is first made. It reads the whole backup before it writes anything, puts the deployment's files
// back, starts only the database, puts the database back at the moment the backup shows, records the restore,
// and then starts everything. The control plane does the rest itself (after_a_restore.go in dsse-edge): it
// closes what the backup brought back before it serves.
//
// A deployment of one machine is finished here. A deployment of several is finished once the other machines
// have joined the way they first did (dsse-install -order), because the control plane writes only with every
// planned member present; then -restore-finish completes it.

type restoreInput struct {
	Backup  string
	KeyFile string
	Dir     string
	Timeout time.Duration
	// Finish waits for the control plane to finish the restore and makes the installer's credentials again.
	Finish bool
	// Addresses are the -restore-address values: the machines whose address is another one now, as OLD=NEW.
	Addresses []string
}

type restoreDeps struct {
	// run runs `docker <args>` for the deployment directory with the given stdin, stdout and stderr.
	run   func(ctx context.Context, dir string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error
	now   func() time.Time
	pause func(ctx context.Context, d time.Duration)
	// newID names the restore.
	newID func() string
	// remint makes the installer's two credentials again once the control plane is ready.
	remint func(ctx context.Context, dir string) error
	// capabilities asks a binary in an image what it does (dsse-edge -capabilities).
	capabilities imageCapabilitiesFunc
	// publishRevocationLists starts publishing the deployment's revocation lists on this machine, as the order's
	// step does when the deployment is first made (publishRestoredRevocationLists).
	publishRevocationLists func(ctx context.Context, dir string, plan *Plan, out io.Writer) error
	// interfaces is this machine's addresses.
	interfaces func() ([]net.Addr, error)
}

const restoreProject = "dsse"

func runRestore(in restoreInput, deps restoreDeps, stdout, stderr io.Writer) int {
	fail := func(format string, args ...any) int {
		fmt.Fprintf(stderr, "dsse-install -restore: "+format+"\n", args...)
		return 1
	}
	dir, err := filepath.Abs(strings.TrimSpace(in.Dir))
	if err != nil || strings.TrimSpace(in.Dir) == "" {
		return fail("-dir names the directory the deployment is put back into")
	}
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if in.Finish {
		return finishRestore(ctx, dir, deps, stdout, fail)
	}
	key, err := readBackupKey(strings.TrimSpace(in.KeyFile))
	if err != nil {
		return fail("%v", err)
	}
	backup := strings.TrimSpace(in.Backup)

	// 1. Read the whole backup before writing anything: a backup that is cut, altered or sealed under another
	// key is refused here, with nothing changed.
	fmt.Fprintf(stdout, "[1/6] read the whole backup ... ")
	manifest, err := checkBackupFile(backup, key)
	if err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("%v", err)
	}
	fmt.Fprintf(stdout, "done — taken at %s, %d files and the database\n", manifest.BackupTakenAt.Format(time.RFC3339), manifest.Files)
	fmt.Fprintf(stdout, "      The deployment comes back as it stood at that moment. Everything after it is undone — also the\n"+
		"      administrators and devices removed since: remove them again once it is back.\n")

	// 2. The same place a deployment is first made: an empty directory, and none of its volumes. Volumes left
	// by an earlier deployment would be used as they are — its database instead of the backup's.
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fail("%s is not empty. Put the deployment back into an empty directory; move the earlier one aside first", dir)
	} else if err != nil && !os.IsNotExist(err) {
		return fail("%v", err)
	}
	var volumes bytes.Buffer
	if err := deps.run(ctx, "", nil, &volumes, io.Discard, "volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+restoreProject); err != nil {
		return fail("could not ask Docker which volumes exist (%v)", err)
	}
	if left := strings.Fields(volumes.String()); len(left) > 0 {
		return fail("this machine still holds volumes of a deployment (%s). They would be used instead of the backup. "+
			"Once nothing of the earlier deployment is needed, remove them (docker compose -p %s down -v in its directory, "+
			"or docker volume rm), then run this again", strings.Join(left, ", "), restoreProject)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail("%v", err)
	}

	// 3. The deployment's files. The directory was empty: what a failure leaves is taken out again, so the
	// restore can be run again into it.
	fmt.Fprintf(stdout, "[2/6] put the deployment's files back ... ")
	written, err := restoreDeploymentFiles(backup, key, dir, manifest.Directories)
	if err != nil {
		fmt.Fprintf(stdout, "failed\n")
		removeWhatARestoreWrote(dir)
		return fail("%v", err)
	}
	fmt.Fprintf(stdout, "done — %d files\n", written)
	moved, err := placeRestoredAddresses(dir, in.Addresses, deps.interfaces)
	if err != nil {
		removeWhatARestoreWrote(dir)
		return fail("%v. Nothing was started", err)
	}
	for _, from := range sortedKeysOf(moved) {
		fmt.Fprintf(stdout, "      %s is now %s\n", from, moved[from])
	}
	// The control plane the backup names must close what the backup brings back before it serves; one that
	// does not would serve it the moment it starts. Asked before anything starts, of what compose will start:
	// the same files, the same environment, the same project as the steps below.
	resolved := func(ctx context.Context) ([]byte, error) {
		var out, errs bytes.Buffer
		if err := deps.run(ctx, dir, nil, &out, &errs, "compose", "-p", restoreProject, "--env-file", "deployment.env",
			"config", "--format", "json"); err != nil {
			return nil, fmt.Errorf("%v: %s", err, lastLines(errs.String(), 5))
		}
		return out.Bytes(), nil
	}
	if err := requireARestoreAwareControlPlane(ctx, dir, resolved, deps.capabilities); err != nil {
		removeWhatARestoreWrote(dir)
		return fail("%v. Nothing was started. Restore this backup with its control plane set to a release that does "+
			"(DSSE_IMAGE in deployment.env, and any other image docker-compose.override.yml names for these services)", err)
	}

	compose := func(out io.Writer, stdin io.Reader, args ...string) error {
		var errs bytes.Buffer
		err := deps.run(ctx, dir, stdin, out, &errs, append([]string{"compose", "-p", restoreProject, "--env-file", "deployment.env"}, args...)...)
		if err != nil {
			return fmt.Errorf("%v: %s", err, lastLines(errs.String(), 10))
		}
		return nil
	}

	// 4. The database alone, made and empty.
	fmt.Fprintf(stdout, "[3/6] start the database ... ")
	if err := compose(io.Discard, nil, "up", "-d", "dsse-postgres-init"); err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the database did not start (%v)", err)
	}
	if err := waitForDatabaseInit(ctx, compose, deps); err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("%v", err)
	}
	fmt.Fprintf(stdout, "done\n")

	// 5. The database as the backup shows it, and the record that it was restored.
	fmt.Fprintf(stdout, "[4/6] put the database back ... ")
	dump, closeDump, err := openBackupEntry(backup, key, backupDatabaseEntry)
	if err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("%v", err)
	}
	err = compose(io.Discard, dump, "exec", "-T", "-u", "postgres", "dsse-postgres-a",
		"pg_restore", "--clean", "--if-exists", "--exit-on-error", "--dbname=dsse")
	closeDump()
	if err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the database could not be put back (%v)", err)
	}
	id := deps.newID()
	if err := compose(io.Discard, nil, "exec", "-T", "-u", "postgres", "dsse-postgres-a",
		"psql", "-v", "ON_ERROR_STOP=1", "--dbname=dsse", "-c", restoreRecordSQL(id, manifest.BackupTakenAt)); err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the restore could not be recorded (%v). Do not start the control plane on this database: "+
			"it would serve what the backup brought back", err)
	}
	fmt.Fprintf(stdout, "done — restore %s\n", id)

	// 6. Everything else. The control plane closes what the backup brought back before it serves.
	fmt.Fprintf(stdout, "[5/6] start the deployment ... ")
	if err := compose(io.Discard, nil, "up", "-d"); err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the deployment's services did not start (%v)", err)
	}
	fmt.Fprintf(stdout, "done\n")

	machines := 1
	plan, planErr := LoadPlan(filepath.Join(dir, installPlanFile))
	if planErr == nil {
		machines = 0
		for _, r := range plan.Regions {
			machines += len(r.Machines)
		}
	}
	joinThem := fmt.Sprintf("Join them the way they first joined: run the steps of `dsse-install -order -plan %s -dir %s` for the other\n"+
		"      machines (carry, copy, start, database member, quorum), skipping the steps that make authorities, the\n"+
		"      first administrator and the revocation lists — they came back with the backup or were published above. Then run:\n\n"+
		"        dsse-install -restore-finish -dir %s\n", filepath.Join(dir, installPlanFile), dir, dir)

	// ★★ THE REVOCATION LISTS ARE PUBLISHED BY THIS MACHINE, NOT BY THE DEPLOYMENT'S DIRECTORY (2026-12-06, a lab
	// restored onto new machines). Every certificate this deployment issues names where its revocation list is
	// published, and the publisher is a program and three systemd units outside the directory: the order's step
	// installs them on the founding machine, and a backup — which carries the directory — does not. Restored onto
	// a new machine, the deployment came back with nothing answering those addresses, and Windows, which checks
	// revocation, refused every inspected site as RevocationStatusUnknown. So the restore does that step itself.
	if planErr == nil && len(plan.DeploymentCRLOrigins) > 0 {
		fmt.Fprintf(stdout, "      publish this deployment's revocation lists on this machine ... ")
		var said bytes.Buffer
		if err := deps.publishRevocationLists(ctx, dir, plan, &said); err != nil {
			fmt.Fprintf(stdout, "failed\n")
			then := fmt.Sprintf("dsse-install -restore-finish -dir %s", dir)
			if machines > 1 {
				then = joinThem
			}
			return fail("the revocation lists this deployment's certificates name are not published (%v: %s). Until "+
				"they are, a device that checks revocation (Windows) refuses every inspected site. They are published "+
				"by services outside the deployment's directory, which a backup does not carry. Run on this machine:\n\n"+
				"  %s\n\nThen go on: %s", err, lastLines(said.String(), 5), deploymentCRLStepCommand(dir), then)
		}
		fmt.Fprintf(stdout, "done\n")
	}
	if machines > 1 {
		fmt.Fprintf(stdout, "[6/6] this deployment has %d machines. Its control plane finishes the restore once every one has joined.\n"+
			"      %s", machines, joinThem)
		return 0
	}
	return finishRestore(ctx, dir, deps, stdout, fail)
}

// publishRestoredRevocationLists writes the revocation-list services for the directory the deployment is now in —
// with the same writer that wrote them when it was made — and runs the order's step that installs the publisher
// and starts them. It writes them again rather than using the copies the backup brought: those name the
// directory they were written for.
func publishRestoredRevocationLists(ctx context.Context, dir string, plan *Plan, out io.Writer,
	sh func(ctx context.Context, dir, script string, out io.Writer) error) error {
	auth, err := loadAuthorities(dir)
	if err != nil {
		return fmt.Errorf("read the deployment's root: %w", err)
	}
	previous := mintingPlan
	mintingPlan = plan
	err = writeIssuedDeploymentCRLServices(dir, auth, plan.DeploymentCRLOrigins)
	mintingPlan = previous
	if err != nil {
		return fmt.Errorf("write the services that publish them: %w", err)
	}
	return sh(ctx, dir, deploymentCRLStepCommand(dir), out)
}

// finishRestore waits for the control plane to finish the restore, then makes the installer's credentials
// again: the first stage of the restore revoked every API token, the installer's two among them.
func finishRestore(ctx context.Context, dir string, deps restoreDeps, stdout io.Writer, fail func(string, ...any) int) int {
	fmt.Fprintf(stdout, "[6/6] wait for the control plane to finish the restore ... ")
	for {
		var out, errs bytes.Buffer
		err := deps.run(ctx, dir, nil, &out, &errs, "compose", "-p", restoreProject, "--env-file", "deployment.env",
			"exec", "-T", "-u", "postgres", "dsse-postgres-a", "psql", "-tA", "--dbname=dsse", "-c",
			"SELECT count(*) FROM deployment_restores WHERE completed_at IS NULL")
		if err == nil && strings.TrimSpace(out.String()) == "0" {
			break
		}
		if ctx.Err() != nil {
			fmt.Fprintf(stdout, "failed\n")
			return fail("the control plane has not finished the restore. Look at its log: it says what it could not close")
		}
		deps.pause(ctx, 5*time.Second)
	}
	fmt.Fprintf(stdout, "done\n")
	fmt.Fprintf(stdout, "      make the installer's credentials again ... ")
	if err := deps.remint(ctx, dir); err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the installer's credentials could not be made again (%v)", err)
	}
	fmt.Fprintf(stdout, "done\n\n")
	fmt.Fprintf(stdout, "The deployment is back at the moment the backup was taken. Everything after that moment was closed:\n"+
		"every user and administrator signs in again, enrolment tokens, recovery codes, invitations and connector Site\n"+
		"secrets are issued again, and devices enrolled after the backup are installed again. Administrative changes made\n"+
		"after the backup are not in it — administrators and devices removed since are back: remove them again now.\n"+
		"The Console says when the backup was taken.\n")
	return 0
}

// restoreRecordSQL creates the record table when the backup predates it and records this restore. The values
// are an id this installer made and a time it formatted, so neither carries anything to escape.
func restoreRecordSQL(id string, takenAt time.Time) string {
	return strings.Join([]string{
		`CREATE TABLE IF NOT EXISTS deployment_restores (
  restore_id           text PRIMARY KEY,
  backup_taken_at      timestamptz NOT NULL,
  recorded_at          timestamptz NOT NULL DEFAULT now(),
  first_stage_done_at  timestamptz,
  first_stage_counts   jsonb NOT NULL DEFAULT '{}'::jsonb,
  completed_at         timestamptz,
  completed_counts     jsonb NOT NULL DEFAULT '{}'::jsonb,
  CHECK (restore_id <> ''),
  CHECK (backup_taken_at <= recorded_at),
  CHECK (completed_at IS NULL OR first_stage_done_at IS NOT NULL)
)`,
		`ALTER TABLE deployment_restores OWNER TO dsse`,
		fmt.Sprintf(`INSERT INTO deployment_restores (restore_id, backup_taken_at) VALUES ('%s', '%s')`,
			id, takenAt.UTC().Format(time.RFC3339Nano)),
	}, ";\n") + ";"
}

func waitForDatabaseInit(ctx context.Context, compose func(io.Writer, io.Reader, ...string) error, deps restoreDeps) error {
	for {
		var out bytes.Buffer
		err := compose(&out, nil, "ps", "-a", "--format", "{{.State}} {{.ExitCode}}", "dsse-postgres-init")
		state := strings.TrimSpace(out.String())
		if err == nil && state == "exited 0" {
			return nil
		}
		if err == nil && strings.HasPrefix(state, "exited ") {
			return fmt.Errorf("the database's initialisation ended with %q; look at `docker compose -p %s logs dsse-postgres-init`", state, restoreProject)
		}
		if ctx.Err() != nil {
			return fmt.Errorf("the database did not become ready (%s)", state)
		}
		deps.pause(ctx, 3*time.Second)
	}
}

// checkBackupFile reads the whole backup, entry by entry, and returns its manifest. It writes nothing.
func checkBackupFile(path string, key []byte) (backupManifest, error) {
	var manifest backupManifest
	seenManifest, seenDatabase, files := false, false, 0
	err := eachBackupEntry(path, key, func(name string, _ uint32, r io.Reader) error {
		switch {
		case name == backupManifestEntry:
			raw, err := io.ReadAll(io.LimitReader(r, 1<<20))
			if err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &manifest); err != nil || manifest.Format != 1 || manifest.BackupTakenAt.IsZero() {
				return fmt.Errorf("the backup's description is not one this installer reads")
			}
			seenManifest = true
		case name == backupDatabaseEntry:
			seenDatabase = true
		case strings.HasPrefix(name, backupFilesPrefix):
			files++
		default:
			return fmt.Errorf("the backup holds %q, which this installer does not know", name)
		}
		_, err := io.Copy(io.Discard, r)
		return err
	})
	if err != nil {
		return manifest, err
	}
	if !seenManifest || !seenDatabase || files != manifest.Files {
		return manifest, fmt.Errorf("the backup is incomplete (description %v, database %v, %d of %d files)", seenManifest, seenDatabase, files, manifest.Files)
	}
	return manifest, nil
}

// restoreDeploymentFiles writes every file entry under dir, never over an existing file, with the permissions the
// backup recorded whatever this process's umask, and then gives each directory its recorded permission.
func restoreDeploymentFiles(path string, key []byte, dir string, directories map[string]uint32) (int, error) {
	written := 0
	err := eachBackupEntry(path, key, func(name string, mode uint32, r io.Reader) error {
		if !strings.HasPrefix(name, backupFilesPrefix) {
			return nil
		}
		target := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(name, backupFilesPrefix)))
		if !within(dir, target) {
			return fmt.Errorf("the backup names %q, outside the deployment's directory", name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, r); err != nil {
			f.Close()
			return err
		}
		if err := f.Chmod(os.FileMode(mode & 0o777)); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		written++
		return f.Close()
	})
	if err != nil {
		return written, err
	}
	for _, rel := range sortedDirectories(directories) {
		target := filepath.Join(dir, filepath.FromSlash(rel))
		if !within(dir, target) {
			return written, fmt.Errorf("the backup names the directory %q, outside the deployment's directory", rel)
		}
		if err := os.MkdirAll(target, 0o700); err != nil {
			return written, err
		}
		if err := os.Chmod(target, os.FileMode(directories[rel]&0o777)); err != nil {
			return written, err
		}
	}
	return written, nil
}

// removeWhatARestoreWrote empties the directory a restore was putting files into. It was empty when the restore
// began (runRestore refuses one that is not), so everything in it is the restore's.
func removeWhatARestoreWrote(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	_ = os.Chmod(dir, 0o700)
	for _, entry := range entries {
		_ = os.RemoveAll(filepath.Join(dir, entry.Name()))
	}
}

// openBackupEntry returns a reader of one entry, read straight from the sealed file.
func openBackupEntry(path string, key []byte, want string) (io.Reader, func(), error) {
	r, w := io.Pipe()
	go func() {
		found := false
		err := eachBackupEntry(path, key, func(name string, _ uint32, er io.Reader) error {
			if name != want {
				return nil
			}
			found = true
			_, err := io.Copy(w, er)
			return err
		})
		if err == nil && !found {
			err = fmt.Errorf("the backup holds no %s", want)
		}
		w.CloseWithError(err)
	}()
	return r, func() { r.Close() }, nil
}

func eachBackupEntry(path string, key []byte, each func(string, uint32, io.Reader) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	sealed, err := newSealedBackupReader(file, key)
	if err != nil {
		return err
	}
	return readBackupArchive(sealed, each)
}

func newRestoreID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "restore-" + hex.EncodeToString(b)
}

// adminCredentialsFile is where -bootstrap-admin's private capture puts the first administrator's sign-in
// (plan_order.go): owner-only, in the deployment's directory — so in its backup, as of the same moment as the
// database it signs in to.
const adminCredentialsFile = "admin-credentials.txt"

// firstAdministrator is the first administrator's sign-in as -bootstrap-admin printed it.
type firstAdministrator struct {
	Email, Password, TOTPSecret string
}

// firstAdministratorFrom reads it back: "dsse-install: <email> is this deployment's first administrator.", then
// the "password" and "second factor" lines. A password the operator chose is not printed, and then there is no
// sign-in here to use.
func firstAdministratorFrom(text string) (firstAdministrator, bool) {
	var a firstAdministrator
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "dsse-install: "); ok {
			if email, ok := strings.CutSuffix(rest, " is this deployment's first administrator."); ok {
				a.Email = strings.TrimSpace(email)
			}
			continue
		}
		if rest, ok := strings.CutPrefix(trimmed, "password "); ok {
			a.Password = strings.TrimSpace(rest)
		}
		if rest, ok := strings.CutPrefix(trimmed, "second factor "); ok {
			a.TOTPSecret = strings.TrimSpace(rest)
		}
	}
	return a, a.Email != "" && a.Password != "" && a.TOTPSecret != ""
}

// installerCredentialsByHand says how to make the installer's two credentials when this installer cannot sign
// in for the operator.
func installerCredentialsByHand(dir string) string {
	return fmt.Sprintf("sign in to the Console as an administrator of the operator's organization and create two API "+
		"tokens: \"deployment-operator\" with the roles admin and super_admin, saved to %s, and "+
		"\"installation-state-read\" with the role admin and only the scope admin.state.read, saved to %s "+
		"(each file holding the token and nothing else, readable by its owner only)",
		privateTokenDestination(dir), privateInstallReadTokenDestination(dir))
}

// remintSteps is what making the installer's credentials again asks of the control plane: the same steps as
// -bootstrap-admin's last ones (bootstrap.go), with the first administrator's session. A session, not a
// credential minted on the control plane's host: the control plane refuses an API token making another API
// token (admin_api_tokens.go), and that rule stays.
type remintSteps struct {
	signIn        func(cpAdmin, email, password, totpSecret string) (adminSession, error)
	operatorToken func(cpAdmin string, session adminSession) (string, error)
	readToken     func(cpAdmin string, session adminSession) (string, error)
	// serves says whether the control plane accepts a token as the credential with these roles and scopes: true
	// or false when it answered, an error when it could not be asked.
	serves func(cpAdmin, token string, roles, scopes []string) (bool, error)
	pause  func(ctx context.Context, d time.Duration)
	// answers says whether the control plane answers through its front door yet; nil asks nothing.
	answers func(cpAdmin string) error
}

// restoreDoorAttempts is how often, five seconds apart, the front door is asked before the step gives up.
const restoreDoorAttempts = 36

// waitForTheFrontDoor waits until the control plane answers at the name the installer uses.
//
// ★ THE DATABASE SAID "COMPLETED" BEFORE THE DOOR WAS OPEN (2026-12-23, a restore onto a new machine). The control
// plane records the restore as completed as it starts to serve, and its front door is another container, started
// after it: the next step asked in that second, was refused the connection, and the restore ended as failed with
// everything in place.
func waitForTheFrontDoor(ctx context.Context, cpAdmin string, steps remintSteps) error {
	if steps.answers == nil {
		return nil
	}
	for attempt := 1; ; attempt++ {
		err := steps.answers(cpAdmin)
		if err == nil {
			return nil
		}
		if attempt == restoreDoorAttempts || ctx.Err() != nil {
			return fmt.Errorf("the control plane does not answer at %s (%v); run -restore-finish again once it does", cpAdmin, err)
		}
		steps.pause(ctx, 5*time.Second)
	}
}

// frontDoorAnswers asks the control plane who the caller is, with no credential: any answer of its own will do. A
// gateway error is the front door's, not the control plane's.
func frontDoorAnswers(client *http.Client, cpAdmin string) error {
	response, err := client.Get(strings.TrimRight(cpAdmin, "/") + "/admin/session")
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("GET /admin/session -> %d", response.StatusCode)
	}
	return nil
}

// remintInstallerCredentials makes the operator token and the installation read token again — the first stage
// of the restore revoked every API token, the installer's two among them — and puts them where the installer
// reads them.
//
// ★ ONLY THE ONES THAT ARE NOT THERE (review 2026-12-03). A token saved where the installer reads it that the
// control plane accepts now was made after the first stage revoked every token — by an earlier run of this step
// that stopped part way. It is used again: made a second time, the first would stay valid for its whole lifetime
// with no file holding it, and the operator token carries super_admin.
func remintInstallerCredentials(ctx context.Context, dir string, steps remintSteps) error {
	plan, err := LoadPlan(filepath.Join(dir, installPlanFile))
	if err != nil {
		return err
	}
	cpAdmin := "https://" + plan.PlaneNamesFor(plan.foundingRegion().ID)["admin"]
	if err := waitForTheFrontDoor(ctx, cpAdmin, steps); err != nil {
		return err
	}
	type credential struct {
		path          string
		roles, scopes []string
		mint          func(string, adminSession) (string, error)
	}
	var missing []credential
	for _, c := range []credential{
		{privateTokenDestination(dir), []string{"admin", "super_admin"}, nil, steps.operatorToken},
		{privateInstallReadTokenDestination(dir), []string{"admin"}, []string{"admin.state.read"}, steps.readToken},
	} {
		if raw, err := os.ReadFile(c.path); err == nil && strings.TrimSpace(string(raw)) != "" {
			serving, err := steps.serves(cpAdmin, strings.TrimSpace(string(raw)), c.roles, c.scopes)
			if err != nil {
				// Not known either way: making another could leave two. Run again once the control plane answers.
				return fmt.Errorf("could not ask the control plane whether the token in %s is still accepted (%v); "+
					"run -restore-finish again once it answers", c.path, err)
			}
			if serving {
				continue
			}
		}
		missing = append(missing, c)
	}
	if len(missing) == 0 {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, adminCredentialsFile))
	if err != nil {
		return fmt.Errorf("%s is not in the deployment's directory, so this installer cannot sign in for you; %s",
			adminCredentialsFile, installerCredentialsByHand(dir))
	}
	admin, ok := firstAdministratorFrom(string(raw))
	if !ok {
		return fmt.Errorf("%s does not hold a sign-in this installer can use (a password you chose is not in it); %s",
			adminCredentialsFile, installerCredentialsByHand(dir))
	}
	// The first stage of the restore marked the second-factor code of the moment it ran as used; a code of the
	// same thirty seconds is refused, and the next one is not.
	var session adminSession
	for attempt := 1; ; attempt++ {
		session, err = steps.signIn(cpAdmin, admin.Email, admin.Password, admin.TOTPSecret)
		if err == nil {
			break
		}
		if attempt == 3 || !strings.Contains(err.Error(), "second factor was refused") || ctx.Err() != nil {
			return fmt.Errorf("sign in as %s: %v. The password and second factor are as they were when the backup "+
				"was taken; if they were changed before it, %s", admin.Email, err, installerCredentialsByHand(dir))
		}
		steps.pause(ctx, 31*time.Second)
	}
	// Each is saved as soon as it is made, so a run that stops after the first finds it next time and uses it.
	for _, c := range missing {
		token, err := c.mint(cpAdmin, session)
		if err != nil {
			return err
		}
		if err := durablefile.Write(c.path, []byte(token+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// savedTokenServes asks the control plane who a token is (GET /admin/session answers for a bearer too): false
// when it refuses it, or it is another credential than the one named.
//
// ★ BY THE CONTROL PLANE'S OWN DEFINITION OF THE TOKEN ASKED FOR (review 2026-12-03, third). A token asked for with
// roles and no scopes — the operator's — is given every permission of its roles as its scopes when it is made
// (defaultAdminAPITokenScopes), and the answer says so: its scopes are its permissions. Compared with the empty list
// that was asked for, the operator's token never matched, and every run made another. One asked for with scopes —
// the read token's — has exactly those.
func savedTokenServes(client *http.Client, cpAdmin, token string, roles, scopes []string) (bool, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(cpAdmin, "/")+"/admin/session", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		return false, nil
	case response.StatusCode != http.StatusOK:
		return false, fmt.Errorf("GET /admin/session -> %d", response.StatusCode)
	}
	var who struct {
		Roles       []string `json:"roles"`
		Scopes      []string `json:"scopes"`
		Permissions []string `json:"permissions"`
		APITokenID  string   `json:"api_token_id"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&who); err != nil {
		return false, fmt.Errorf("GET /admin/session answered with something this installer cannot read")
	}
	if strings.TrimSpace(who.APITokenID) == "" {
		return false, nil // not an API token
	}
	want := scopes
	if len(scopes) == 0 {
		if len(who.Permissions) == 0 {
			return false, nil
		}
		want = who.Permissions
	}
	return sameStrings(who.Roles, roles) && sameStrings(who.Scopes, want), nil
}

func sortedKeysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func realRestoreDeps() restoreDeps {
	run := func(ctx context.Context, dir string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
		var cmd *exec.Cmd
		if dir == "" {
			cmd = exec.CommandContext(ctx, "docker", args...)
		} else {
			var err error
			if cmd, err = installerComposeCommand(ctx, dir, args...); err != nil {
				return err
			}
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
		return cmd.Run()
	}
	pause := func(ctx context.Context, d time.Duration) {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	return restoreDeps{
		run:          run,
		now:          time.Now,
		pause:        pause,
		newID:        newRestoreID,
		capabilities: imageCapabilities,
		interfaces:   net.InterfaceAddrs,
		publishRevocationLists: func(ctx context.Context, dir string, plan *Plan, out io.Writer) error {
			return publishRestoredRevocationLists(ctx, dir, plan, out, func(ctx context.Context, dir, script string, out io.Writer) error {
				cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
				cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
				return cmd.Run()
			})
		},
		remint: func(ctx context.Context, dir string) error {
			client, err := deploymentClient(dir)
			if err != nil {
				return err
			}
			return remintInstallerCredentials(ctx, dir, remintSteps{
				signIn: func(cpAdmin, email, password, totpSecret string) (adminSession, error) {
					return signInAsAdministrator(client, cpAdmin, email, password, totpSecret)
				},
				operatorToken: func(cpAdmin string, session adminSession) (string, error) {
					return mintOperatorToken(client, cpAdmin, session)
				},
				readToken: func(cpAdmin string, session adminSession) (string, error) {
					return mintInstallationReadToken(client, cpAdmin, session)
				},
				serves: func(cpAdmin, token string, roles, scopes []string) (bool, error) {
					return savedTokenServes(client, cpAdmin, token, roles, scopes)
				},
				pause:   pause,
				answers: func(cpAdmin string) error { return frontDoorAnswers(client, cpAdmin) },
			})
		},
	}
}
