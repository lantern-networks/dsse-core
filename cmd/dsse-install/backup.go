package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// backup.go — `dsse-install -backup`: the deployment as it stands, in one sealed file.
//
// Run on the machine that holds the deployment's directory and authority/ (where -up ran). The file holds:
//
//   - the database, dumped at one moment (pg_dump runs in one snapshot) from this machine's database member;
//   - every file of the deployment's directory: authority/, the keys and certificates, deployment.env, the
//     plan — everything the other machines' packages are made from.
//
// It is sealed under a key the operator keeps outside the deployment (backup_sealed.go). The time the backup
// was taken is recorded BEFORE the dump starts, so it is never later than the moment the dump shows: after a
// restore, everything from that time on is treated as unknown and closed (after_a_restore.go in dsse-edge).

type backupInput struct {
	Dir     string
	KeyFile string
	Out     string
	Timeout time.Duration
}

type backupDeps struct {
	// run runs `docker compose <args>` for the deployment directory, with its own stdout and stderr.
	run     func(ctx context.Context, dir string, stdout, stderr io.Writer, args ...string) error
	project func(ctx context.Context, dir string) (string, error)
	now     func() time.Time
	// capabilities asks a binary in an image what it does (dsse-edge -capabilities).
	capabilities imageCapabilitiesFunc
}

// backupManifest is the first entry of a backup: what it is, and from when.
type backupManifest struct {
	Format        int       `json:"format"`
	BackupTakenAt time.Time `json:"backup_taken_at"`
	Database      string    `json:"database"`
	Files         int       `json:"files"`
	// Directories are the permissions of the deployment's directories, by path relative to it ("." is the
	// directory itself). The services read some of them under other users (clickhouse-init is 0755): a restore
	// that made every directory owner-only would start a deployment its services cannot read.
	Directories map[string]uint32 `json:"directories,omitempty"`
}

const (
	backupDatabaseEntry = "database/dsse.dump"
	backupFilesPrefix   = "files/"
	backupManifestEntry = "manifest.json"
)

func runBackup(in backupInput, deps backupDeps, stdout, stderr io.Writer) int {
	fail := func(format string, args ...any) int {
		fmt.Fprintf(stderr, "dsse-install -backup: "+format+"\n", args...)
		return 1
	}
	dir, err := filepath.Abs(strings.TrimSpace(in.Dir))
	if err != nil || strings.TrimSpace(in.Dir) == "" {
		return fail("-dir names the deployment's directory")
	}
	// The deployment as this machine holds it. -dir may be a link; what is read below, and what the key and the
	// backup are kept apart from, is where it leads.
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return fail("%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deployment.env")); err != nil {
		return fail("%s holds no deployment (no deployment.env)", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "authority")); err != nil {
		return fail("%s holds no authority/ — run -backup on the machine where the deployment was made", dir)
	}
	keyPath, err := filepath.Abs(strings.TrimSpace(in.KeyFile))
	if err != nil || strings.TrimSpace(in.KeyFile) == "" {
		return fail("-backup-key names the key the backup is sealed under (make one with -new-backup-key, and keep it outside the deployment)")
	}
	out, err := filepath.Abs(strings.TrimSpace(in.Out))
	if err != nil || strings.TrimSpace(in.Out) == "" {
		return fail("-backup-out names the file to write")
	}
	// A key or a backup kept inside the deployment is lost with it, and taken with it — also through a link that
	// makes one look outside.
	for what, p := range map[string]string{"the backup key": keyPath, "the backup": out} {
		if within(dir, p) || within(dir, wherePathLeads(p)) {
			return fail("%s is inside the deployment's directory; keep it outside, where losing the deployment does not lose it", what)
		}
	}
	key, err := readBackupKey(keyPath)
	if err != nil {
		return fail("%v", err)
	}
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	project, err := deps.project(ctx, dir)
	if err != nil || project == "" {
		return fail("no services of this deployment are running here to take the database from (%v)", err)
	}
	// A backup is only worth taking if the deployment it names can be restored safely: its control plane must
	// close what a restore brings back before it serves. Asked of what compose starts here, overrides included.
	resolved := func(ctx context.Context) ([]byte, error) {
		var out, errs bytes.Buffer
		if err := deps.run(ctx, dir, &out, &errs, "compose", "-p", project, "--env-file", "deployment.env",
			"config", "--format", "json"); err != nil {
			return nil, fmt.Errorf("%v: %s", err, lastLines(errs.String(), 5))
		}
		return out.Bytes(), nil
	}
	if err := requireARestoreAwareControlPlane(ctx, dir, resolved, deps.capabilities); err != nil {
		return fail("%v. Run a release whose control plane does — the image DSSE_IMAGE in deployment.env names, "+
			"and any other image docker-compose.override.yml names for these services — then take the backup", err)
	}

	file, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail("write %s: %v", out, err)
	}
	complete := false
	defer func() {
		if !complete {
			file.Close()
			os.Remove(out)
		}
	}()
	sealed, err := newSealedBackupWriter(file, key)
	if err != nil {
		return fail("%v", err)
	}
	archive, err := newBackupArchiveWriter(sealed)
	if err != nil {
		return fail("%v", err)
	}

	files, directories, err := deploymentFilesForBackup(dir)
	if err != nil {
		return fail("%v", err)
	}
	if missing := missingDeploymentFiles(files, controlPlaneSignsUpdatesWithAToken(dir)); len(missing) > 0 {
		return fail("the deployment's directory as read here holds no %s (a link is not followed: a backup holds "+
			"what the deployment holds). A backup without them could not make the deployment again",
			strings.Join(missing, " and no "))
	}
	takenAt := deps.now().UTC()
	manifest, _ := json.MarshalIndent(backupManifest{Format: 1, BackupTakenAt: takenAt, Database: "dsse", Files: len(files),
		Directories: directories}, "", "  ")
	if err := archive.Add(backupManifestEntry, 0o600, bytes.NewReader(manifest)); err != nil {
		return fail("%v", err)
	}

	fmt.Fprintf(stdout, "[1/2] the database, at one moment ... ")
	began := deps.now()
	dump, dumped := io.Pipe()
	var dumpErr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		err := deps.run(ctx, dir, dumped, &dumpErr, "compose", "-p", project, "--env-file", "deployment.env",
			"exec", "-T", "-u", "postgres", "dsse-postgres-a", "pg_dump", "--format=custom", "--dbname=dsse")
		dumped.CloseWithError(err)
		done <- err
	}()
	if err := archive.Add(backupDatabaseEntry, 0o600, dump); err != nil {
		dump.CloseWithError(err)
		<-done
		fmt.Fprintf(stdout, "failed\n")
		return fail("the database could not be dumped (%v): %s", err, lastLines(dumpErr.String(), 10))
	}
	if err := <-done; err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the database could not be dumped (%v): %s", err, lastLines(dumpErr.String(), 10))
	}
	fmt.Fprintf(stdout, "done in %s\n", deps.now().Sub(began).Truncate(time.Second))

	fmt.Fprintf(stdout, "[2/2] the deployment's directory (%d files) ... ", len(files))
	for _, rel := range files {
		f, err := os.Open(filepath.Join(dir, rel))
		if err != nil {
			fmt.Fprintf(stdout, "failed\n")
			return fail("%v", err)
		}
		info, _ := f.Stat()
		err = archive.Add(backupFilesPrefix+filepath.ToSlash(rel), uint32(info.Mode().Perm()), f)
		f.Close()
		if err != nil {
			fmt.Fprintf(stdout, "failed\n")
			return fail("%v", err)
		}
	}
	fmt.Fprintf(stdout, "done\n")

	if err := archive.Close(); err != nil {
		return fail("%v", err)
	}
	if err := sealed.Close(); err != nil {
		return fail("%v", err)
	}
	if err := file.Sync(); err != nil {
		return fail("%v", err)
	}
	if err := file.Close(); err != nil {
		return fail("%v", err)
	}
	complete = true
	info, _ := os.Stat(out)
	size := int64(0)
	if info != nil {
		size = info.Size()
	}
	fmt.Fprintf(stdout, "\nwrote %s (%d bytes), taken at %s.\n", out, size, takenAt.Format(time.RFC3339))
	// For the operator's Overview. The backup is whole whether or not this is written, so it stays a success.
	var recordErr bytes.Buffer
	if err := deps.run(ctx, dir, io.Discard, &recordErr, backupRecordCommand(dir, project, takenAt)...); err != nil {
		fmt.Fprintf(stderr, "dsse-install -backup: the backup is complete, but its time could not be recorded for the Console (%v): %s\n",
			err, lastLines(recordErr.String(), 5))
	}
	fmt.Fprintf(stdout, "It is sealed under %s. Keep the key and the backup apart from the deployment and from each other:\n"+
		"either alone is useless, and both together are the deployment's keys.\n", keyPath)
	return 0
}

// backupRecordCommand records the backup's time in the deployment's database. The dump comes from this machine's
// member, which may be a replica; a record needs the one that takes writes.
func backupRecordCommand(dir, project string, takenAt time.Time) []string {
	return append([]string{"compose", "-p", project, "--env-file", "deployment.env"},
		databasePrimarySQL(dir, "dsse", backupRecordSQL(takenAt))...)
}

// backupRecordSQL creates the record when the control plane has not (075_deployment_backup.sql) and moves it
// forward, never back. The value is a time this installer formatted, so it carries nothing to escape.
func backupRecordSQL(takenAt time.Time) string {
	return strings.Join([]string{
		`CREATE TABLE IF NOT EXISTS deployment_backup (
  only_row  boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  taken_at  timestamptz NOT NULL
)`,
		`ALTER TABLE deployment_backup OWNER TO dsse`,
		fmt.Sprintf(`INSERT INTO deployment_backup (taken_at) VALUES ('%s')
  ON CONFLICT (only_row) DO UPDATE SET taken_at = GREATEST(deployment_backup.taken_at, EXCLUDED.taken_at)`,
			takenAt.UTC().Format(time.RFC3339Nano)),
	}, ";\n") + ";"
}

// deploymentFilesForBackup lists every regular file of the deployment's directory, relative to it, and the
// permissions of its directories. Links are not followed: a link can point anywhere, and a backup holds what the
// deployment holds.
func deploymentFilesForBackup(dir string) ([]string, map[string]uint32, error) {
	var files []string
	directories := map[string]uint32{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || !(d.IsDir() || d.Type().IsRegular()) {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			directories[filepath.ToSlash(rel)] = uint32(info.Mode().Perm())
			return nil
		}
		files = append(files, rel)
		return nil
	})
	return files, directories, err
}

// issuingAuthorities are the authorities the deployment issues, signs and recovers with: the public half every
// reader has — and devices pin, for the signing keys — and where the private half is read, the first place first.
// The installer's own are under authority/, or where an earlier installer left them (authorityPathForReading);
// the store's and the database's under authority/ only (loadStoreAuthority, loadDatabaseAuthority), which carrying
// a machine to a new host needs; the device authority's and the interception root's at the top, where the
// installer, the Edge and the revocation-list host read them (loadAuthorities, deploymentCRLActivationScript).
//
// ★ AND THE TWO KEYS DEVICES PIN (review 2026-12-04). The agent-policy signing key signs the steer policy a device
// applies and the config bundle an Edge accepts; a new one is one no device has pinned, and a region joining
// refuses to start without the original (regionInstall). The update-signing key authorises the releases devices
// install; it is in authority/ unless it was moved into a signing token the control plane signs with
// (controlPlaneSignsUpdatesWithAToken), and then it is not the directory's to hold (orInAToken).
var issuingAuthorities = []struct {
	public, private string
	at              []string
	orInAToken      bool
}{
	{"root.crt", "root.key", movedOrLeft("root.key"), false},
	{"management-ca.crt", "management-ca.key", movedOrLeft("management-ca.key"), false},
	{"console-server-ca.crt", "console-server-ca.key", movedOrLeft("console-server-ca.key"), false},
	{"transport-ca.crt", "transport-ca.key", movedOrLeft("transport-ca.key"), false},
	{"device-ca.crt", "device-ca.key", []string{"device-ca.key"}, false},
	{"bundle-signing.pub", "bundle-signing.key", movedOrLeft("bundle-signing.key"), false},
	{storeCAFile, storeCAKeyFile, []string{authorityDirName + "/" + storeCAKeyFile}, false},
	{databaseCAFile, databaseCAKeyFile, []string{authorityDirName + "/" + databaseCAKeyFile}, false},
	{interceptionRootCertFile, interceptionRootKeyFile, []string{interceptionRootKeyFile}, false},
	{agentPolicySigningPublicFile, agentPolicySigningKeyFile, []string{agentPolicySigningKeyFile}, false},
	{agentUpdateSigningPublicFile, agentUpdateSigningKeyFile, []string{authorityDirName + "/" + agentUpdateSigningKeyFile}, true},
}

// movedOrLeft is where an installer authority's private half is read: under authority/, or at the top where an
// installer before authority/ left it.
func movedOrLeft(name string) []string { return []string{authorityDirName + "/" + name, name} }

// deploymentCRLLedger holds every revocation and retirement the deployment made. It is made when the deployment
// is minted, and every reader refuses to go on without it (deploymentcrl.ErrLedgerMissing).
const deploymentCRLLedger = authorityDirName + "/deployment-crl-ledger.json"

// missingDeploymentFiles names what a backup must hold to make the deployment again: its settings, its revocation
// ledger, and the private half of every authority it has — the root's always, and each other's whose public half
// it holds — where the deployment reads it. A backup with the issued certificates and not the keys that issue
// them restores a deployment that cannot add a machine, renew a certificate or publish its revocations; one
// without the signing keys devices pin restores a deployment its devices refuse. signsUpdatesWithAToken: the
// control plane signs releases with a token, which holds the update-signing key instead.
func missingDeploymentFiles(files []string, signsUpdatesWithAToken bool) []string {
	held := map[string]bool{}
	for _, rel := range files {
		held[filepath.ToSlash(rel)] = true
	}
	var missing []string
	for _, name := range []string{"deployment.env", deploymentCRLLedger} {
		if !held[name] {
			missing = append(missing, name)
		}
	}
	for _, a := range issuingAuthorities {
		// ★ THE UPDATE PIN IS REQUIRED, NOT ONLY ITS KEY WHEN IT IS HERE (fourteenth review, R14-6). Every device
		// installed from this deployment pins it, and on a founding machine whose key is in a token nothing else
		// holds it: a deployment restored without it cannot tell a device which releases to trust, and a repair
		// has nothing to derive it from. So a backup without it is refused, whoever signs.
		if a.public == agentUpdateSigningPublicFile && !held[a.public] {
			missing = append(missing, a.public)
		} else if a.private != "root.key" && !held[a.public] {
			continue
		}
		if a.orInAToken && signsUpdatesWithAToken {
			continue
		}
		if !slices.ContainsFunc(a.at, func(at string) bool { return held[at] }) {
			missing = append(missing, a.at[0])
		}
	}
	return missing
}

// wherePathLeads is where p leads once every link on the way is followed: p itself when it exists, else its
// directory's, for a file about to be made.
func wherePathLeads(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Join(parent, filepath.Base(p))
	}
	return p
}

// sortedDirectories lists directories deepest first, so a directory's own permission is set after what is in it.
func sortedDirectories(directories map[string]uint32) []string {
	names := make([]string, 0, len(directories))
	for name := range directories {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		di, dj := strings.Count(names[i], "/"), strings.Count(names[j], "/")
		if names[i] == "." {
			di = -1
		}
		if names[j] == "." {
			dj = -1
		}
		if di != dj {
			return di > dj
		}
		return names[i] < names[j]
	})
	return names
}

func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func realBackupDeps() backupDeps {
	return backupDeps{
		run: func(ctx context.Context, dir string, stdout, stderr io.Writer, args ...string) error {
			cmd, err := installerComposeCommand(ctx, dir, args...)
			if err != nil {
				return err
			}
			cmd.Stdout, cmd.Stderr = stdout, stderr
			return cmd.Run()
		},
		project:      runningComposeProject,
		now:          time.Now,
		capabilities: imageCapabilities,
	}
}
