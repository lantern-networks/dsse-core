package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// -upgrade moves the machine it runs on to another release, and nothing else.
//
// What a release changes on a machine is small and known: which images run, and the files this installer derives
// (the compose file, the launch scripts, the door configurations). The deployment's authorities, certificates,
// secrets and data are not part of it and are not touched. The same command is the upgrade on every machine of
// every layout; a deployment of several machines runs it on one machine at a time.
//
// It changes nothing that is running until the new images are on the machine, it keeps a copy of every file it
// replaces, and when the machine already runs the release it restarts nothing.

type upgradeInput struct {
	Dir, Manifest, Project string
	Timeout                time.Duration
}

type upgradeDeps struct {
	// compose runs `docker compose <args>` for this deployment directory, with the directory's own settings.
	compose func(ctx context.Context, dir string, out io.Writer, args ...string) error
	// run is `docker <args>` with this deployment directory's settings, its input and its two outputs apart.
	run func(ctx context.Context, dir string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error
	// project names the compose project already running from this directory, or "" when none is.
	project func(ctx context.Context, dir string) (string, error)
	// derived rewrites the files this installer derives from the deployment's own values.
	derived func(dir string) error
	// settled returns once every container of the project is running.
	settled func(ctx context.Context, dir, project string) error
	// verify runs the deployment-wide check the install order ends with. It returns everything the check printed.
	verify func(ctx context.Context, dir, shell string) (string, error)
	// answering returns once the control plane at url answers; running is not answering.
	answering func(ctx context.Context, url, anchorFile string) error
	pause     func(ctx context.Context, d time.Duration)
	now       func() time.Time
}

// upgradeUnfinishedFile records, in the deployment directory, an upgrade whose files are written and whose
// remaining steps have not all passed. It is written when the files change and removed when the last step
// passes or the files are put back, so its presence is what distinguishes "the files are this release's" from
// "this machine runs this release".
const upgradeUnfinishedFile = "upgrade-unfinished.json"

// The database's cluster manager may need a moment after its member is replaced before it takes a change.
const (
	upgradeQuorumAttempts = 10
	upgradeQuorumRetry    = 10 * time.Second
)

// upgradeAlreadyRunsCheck is how long a second run with nothing to write waits for the services to be seen
// running before it stops calling the machine upgraded.
const upgradeAlreadyRunsCheck = 30 * time.Second

type upgradeUnfinished struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kept string `json:"kept"`
	// Database is how far this machine is in moving the deployment's data to another PostgreSQL major.
	Database string `json:"database,omitempty"`
}

func readUpgradeUnfinished(dir string) (upgradeUnfinished, bool) {
	var u upgradeUnfinished
	raw, err := os.ReadFile(filepath.Join(dir, upgradeUnfinishedFile))
	if os.IsNotExist(err) {
		return u, false
	}
	// A record that is there and cannot be read still says an upgrade began.
	if err == nil {
		_ = json.Unmarshal(raw, &u)
	}
	return u, true
}

func writeUpgradeUnfinished(dir string, u upgradeUnfinished) error {
	raw, err := json.MarshalIndent(u, "", "  ")
	if err != nil {
		return err
	}
	return publishInstallerFile(filepath.Join(dir, upgradeUnfinishedFile), append(raw, '\n'), 0o600)
}

// writeThroughTheSameFile puts body into the file that is already at path, instead of putting a new file in its
// place. A generated file mounted alone into a running container — the door's configuration, a launch script —
// is held there by the file itself, not by its name: replace the file and the container keeps the old one, so
// what the host shows as put back is not what a reload inside the container reads.
func writeThroughTheSameFile(path string, body []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(body); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// A machine's services are waited for upgradeSettleBeforeAskingAgain at a time, and Compose is asked to bring
// them up again between waits, upgradeSettleAttempts waits in all; the last wait has no limit of its own.
const (
	upgradeSettleBeforeAskingAgain = 45 * time.Second
	upgradeSettleAttempts          = 4
)

// upgradeVerifyAttempts is how many times the closing check is asked while a replaced deployment comes up.
// -up asks as often: what it has just started is coming up in the same way.
const upgradeVerifyAttempts = 3

// verifyAgainAfter is the pause before the closing check is asked again.
const verifyAgainAfter = 20 * time.Second

// notReadyYet is what -up and -upgrade print between two askings of the closing check.
func notReadyYet(checked string, attempt int) string {
	return fmt.Sprintf("\n      not ready yet: %s\n      asking again (check %d of %d) ... ", firstFailedCheck(checked), attempt+1, upgradeVerifyAttempts)
}

// upgradeImageSettings are the settings of deployment.env that say which images a machine runs.
func upgradeImageSettings(rel *releaseImages) [][2]string {
	return [][2]string{
		{"DSSE_IMAGE", rel.Service}, {"DSSE_CONSOLE_IMAGE", rel.Console}, {"DSSE_IMAGE_REVISION", rel.ImageRevision},
		{"DSSE_ETCD_IMAGE", rel.Etcd}, {"DSSE_POSTGRES_IMAGE", rel.Postgres}, {"DSSE_PSQL_IMAGE", rel.PostgresTools},
		{"DSSE_HAPROXY_IMAGE", rel.HAProxy}, {"DSSE_POSTGRES_MAJOR", fmt.Sprint(databaseMajor)},
	}
}

// upgradeWritesWhereNotNamed says whether an image setting is written on a machine whose deployment.env does not
// name it yet. The service image and its revision are read on every machine.
//
// ★ SO IS THE ENTRY'S HAPROXY IMAGE (2026-12-09, the acceptance of the release from the published 0.5.0). 0.5.0's
// compose file carried a default for DSSE_HAPROXY_IMAGE, so no deployment.env 0.5.0 wrote names it; this release's
// requires it on every machine, for the public door and the database entry alike. Left to the "only what it
// already names" rule, which is right for the database images, every upgrade from 0.5.0 stopped at fetching the
// images on its first machine. A release that names no HAProxy image leaves the setting as it was.
func upgradeWritesWhereNotNamed(name, value string) bool {
	switch name {
	case "DSSE_IMAGE", "DSSE_IMAGE_REVISION":
		return true
	case "DSSE_HAPROXY_IMAGE":
		return strings.TrimSpace(value) != ""
	}
	return false
}

// upgradeKeptFiles are the files an upgrade may replace, as paths under the deployment directory.
func upgradeKeptFiles(dir string) []string {
	// The compose override is kept whoever wrote it: going back puts back an operator's own, and the one this
	// installer writes for going back is removed by the next upgrade (the_log_store_survives_going_back.go).
	names := []string{"deployment.env", composeFileName(), composeOverrideFile, logStoreGoBackFile, installPlanFile, "haproxy-resource-entrypoint.sh", clickhouseEntrypointFile}
	for _, pattern := range []string{"start-*.sh", "haproxy*.cfg"} {
		found, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, f := range found {
			names = append(names, filepath.Base(f))
		}
	}
	sort.Strings(names)
	out := names[:0]
	for i, n := range names {
		if i == 0 || n != names[i-1] {
			out = append(out, n)
		}
	}
	return out
}

func shortRevision(rev string) string {
	rev = strings.TrimPrefix(strings.Trim(strings.TrimSpace(rev), `'"`), "source-")
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev == "" {
		return "unknown"
	}
	return rev
}

func unquotedEnv(v string) string { return strings.Trim(strings.TrimSpace(v), `'"`) }

// planDocumentWithRelease rewrites the images of a plan document to the release's. Unlike withReleaseImages it
// replaces images that are already pinned: moving them is what an upgrade is.
func planDocumentWithRelease(raw []byte, rel *releaseImages) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	doc["image_revision"], doc["service_image"], doc["console_image"] = rel.ImageRevision, rel.Service, rel.Console
	layer, _ := doc["data_layer"].(map[string]any)
	if layer == nil {
		layer = map[string]any{}
		doc["data_layer"] = layer
	}
	layer["etcd_image"], layer["postgres_image"], layer["postgres_tools_image"] = rel.Etcd, rel.Postgres, rel.PostgresTools
	layer["haproxy_image"] = rel.HAProxy
	layer["postgres_major"] = databaseMajor // the images and the major they hold are kept together
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func runUpgrade(in upgradeInput, deps upgradeDeps, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "dsse-install: "+format+"\n", a...)
		return 1
	}
	if strings.TrimSpace(in.Dir) == "" || strings.TrimSpace(in.Manifest) == "" {
		return fail("-upgrade needs -dir (this machine's deployment directory) and -release-manifest (the release-manifest.json published beside this installer)")
	}
	dir, err := filepath.Abs(in.Dir)
	if err != nil {
		return fail("%v", err)
	}
	envPath := filepath.Join(dir, "deployment.env")
	for _, name := range []string{"deployment.env", composeFileName()} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.Mode().IsRegular() {
			return fail("%s holds no deployment to upgrade: %s is missing. -upgrade moves an installed machine to another release; -up installs one", dir, name)
		}
	}
	rel, err := readReleaseManifest(in.Manifest)
	if err != nil {
		return fail("%v", err)
	}
	env, err := readEnvFile(envPath)
	if err != nil {
		return fail("%v", err)
	}
	// A deployment an earlier release installed keeps its registrations in a form this release does not read
	// in place, and no step here carries them over. Refusing before anything is kept, written or fetched is the
	// whole of what -upgrade can do for it: an upgrade that replaces half of such a deployment is worse than
	// none.
	if form := unquotedEnv(env[deploymentFormKey]); form == "" {
		return fail("sorry: this machine was installed by a release before 0.5.0, and -upgrade cannot move it to this release. " +
			"This release keeps the deployment's registrations in a different form, and there is no step that carries the earlier form over. " +
			"Nothing was changed. To run this release, install it on new machines with -up and register the organizations, servers, rules and devices again")
	} else if form != thisInstallersDeploymentForm {
		// A form this installer does not know was written by a later release, or by hand. Moving it would
		// replace that deployment's services with ones that do not read its data.
		return fail("this machine's deployment keeps its data in form %q, and this release's installer knows only form %q. "+
			"-upgrade cannot move it to this release. Nothing was changed", form, thisInstallersDeploymentForm)
	}
	// ★ THE FLEET'S CREDENTIAL IS FLEET_SECRET (fifteenth review of 2026-11-20). This release's start scripts give the
	// control planes and the Edges that and nothing else; a deployment without it would come up with no Edge
	// answered as the fleet, every Edge's configuration pull refused. It is written once, for the whole deployment,
	// where the directory is carried from — not here, on one machine of it.
	if unquotedEnv(env[fleetSecretKey]) == "" {
		return fail("this deployment has no %s, the credential every Edge of this release presents to the control planes. "+
			"Run dsse-install -new-fleet-secret -dir on the machine the deployment is carried from, carry the directory to every machine, "+
			"and run -upgrade again. Nothing was changed", fleetSecretKey)
	}
	// This installer's files run one PostgreSQL major, and it moves the data of one other to it (database_major.go).
	if rel.PostgresMajor != 0 && rel.PostgresMajor != databaseMajor {
		return fail("this installer runs PostgreSQL %d and the release manifest names PostgreSQL %d: use the installer published beside that manifest. Nothing was changed", databaseMajor, rel.PostgresMajor)
	}
	if have := unquotedEnv(env["DSSE_POSTGRES_MAJOR"]); have != "" && have != fmt.Sprint(databaseMajor) && have != fmt.Sprint(previousDatabaseMajor) {
		return fail("this deployment's data is PostgreSQL %s, and this release moves data from PostgreSQL %d only. Upgrade to a release between the two first. Nothing was changed", have, previousDatabaseMajor)
	}
	from := shortRevision(env["DSSE_IMAGE_REVISION"])
	to := shortRevision(rel.ImageRevision)
	ctx, cancel := context.WithTimeout(context.Background(), in.Timeout)
	defer cancel()
	project := strings.TrimSpace(in.Project)
	if project == "" {
		if project, err = deps.project(ctx, dir); err != nil {
			return fail("%v", err)
		}
	}
	if project == "" {
		return fail("no compose project is running from %s, so there is nothing here to move to another release. If this machine's services are stopped on purpose, name their project with -project", dir)
	}

	// Keep what is about to be replaced, before anything is.
	keepDir := filepath.Join(dir, "upgrade-kept", deps.now().UTC().Format("20060102T150405Z")+"-from-"+from)
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		return fail("%v", err)
	}
	kept := map[string][]byte{}
	// The mode is kept with the bytes, from the same moment. Putting a file back with the mode of whatever
	// copy keepDir points at went wrong when a resumed run switched keepDir to the earlier attempt's copy: a
	// start script that attempt had generated was not in it, and came back 0600 — not executable, and the
	// regeneration that follows does not change an existing file's mode.
	keptMode := map[string]os.FileMode{}
	for _, name := range upgradeKeptFiles(dir) {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		kept[name] = body
		mode := os.FileMode(0o600)
		if info, serr := os.Stat(filepath.Join(dir, name)); serr == nil {
			mode = info.Mode().Perm()
		}
		keptMode[name] = mode
		if err := os.WriteFile(filepath.Join(keepDir, name), body, mode); err != nil {
			return fail("keep a copy of %s: %v", name, err)
		}
	}
	outsidePlan := dir + ".plan.json"
	outsidePlanBefore, outsidePlanErr := os.ReadFile(outsidePlan)
	// ★ THE RECORD OF AN UNFINISHED UPGRADE IS READ BEFORE THIS RUN CHANGES ANYTHING, and whatever this run
	// does, it never removes a record it did not write. An earlier run that replaced the files and did not
	// finish left the new release's files beside the old services, and its record is the only thing that says
	// so. This run "puts back" what it found — those same new files — and used to delete the record with
	// them: on a failed fetch (review of 2026-11-14) and, because the state was noticed only after the files
	// had been regenerated, on every failure before that point too (second review, same day). The next run
	// then read the new files and healthy old services and reported the upgrade complete.
	recordAtStart, unfinishedAtStart := readUpgradeUnfinished(dir)
	resuming := unfinishedAtStart
	putBack := func() error {
		for name, body := range kept {
			if err := writeThroughTheSameFile(filepath.Join(dir, name), body, keptMode[name]); err != nil {
				return err
			}
		}
		// A file this attempt generated and the machine did not have before is not part of what was running.
		for _, name := range upgradeKeptFiles(dir) {
			if _, was := kept[name]; !was {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
		if unfinishedAtStart {
			// The files are back to what this run found, and what it found was an unfinished upgrade.
			if err := writeUpgradeUnfinished(dir, recordAtStart); err != nil {
				return err
			}
		} else {
			_ = os.Remove(filepath.Join(dir, upgradeUnfinishedFile))
		}
		if outsidePlanErr == nil {
			return publishInstallerFile(outsidePlan, outsidePlanBefore, 0o600)
		}
		return nil
	}
	// What a failure before the services are touched says. "Put back" means back to what this run found.
	putBackNote := "The previous files were put back"
	if unfinishedAtStart {
		putBackNote = "This machine's files are as this run found them, and the upgrade begun earlier is still unfinished: run the same command again"
	}

	fmt.Fprintf(stdout, "%s: release %s -> %s (compose project %s)\n", dir, from, to, project)
	fmt.Fprintf(stdout, "[1/4] write this release's settings and generated files ... ")
	for _, kv := range upgradeImageSettings(rel) {
		// A machine that holds no database names no database image; it is not given one.
		if _, has := env[kv[0]]; !has && !upgradeWritesWhereNotNamed(kv[0], kv[1]) {
			continue
		}
		if err := replaceEnvValue(envPath, kv[0], shellQuoted(kv[1])); err != nil {
			_ = putBack()
			return fail("write %s: %v. %s", kv[0], err, putBackNote)
		}
	}
	for _, planPath := range []string{filepath.Join(dir, installPlanFile), outsidePlan} {
		raw, rerr := os.ReadFile(planPath)
		if rerr != nil {
			continue // a machine prepared from a package need not hold the plan
		}
		next, perr := planDocumentWithRelease(raw, rel)
		if perr == nil {
			perr = publishInstallerFile(planPath, next, 0o600)
		}
		if perr != nil {
			_ = putBack()
			return fail("record the release in %s: %v. %s", planPath, perr, putBackNote)
		}
	}
	// What an earlier going back left here: this release's compose file carries the log store itself.
	if err := removeLogStoreGoBackOverride(dir); err != nil {
		_ = putBack()
		return fail("remove the %s written for going back: %v. %s", composeOverrideFile, err, putBackNote)
	}
	var derivedOut bytes.Buffer
	if err := captureProcessStdout(&derivedOut, func() error { return deps.derived(dir) }); err != nil {
		_ = putBack()
		return fail("regenerate this deployment's files: %v. %s", err, putBackNote)
	}
	// The new major starts on a directory of its own. A compose file that was left alone still names the previous one,
	// and one whose database this installer cannot read could be started on an empty directory.
	if bytes.Contains(kept[composeFileName()], []byte("\n  "+databaseMemberService+":")) &&
		!(holdsTheDatabase(dir) && (movedTheDatabase(dir, keepDir) || holdsTheDatabase(keepDir))) {
		_ = putBack()
		return fail("%s was edited by hand, so this release's PostgreSQL %d cannot be given a place in it. Move the edits to %s, "+
			"put the generated file back, and run this again. %s", composeFileName(), databaseMajor, composeOverrideFile, putBackNote)
	}
	// A compose file this installer does not recognise is left as it is. The images still move; whatever this
	// release changed in the generated compose file does not, and the operator must be told.
	composeLeftAlone := strings.Contains(derivedOut.String(), "LEFT ALONE")
	changed := []string{}
	for _, name := range upgradeKeptFiles(dir) {
		now, _ := os.ReadFile(filepath.Join(dir, name))
		if !bytes.Equal(now, kept[name]) {
			changed = append(changed, name)
		}
	}
	// The release going back returns to. A resumed upgrade's own files are already the new release's, so the
	// record of the upgrade it resumes says which one that was (re-review of 2026-11-16).
	goBackFrom := from
	if len(changed) == 0 {
		dropNewCopy := func() {
			_ = os.RemoveAll(keepDir)
			_ = os.Remove(filepath.Dir(keepDir)) // only when empty
		}
		// The files being this release's is not the machine running it. An upgrade that wrote them and then
		// failed leaves them exactly so, and its record says which upgrade that was; without a record, the
		// services themselves are asked. Only files, record and services together are "already runs".
		unfinished, wasUnfinished := readUpgradeUnfinished(dir)
		if !wasUnfinished {
			brief, stop := context.WithTimeout(ctx, upgradeAlreadyRunsCheck)
			serr := deps.settled(brief, dir, project)
			stop()
			if serr == nil {
				dropNewCopy()
				fmt.Fprintf(stdout, "nothing to write\n\nThis machine already runs release %s: its files are this release's and its services are all running. Nothing was changed and nothing was restarted.\n", to)
				return 0
			}
			fmt.Fprintf(stdout, "nothing to write; the files are release %s and the services are not all running (%v), so the remaining steps are run\n", to, serr)
		} else {
			// What that upgrade replaced is what it kept; the copy just made is of the new files.
			if info, kerr := os.Stat(unfinished.Kept); unfinished.Kept != "" && kerr == nil && info.IsDir() {
				dropNewCopy()
				keepDir = unfinished.Kept
			}
			if strings.TrimSpace(unfinished.From) != "" {
				goBackFrom = unfinished.From
			}
			fmt.Fprintf(stdout, "nothing to write; an earlier upgrade to release %s wrote them and did not finish, so its remaining steps are run\n", to)
		}
	} else {
		fmt.Fprintf(stdout, "done (%s)\n", strings.Join(changed, ", "))
		// From here until the last step passes, this machine's files say one release and nothing has yet shown
		// that it runs it. The record is what a second run reads.
		record, copied := upgradeUnfinished{From: from, To: to, Kept: keepDir}, keepDir
		// ★ A CORRECTED RELEASE MAY BE WHAT FINISHES AN UPGRADE THAT MOVES THE DATABASE. The files this run found are
		// then the unfinished release's, and only the ones that upgrade kept run the previous major. Without them this
		// run saw no move to finish: it left the new database closed, or would have started an empty one.
		if unfinishedAtStart && recordAtStart.Kept != "" && movedTheDatabase(dir, recordAtStart.Kept) {
			record.From, record.Kept, record.Database = recordAtStart.From, recordAtStart.Kept, recordAtStart.Database
			keepDir, goBackFrom = record.Kept, record.From
		}
		if err := writeUpgradeUnfinished(dir, record); err != nil {
			_ = putBack()
			return fail("record that this upgrade has begun: %v. %s", err, putBackNote)
		}
		if keepDir != copied {
			_ = os.RemoveAll(copied)
		} else if _, err = keepTheLogStoreForGoingBack(dir, keepDir, kept, from, to); err != nil {
			_ = putBack()
			return fail("keep this machine's log store settings for going back: %v. %s", err, putBackNote)
		}
	}
	if composeLeftAlone {
		fmt.Fprintf(stdout, "      %s names services this installer does not recognise, so it was left as it is: this machine takes the release's images and not its changes to that file.\n", composeFileName())
	}

	var log bytes.Buffer
	fmt.Fprintf(stdout, "[2/4] fetch this release's images (what is running is not touched) ... ")
	began := deps.now()
	// Only what this machine does not already hold. Every release image is pinned by digest, so an image that is
	// present is the image; asking the registry again failed on a machine whose images were carried in rather than
	// pulled — a machine without access to the registry could not be upgraded at all.
	if err := deps.compose(ctx, dir, &log, "compose", "-p", project, "--env-file", "deployment.env", "pull", "--policy", "missing", "--quiet"); err != nil {
		perr := putBack()
		fmt.Fprintf(stdout, "failed\n")
		fmt.Fprintf(stderr, "%s\n", lastLines(log.String(), 12))
		if perr != nil {
			return fail("the images could not be fetched (%v), and the previous files could not be put back (%v); they are in %s", err, perr, keepDir)
		}
		if resuming {
			return fail("the images could not be fetched (%v). The upgrade to release %s begun earlier is still unfinished: this machine's files are that release's and its services have not all been replaced. Run the same command again", err, to)
		}
		return fail("the images could not be fetched (%v). The previous files were put back; nothing that is running was changed", err)
	}
	fmt.Fprintf(stdout, "done in %s\n", deps.now().Sub(began).Truncate(time.Second))

	fmt.Fprintf(stdout, "[3/4] replace this machine's services (they are interrupted now) ... ")
	began = deps.now()
	log.Reset()
	if movedTheDatabase(dir, keepDir) {
		fmt.Fprintf(stdout, "\n")
		move := &databaseMove{dir: dir, project: project, keepDir: keepDir, env: env, run: deps.run, pause: deps.pause,
			say: func(format string, args ...any) { fmt.Fprintf(stdout, "      database: "+format+"\n", args...) }}
		move.at = func() string { u, _ := readUpgradeUnfinished(dir); return u.Database }
		move.mark = func(step string) error {
			u, _ := readUpgradeUnfinished(dir)
			u.Database = step
			return writeUpgradeUnfinished(dir, u)
		}
		moved, merr := move.move(ctx)
		if merr != nil && !moved {
			if resuming {
				return fail("the data was not moved to PostgreSQL %d (%v). The database of release %s serves again. "+
					"Correct the cause and run the same command again", databaseMajor, merr, goBackFrom)
			}
			if perr := putBack(); perr != nil {
				return fail("the data was not moved to PostgreSQL %d (%v), and the previous files could not be put back (%v); they are in %s", databaseMajor, merr, perr, keepDir)
			}
			return fail("the data was not moved to PostgreSQL %d (%v). This machine's files and database are the previous release's again. "+
				"Correct the cause and run the same command again", databaseMajor, merr)
		}
		if merr != nil {
			return fail("%v. Run the same command again", merr)
		}
		fmt.Fprintf(stdout, "      the other services ... ")
	}
	// ★★★ A SERVICE WHOSE FILE WAS REWRITTEN IS REPLACED TOO (2026-11-17, measured on three regions). `up -d`
	// replaces a container when its image or its definition changed, and a generated file it reads is neither:
	// the door is an upstream HAProxy pinned by digest, so a release that changes only haproxy-edge.cfg left
	// every door running the previous configuration — the file on disk was the new release's, the command
	// reported the services replaced, and the process had never read it. They are replaced first, so the
	// `up -d` that follows finds them as this release defines them and does not interrupt them a second time.
	rewritten := servicesReadingRewrittenFiles(dir, keepDir)
	if len(rewritten) > 0 {
		args := append([]string{"compose", "-p", project, "--env-file", "deployment.env", "up", "-d", "--force-recreate", "--no-deps"}, rewritten...)
		if err := deps.compose(ctx, dir, &log, args...); err != nil {
			fmt.Fprintf(stdout, "failed\n")
			fmt.Fprintf(stderr, "%s\n", lastLines(log.String(), 20))
			return fail("the services that read a rewritten file (%s) were not replaced (%v). The files of release %s are in place and the previous ones are kept in %s. Correct the cause and run the same command again", strings.Join(rewritten, ", "), err, to, keepDir)
		}
		log.Reset()
	}
	if err := deps.compose(ctx, dir, &log, "compose", "-p", project, "--env-file", "deployment.env", "up", "-d", "--remove-orphans"); err != nil {
		fmt.Fprintf(stdout, "failed\n")
		fmt.Fprintf(stderr, "%s\n", lastLines(log.String(), 20))
		return fail("the services were not all replaced (%v). The files of release %s are in place and the previous ones are kept in %s. Correct the cause and run the same command again; to go back, %s", err, to, keepDir, goBackAfterAFailure(dir, keepDir, project))
	}
	// Compose can return without having started everything: a replacement that was cut short earlier leaves a
	// container created and not started, and the next `up` has been seen to pass it by. Asking again is harmless
	// — it restarts nothing that already runs as configured — so a service that has not come up is asked for
	// again before it is waited for to the end.
	settleErr := error(nil)
	for attempt := 1; ; attempt++ {
		if attempt == upgradeSettleAttempts {
			settleErr = deps.settled(ctx, dir, project) // the last wait is for as long as the command was given
			break
		}
		brief, stop := context.WithTimeout(ctx, upgradeSettleBeforeAskingAgain)
		settleErr = deps.settled(brief, dir, project)
		stop()
		if settleErr == nil || ctx.Err() != nil {
			break
		}
		log.Reset()
		if err := deps.compose(ctx, dir, &log, "compose", "-p", project, "--env-file", "deployment.env", "up", "-d", "--remove-orphans"); err != nil {
			settleErr = err
			break
		}
	}
	if err := settleErr; err != nil {
		fmt.Fprintf(stdout, "failed\n")
		return fail("the services were replaced and did not all come up (%v). Look at `docker compose -p %s --env-file deployment.env ps` in %s. The previous files are kept in %s", err, project, dir, keepDir)
	}
	fmt.Fprintf(stdout, "done in %s\n", deps.now().Sub(began).Truncate(time.Second))

	// ★★★ AND A DATABASE IN THREE PLACES ANSWERS A WRITE ONLY ONCE ANOTHER PLACE HAS IT (2026-11-16). Earlier
	// releases left the three-Region layout asynchronous and the other two waiting on one named standby; see
	// verify_one_region_three_nodes_sync.go for what each cost. The setting is the cluster's, so the first
	// machine upgraded applies it for all and the others find it already there.
	//
	// The first machine whose database moved to another major is the new cluster's only member until the next one
	// is upgraded: asked for a second place now, the database would answer no write at all. The next one sets it.
	if env, eerr := readEnvFile(filepath.Join(dir, "deployment.env")); eerr == nil && databasePlaces(env) >= 3 {
		cluster := &databaseMove{dir: dir, project: project, env: env, run: deps.run, pause: deps.pause}
		alone, aerr := cluster.standsAlone(ctx)
		if aerr != nil {
			return fail("this machine's services are replaced, and its database member did not join the others (%v). Run the same command again", aerr)
		}
		if alone {
			fmt.Fprintf(stdout, "      the database has one place until the next machine is upgraded: upgrade it soon\n")
		} else {
			fmt.Fprintf(stdout, "      the database answers a write once another place has it (quorum) ... ")
			var qerr error
			args := append([]string{"compose", "-p", project, "--env-file", "deployment.env", "exec", "-T", "dsse-postgres-a"},
				strings.Fields(databaseQuorumCommand)...)
			for attempt := 0; attempt < upgradeQuorumAttempts; attempt++ {
				if attempt > 0 {
					deps.pause(ctx, upgradeQuorumRetry)
				}
				log.Reset()
				if qerr = deps.compose(ctx, dir, &log, args...); qerr == nil || ctx.Err() != nil {
					break
				}
			}
			if qerr != nil {
				fmt.Fprintf(stdout, "failed\n")
				fmt.Fprintf(stderr, "%s\n", lastLines(log.String(), 10))
				return fail("this machine's services are replaced, and its database could not be set to answer a write only "+
					"once another place has it (%v). Run the same command again once the database members are running", qerr)
			}
			fmt.Fprintf(stdout, "done\n")
		}
	}

	// The deployment-wide check belongs after the LAST machine. One machine holding everything is its own last.
	verifyShell, machines := "", 0
	if plan, perr := LoadPlan(filepath.Join(dir, installPlanFile)); perr == nil {
		for _, r := range plan.Regions {
			machines += len(r.Machines)
		}
		if local, lerr := localInstallMachine(dir); lerr == nil && local == plan.foundingRegion().controlPlane().Name {
			for _, s := range plan.InstallOrder(dir, filepath.Join(dir, installPlanFile)) {
				if strings.HasPrefix(s.Do, "dsse-install -verify ") {
					verifyShell = s.Do
				}
			}
		}
	}
	switch {
	case verifyShell != "" && machines == 1:
		fmt.Fprintf(stdout, "[4/4] check the whole deployment (this waits for the replaced services to come up, and can take several minutes) ... ")
		began = deps.now()
		// A deployment that has just been replaced is still coming up: its control plane answers after its
		// containers run, and its Edges take their configuration after that. A check that fails while that is
		// happening says nothing yet, so it is asked again — a deployment that is broken fails every time.
		if m := controlPlaneURL.FindStringSubmatch(verifyShell); m != nil {
			if err := deps.answering(ctx, m[1], filepath.Join(dir, "deployment-anchor.pem")); err != nil {
				fmt.Fprintf(stdout, "failed\n")
				return fail("this machine's services were replaced with release %s, and its control plane does not answer (%v). The previous files are kept in %s", to, err, keepDir)
			}
		}
		var checked string
		var err error
		for attempt := 1; attempt <= upgradeVerifyAttempts; attempt++ {
			if checked, err = deps.verify(ctx, dir, verifyShell); err == nil || ctx.Err() != nil {
				break
			}
			if attempt < upgradeVerifyAttempts {
				fmt.Fprint(stdout, notReadyYet(checked, attempt))
				deps.pause(ctx, verifyAgainAfter)
			}
		}
		if err != nil {
			fmt.Fprintf(stdout, "failed\n")
			fmt.Fprintf(stderr, "%s\n", whatDidNotPass(checked))
			return fail("this machine runs release %s, and the check of the deployment did not pass (%v). The previous files are kept in %s", to, err, keepDir)
		}
		fmt.Fprintf(stdout, "done in %s\n", deps.now().Sub(began).Truncate(time.Second))
		for _, line := range strings.Split(checked, "\n") {
			if strings.Contains(line, "checks passed") {
				fmt.Fprintf(stdout, "      %s\n", strings.TrimSpace(line))
			}
		}
	default:
		fmt.Fprintf(stdout, "[4/4] check the whole deployment ... not run here: it belongs after the last machine\n")
	}
	if err := os.Remove(filepath.Join(dir, upgradeUnfinishedFile)); err != nil && !os.IsNotExist(err) {
		return fail("this machine runs release %s, and the record of the unfinished upgrade could not be removed (%v); remove %s", to, err, filepath.Join(dir, upgradeUnfinishedFile))
	}
	fmt.Fprintf(stdout, "\nThis machine runs release %s.\n", to)
	fmt.Fprintf(stdout, "  The files it replaced are kept in %s (deployment.env there holds secrets; it is private).\n", keepDir)
	// What the kept files hold says how to go back: read from them, so a resumed upgrade says it too.
	howBack := goBackCommand(dir, keepDir, project)
	if goesBackInTwoSteps(dir, keepDir) {
		howBack = "in the two steps below"
	}
	switch goBackOverrideKeptIn(keepDir) {
	case logStoreGoBackFile:
		// ★ THE FILES ARE NAMED, NOT MERGED BY HAND (re-review of 2026-11-16). Adding only the services to the
		// operator's override left the Keeper's volume undefined and compose refused the project; editing it
		// before the copy had the copy put the unedited one back. Named in one command, compose merges the
		// services and the volumes itself, and the operator's file stays theirs.
		fmt.Fprintf(stdout, "  To go back to release %s, copy them over the files in %s and start the services there with these three files named:\n    %s\n",
			goBackFrom, dir, howBack)
		fmt.Fprintf(stdout, "  This machine has its own %s, kept as it is. Release %s ran this machine's log store without a Keeper; %s keeps it a member of the deployment's replicated log store, and docker compose reads it only when it is named. While release %s runs here, name the same three files in every docker compose command, or add the services and the volumes of %s to your own override; without them the log store refuses every new record. The next upgrade removes %s.\n",
			composeOverrideFile, goBackFrom, logStoreGoBackFile, goBackFrom, logStoreGoBackFile, logStoreGoBackFile)
	case composeOverrideFile:
		fmt.Fprintf(stdout, "  To go back to release %s, copy them over the files in %s and start the services there:\n    %s\n",
			goBackFrom, dir, howBack)
		fmt.Fprintf(stdout, "  They include %s: release %s ran this machine's log store without a Keeper, and this file keeps it a member of the deployment's replicated log store when that release runs again. The next upgrade removes it.\n", composeOverrideFile, goBackFrom)
	default:
		fmt.Fprintf(stdout, "  To go back to release %s, copy them over the files in %s and start the services there:\n    %s\n",
			goBackFrom, dir, howBack)
	}
	if movedTheDatabase(dir, keepDir) {
		fmt.Fprintf(stdout, "  That returns to the PostgreSQL %d database as it was when the data moved: what was changed since is not in it. It stays in the volume %s_%s until you remove it.\n",
			previousDatabaseMajor, project, previousDatabaseVolume)
		if goesBackInTwoSteps(dir, keepDir) {
			fmt.Fprintf(stdout, "  %s\n", twoStepsBack(dir, keepDir, project))
		}
	}
	if machines != 1 {
		fmt.Fprintf(stdout, "  Run the same command on each other machine of this deployment, one machine at a time, and let each come back before the next.\n")
		if verifyShell != "" {
			fmt.Fprintf(stdout, "  When every machine runs this release, check the deployment from this machine:\n    %s\n", verifyShell)
		} else {
			fmt.Fprintf(stdout, "  When every machine runs this release, run the -verify step of the install order on the founding machine.\n")
		}
	}
	return 0
}

// firstFailedCheck is the first check the deployment-wide check reported as failed, as it printed it: what an
// upgrade is waiting for while it asks again.
func firstFailedCheck(checked string) string {
	if failed := failedChecks(checked); len(failed) > 0 {
		return failed[0]
	}
	return "the check did not finish"
}

// failedChecks is every check the deployment-wide check reported as failed. They are read from all it printed:
// the failed ones stand among the others, in the order they were asked.
func failedChecks(checked string) []string {
	var out []string
	for _, line := range strings.Split(checked, "\n") {
		if rest, failed := strings.CutPrefix(strings.TrimSpace(line), "FAIL"); failed {
			out = append(out, strings.TrimSpace(rest))
		}
	}
	return out
}

// whatDidNotPass is what a person reads when the closing check has failed for the last time: the failed checks,
// or how the output ended when the check never got as far as saying.
func whatDidNotPass(checked string) string {
	if failed := failedChecks(checked); len(failed) > 0 {
		return "  FAIL  " + strings.Join(failed, "\n  FAIL  ")
	}
	return lastLines(checked, 25)
}

// upgradeDerivedFiles brings this machine's generated files to what this installer generates, and changes
// nothing else: regenerating with the installer that wrote them leaves every file as it was.
//
// Two things make that true. The machine's shape is taken from the stored plan when the machine holds one — the
// plan knows that a region joined a deployment, which a compose file read back does not say. And a generated
// file that was not here before, and that nothing in this machine's compose file reads, is not left behind: a
// machine prepared from a package holds only what it runs.
// carryPlanSettingsThisReleaseReads writes into deployment.env the plan's own values that this release's
// start scripts read and an earlier release's installation never wrote. A fresh installation gets them when
// the plan is applied; a machine being upgraded keeps its deployment.env, so without this the new start
// script reads a variable that is not there.
//
// DSSE_DEPLOYMENT_CRL_ORIGINS is the case: the plan has always held deployment_crl_origins, and the control
// plane now reads them to name revocation lists in an inspection authority it makes for an organization. An
// upgraded deployment that publishes lists made such authorities with no address in them (review, 2026-11-14).
//
// DSSE_DEPLOYMENT_NODE_ADDRESSES is another (0.6.0): the addresses of the plan's machines, which an Edge carries a
// device's flow to on ports 443 and 80 only. An upgraded Edge that was not told them would refuse nothing.
// Only values the plan holds, only when the setting is absent, and nothing secret.
func carryPlanSettingsThisReleaseReads(dir string, plan *Plan) error {
	if plan == nil {
		return nil
	}
	path := filepath.Join(dir, "deployment.env")
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	env, err := readEnvFile(path)
	if err != nil {
		return err
	}
	add := map[string]string{}
	if len(plan.DeploymentCRLOrigins) > 0 && strings.TrimSpace(env["DSSE_DEPLOYMENT_CRL_ORIGINS"]) == "" {
		add["DSSE_DEPLOYMENT_CRL_ORIGINS"] = strings.Join(plan.DeploymentCRLOrigins, ",")
	}
	if nodes := plan.nodeAddresses(); len(nodes) > 0 && strings.TrimSpace(env["DSSE_DEPLOYMENT_NODE_ADDRESSES"]) == "" {
		add["DSSE_DEPLOYMENT_NODE_ADDRESSES"] = strings.Join(nodes, ",")
	}
	if len(add) == 0 {
		return nil
	}
	mode := os.FileMode(0o600)
	if info, serr := os.Stat(path); serr == nil {
		mode = info.Mode().Perm()
	}
	return writeThroughTheSameFile(path, []byte(PlanEnvironmentFor(string(body), add)), mode)
}

// carryLogStoreSettings writes into deployment.env the machine settings this release added that a machine
// installed with 0.4.3 does not have: its log store membership (the_log_store_is_one_store.go) and, where it runs
// Edges, its region's control planes for the records that are only stored. Each is derived from the plan — the
// same values every machine of the deployment derives — and added only where it is absent; a one-host deployment
// without a plan gets its one log store member.
func carryLogStoreSettings(dir string, plan *Plan) error {
	path := filepath.Join(dir, "deployment.env")
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	env, err := readEnvFile(path)
	if err != nil {
		return err
	}
	add := map[string]string{}
	if plan != nil {
		local, lerr := localInstallMachine(dir)
		if lerr != nil || strings.TrimSpace(local) == "" {
			return nil // not a machine of this plan's: nothing here to derive from
		}
		machineEnv, merr := plan.MachineEnvironment(local)
		if merr != nil {
			return merr
		}
		keys := append(append([]string{}, logStoreEnvironmentKeys...), "DSSE_CP_INGEST_TARGETS")
		// The log store keys go together: a machine names all of its membership or none of it.
		if strings.TrimSpace(env["DSSE_LOG_STORE_MEMBERS"]) != "" {
			keys = []string{"DSSE_CP_INGEST_TARGETS"}
		}
		for _, k := range keys {
			if v := machineEnv[k]; v != "" && strings.TrimSpace(env[k]) == "" {
				add[k] = v
			}
		}
	} else if strings.TrimSpace(env["DSSE_LOG_STORE_MEMBERS"]) == "" && strings.TrimSpace(env["DSSE_ETCD_A_NAME"]) == "dsse-store-a" {
		add = oneMachineLogStoreEnvironment("dsse-store-a")
	}
	if len(add) == 0 {
		return nil
	}
	mode := os.FileMode(0o600)
	if info, serr := os.Stat(path); serr == nil {
		mode = info.Mode().Perm()
	}
	return writeThroughTheSameFile(path, []byte(PlanEnvironmentFor(string(body), add)), mode)
}

func upgradeDerivedFiles(dir string) error {
	plan, planErr := LoadPlan(filepath.Join(dir, installPlanFile))
	if planErr != nil {
		plan = nil
	}
	if err := carryLogStoreSettings(dir, plan); err != nil {
		return err
	}
	// Before the compose file is written again: it does not start a database member without this.
	if err := carryDatabaseManagerCredential(dir); err != nil {
		return err
	}
	if plan != nil {
		if err := carryPlanSettingsThisReleaseReads(dir, plan); err != nil {
			return err
		}
		if local, lerr := localInstallMachine(dir); lerr == nil {
			if region, machine, ok := plan.find(local); ok {
				shape := plan.shapeOf(region, machine)
				saved := shapeOverride
				shapeOverride = &shape
				defer func() { shapeOverride = saved }()
			}
		}
	}
	// What each generated file held before, so that one nothing reads can be put back as it was.
	before := map[string][]byte{}
	for _, name := range generatedFileNames {
		if body, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			before[name] = body
		}
	}
	var err error
	if _, kerr := os.Stat(filepath.Join(dir, agentPolicySigningKeyFile)); kerr == nil {
		err = repairDerivedFiles(dir)
	} else {
		regeneratingDerivedFiles = true
		derivedFileOutcomes = nil
		err = rewriteGeneratedFiles(dir)
		regeneratingDerivedFiles = false
	}
	if err != nil {
		return err
	}
	compose, _ := os.ReadFile(filepath.Join(dir, composeFileName()))
	for _, name := range generatedFileNames {
		// The compose file names what it reads as "./<file>:<path in the container>". A file it does not name
		// is read by nothing on this machine; rewriting or creating it would be a change with no effect that
		// the operator is then shown as one.
		if bytes.Contains(compose, []byte("\"./"+name+":")) {
			continue
		}
		path := filepath.Join(dir, name)
		if body, had := before[name]; had {
			if now, rerr := os.ReadFile(path); rerr != nil || !bytes.Equal(now, body) {
				mode := os.FileMode(0o644)
				if info, serr := os.Stat(path); serr == nil {
					mode = info.Mode().Perm()
				}
				if werr := os.WriteFile(path, body, mode); werr != nil {
					return werr
				}
			}
		} else if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
			return rerr
		}
	}
	return nil
}

// servicesReadingRewrittenFiles names the compose services that mount a generated file whose content is not what
// keepDir holds: the copy made before this upgrade — or the one it resumes — wrote anything. A file keepDir does
// not hold is new with this release; whatever reads it is replaced or created by its definition.
//
// The services are read from the compose file as this installer writes it: a service is a name at two spaces
// under "services:", and what it mounts is a line `- "./<file>:<path>"` beneath it.
func servicesReadingRewrittenFiles(dir, keepDir string) []string {
	rewritten := map[string]bool{}
	for _, name := range generatedFileNames {
		before, berr := os.ReadFile(filepath.Join(keepDir, name))
		now, nerr := os.ReadFile(filepath.Join(dir, name))
		if berr == nil && nerr == nil && !bytes.Equal(before, now) {
			rewritten[name] = true
		}
	}
	if len(rewritten) == 0 {
		return nil
	}
	return servicesMounting(dir, rewritten)
}

// servicesMounting names the compose services that mount one of files, as the compose file in dir is written.
func servicesMounting(dir string, files map[string]bool) []string {
	compose, err := os.ReadFile(filepath.Join(dir, composeFileName()))
	if err != nil || len(files) == 0 {
		return nil
	}
	rewritten := files
	var out []string
	seen := map[string]bool{}
	service, inServices := "", false
	for _, line := range strings.Split(string(compose), "\n") {
		switch {
		case line == "services:":
			inServices = true
			continue
		case line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#"):
			inServices = false // another top-level key
			continue
		}
		if !inServices {
			continue
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(strings.TrimSpace(line), ":") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			service = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		mount := strings.TrimSpace(line)
		if service == "" || !strings.HasPrefix(mount, "- \"./") {
			continue
		}
		file := strings.TrimPrefix(mount, "- \"./")
		if i := strings.Index(file, ":"); i > 0 && rewritten[file[:i]] && !seen[service] {
			seen[service] = true
			out = append(out, service)
		}
	}
	sort.Strings(out)
	return out
}

// generatedFileNames are the files beside the compose file that this installer derives.
var generatedFileNames = []string{"haproxy.cfg", "haproxy-edge.cfg", "haproxy-postgres.cfg", "haproxy-resource-entrypoint.sh", clickhouseEntrypointFile,
	"start-control-plane.sh", "start-edge.sh", "start-archive-alert-publisher.sh"}

func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// captureProcessStdout runs fn with the process's standard output collected into buf. The acts that regenerate a
// deployment's files report through fmt.Printf; an upgrade says its own four lines and keeps that report for a
// failure.
func captureProcessStdout(buf *bytes.Buffer, fn func() error) error {
	r, w, err := os.Pipe()
	if err != nil {
		return fn()
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan struct{})
	go func() { _, _ = io.Copy(buf, r); close(done) }()
	ferr := fn()
	os.Stdout = saved
	w.Close()
	<-done
	r.Close()
	return ferr
}

// runningComposeProject asks Docker which project was started from this directory's compose file. What is
// running is the authority on its own name: a project name guessed from a plan can be right and still not be
// the one an operator started.
func runningComposeProject(ctx context.Context, dir string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "compose", "ls", "--all", "--format", "json").Output()
	if err != nil {
		return "", fmt.Errorf("Docker with Compose v2 is needed on this machine, and `docker compose ls` failed: %v", err)
	}
	return composeProjectFor(out, filepath.Join(dir, composeFileName()))
}

func composeProjectFor(listing []byte, composePath string) (string, error) {
	var rows []struct {
		Name        string `json:"Name"`
		ConfigFiles string `json:"ConfigFiles"`
	}
	if err := json.Unmarshal(listing, &rows); err != nil {
		return "", fmt.Errorf("`docker compose ls` did not answer in the form this installer reads: %v", err)
	}
	want := composePath
	if real, err := filepath.EvalSymlinks(composePath); err == nil {
		want = real
	}
	found := []string{}
	for _, row := range rows {
		for _, f := range strings.Split(row.ConfigFiles, ",") {
			f = strings.TrimSpace(f)
			if real, err := filepath.EvalSymlinks(f); err == nil {
				f = real
			}
			if f == want {
				found = append(found, row.Name)
			}
		}
	}
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		return found[0], nil
	}
	return "", fmt.Errorf("more than one compose project runs from %s (%s); name the one to upgrade with -project", composePath, strings.Join(found, ", "))
}

// composeServicesNotRunning reads `docker compose ps --all --format json` — one JSON array, or one object a line,
// depending on the Compose version — and names what is neither running nor finished cleanly.
func composeServicesNotRunning(listing []byte) ([]string, int, error) {
	type row struct {
		Service, State, Health string
		ExitCode               int
	}
	var rows []row
	trimmed := bytes.TrimSpace(listing)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, 0, err
		}
	} else {
		for _, line := range bytes.Split(trimmed, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var r row
			if err := json.Unmarshal(line, &r); err != nil {
				return nil, 0, err
			}
			rows = append(rows, r)
		}
	}
	waiting := []string{}
	for _, r := range rows {
		// A service that ran once and ended cleanly — the database's initialisation, its certificate
		// preparation — has done what it is for. Waiting for it to be "running" waits for ever.
		if r.State == "exited" && r.ExitCode == 0 {
			continue
		}
		if r.State != "running" || r.Health == "starting" || r.Health == "unhealthy" {
			waiting = append(waiting, r.Service+" ("+strings.TrimSpace(r.State+" "+r.Health)+")")
		}
	}
	sort.Strings(waiting)
	return waiting, len(rows), nil
}

func composeSettled(ctx context.Context, dir, project string) error {
	waiting := []string{"nothing listed"}
	for {
		cmd, err := installerComposeCommand(ctx, dir, "compose", "-p", project, "--env-file", "deployment.env", "ps", "--all", "--format", "json")
		if err != nil {
			return err
		}
		if out, err := cmd.Output(); err == nil {
			var total int
			if waiting, total, err = composeServicesNotRunning(out); err == nil && total > 0 && len(waiting) == 0 {
				return nil
			}
			if total == 0 {
				waiting = []string{"nothing listed"}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("not running when the time allowed ran out: %s", strings.Join(waiting, ", "))
		case <-time.After(2 * time.Second):
		}
	}
}

func realUpgradeDeps() upgradeDeps {
	return upgradeDeps{
		compose: func(ctx context.Context, dir string, out io.Writer, args ...string) error {
			cmd, err := installerComposeCommand(ctx, dir, args...)
			if err != nil {
				return err
			}
			cmd.Stdout, cmd.Stderr = out, out
			return cmd.Run()
		},
		run: func(ctx context.Context, dir string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
			cmd, err := installerComposeCommand(ctx, dir, args...)
			if err != nil {
				return err
			}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
			return cmd.Run()
		},
		project: runningComposeProject,
		derived: upgradeDerivedFiles,
		settled: composeSettled,
		verify: func(ctx context.Context, dir, shell string) (string, error) {
			self, err := os.Executable()
			if err != nil {
				return "", err
			}
			// The step calls `dsse-install` by name, as the printed order does. Make that name this binary.
			binDir, err := os.MkdirTemp("", "dsse-install-self-")
			if err != nil {
				return "", err
			}
			defer os.RemoveAll(binDir)
			if err := os.Symlink(self, filepath.Join(binDir, "dsse-install")); err != nil {
				return "", err
			}
			var out bytes.Buffer
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", shell)
			cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
			cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			err = cmd.Run()
			return out.String(), err
		},
		answering: waitForControlPlane,
		pause: func(ctx context.Context, d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		},
		now: time.Now,
	}
}
