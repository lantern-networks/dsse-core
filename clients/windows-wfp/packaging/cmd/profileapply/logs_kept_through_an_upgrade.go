package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// logs_kept_through_an_upgrade.go — the logs of the version being replaced outlive the replacement.
//
// ★★★ AN UPGRADE ERASED THE RECORD OF WHAT HAPPENED BEFORE IT (0.4.3 acceptance, 2026-11-15). The logs are written
// beside the binaries, and the package removes them by name when it is removed (RemoveFile On="uninstall"). A
// major upgrade removes the old product, so its removal deleted dsse-steer.log — 237 KB of the version before —
// and what happened before and during the upgrade could not be followed afterwards.
//
// So, before the old product is removed (the capture that runs then, capture_before_upgrade_windows.go), its logs
// are moved out of the install directory into the machine's state directory, each under its name with the moment
// it was kept. The old product's removal finds no file of the name it removes. A full uninstall removes them
// with the rest, as it removes the current logs.

// logsKeptThroughAnUpgrade are the logs the package writes beside its binaries and removes when it is removed.
var logsKeptThroughAnUpgrade = []string{"dsse-steer.log", "dsse-watchdog.log", "dsse-updater.log"}

// logsKeptDirName is where, in the machine's state directory, the logs of replaced versions are kept.
const logsKeptDirName = "logs-before-upgrade"

// logsKeptRecordName is the record, beside the kept logs, of what each upgrade kept and what it could not.
//
// 0.5.0 integration walk: the logs were kept, and nothing said so. The step that keeps them runs as an installer
// custom action, whose output Windows Installer does not put in install.log, so neither the move nor a failure to
// move could be traced afterwards. The record is written where the kept logs are, under the same access.
const logsKeptRecordName = "kept.txt"

// keepLogsThroughAnUpgrade moves the logs in installDir into keptDir, each named after itself and the moment now,
// and answers which it kept. A log that is not there is not an error.
func keepLogsThroughAnUpgrade(installDir, keptDir string, now time.Time) ([]string, error) {
	var kept []string
	var problems []error
	stamp := now.UTC().Format("20060102T150405Z")
	for _, name := range logsKeptThroughAnUpgrade {
		from := filepath.Join(installDir, name)
		if _, err := os.Stat(from); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if err := os.MkdirAll(keptDir, 0o700); err != nil {
			return kept, fmt.Errorf("make %s: %w", keptDir, err)
		}
		to := filepath.Join(keptDir, strings.TrimSuffix(name, ".log")+"-"+stamp+".log")
		if err := moveFile(from, to); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", name, err))
			continue
		}
		kept = append(kept, filepath.Base(to))
	}
	if len(kept) > 0 || len(problems) > 0 {
		if err := recordWhatWasKept(installDir, keptDir, now, kept, problems); err != nil {
			problems = append(problems, err)
		}
	}
	return kept, errors.Join(problems...)
}

// recordWhatWasKept appends one upgrade's line, and one line per log it could not keep, to the record beside the
// kept logs.
func recordWhatWasKept(installDir, keptDir string, now time.Time, kept []string, problems []error) error {
	if err := os.MkdirAll(keptDir, 0o700); err != nil {
		return fmt.Errorf("make %s: %w", keptDir, err)
	}
	at := now.UTC().Format(time.RFC3339)
	var b strings.Builder
	if len(kept) > 0 {
		fmt.Fprintf(&b, "%s kept from %s: %s\n", at, installDir, strings.Join(kept, " "))
	}
	for _, p := range problems {
		fmt.Fprintf(&b, "%s not kept: %v\n", at, p)
	}
	f, err := os.OpenFile(filepath.Join(keptDir, logsKeptRecordName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("record what was kept: %w", err)
	}
	_, werr := f.WriteString(b.String())
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("record what was kept: %w", err)
	}
	return nil
}

// moveFile renames from to to. Where it cannot — the running service still holds the log open, which Windows does
// not let a rename take, or the two are on different volumes — it copies, and removes what it can: what was
// copied is the record kept, and a log left behind goes with the old product as it always did.
func moveFile(from, to string) error {
	if err := os.Rename(from, to); err == nil {
		return nil
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		in.Close()
		return err
	}
	_, cerr := io.Copy(out, in)
	in.Close()
	if err := errors.Join(cerr, out.Sync(), out.Close()); err != nil {
		_ = os.Remove(to)
		return err
	}
	_ = os.Remove(from)
	return nil
}

// removeLogsKeptThroughUpgrades removes the kept logs, at a full uninstall.
func removeLogsKeptThroughUpgrades(keptDir string) error {
	if strings.TrimSpace(keptDir) == "" {
		return nil
	}
	err := os.RemoveAll(keptDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// logsKeptDir is where the logs of replaced versions are kept on this machine; empty where it has no state
// directory.
func logsKeptDir() string {
	dir := deploymentMaterialDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, logsKeptDirName)
}
