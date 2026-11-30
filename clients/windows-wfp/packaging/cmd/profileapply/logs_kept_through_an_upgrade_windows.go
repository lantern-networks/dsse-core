//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// doKeepLogsBeforeUpgrade keeps the logs of the version being replaced (logs_kept_through_an_upgrade.go), from the
// directory the running service's binary is in. It says what it kept, and what it could not, and never fails the
// upgrade.
func doKeepLogsBeforeUpgrade(w io.Writer) {
	dir, err := installedServiceDir("DsseSteer")
	if err != nil || dir == "" {
		dir = filepath.Join(os.Getenv("ProgramFiles"), "DSSE")
	}
	kept, err := keepLogsThroughAnUpgrade(dir, logsKeptDir(), time.Now())
	if len(kept) > 0 {
		fmt.Fprintf(w, "profileapply: pre-upgrade capture: the logs of the version being replaced are kept in %s: %s\n",
			logsKeptDir(), strings.Join(kept, " "))
	}
	if err != nil {
		fmt.Fprintf(w, "profileapply: pre-upgrade capture: not every log of the version being replaced could be kept (%v); "+
			"the upgrade goes on\n", err)
	}
}

// installedServiceDir is the directory of the named service's binary; "" where the service is not installed.
func installedServiceDir(name string) (string, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", fmt.Errorf("open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(scm)
	h, err := windows.OpenService(scm, windows.StringToUTF16Ptr(name), windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return "", nil
		}
		return "", fmt.Errorf("open %s for reading: %w", name, err)
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return "", fmt.Errorf("read %s configuration: %w", name, err)
	}
	exe, _, err := decomposeImagePath(cfg.BinaryPathName)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return filepath.Dir(exe), nil
}
