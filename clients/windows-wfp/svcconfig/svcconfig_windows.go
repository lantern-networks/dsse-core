//go:build windows

// Package svcconfig reads a service's registered command line, the way the service control manager will start it.
//
// It is shared by the installer helper (profileapply), which captures and restores the verification conditions
// carried on the agent's service command lines, and by the updater, whose hand-run commands must use the
// publisher the deployment installed rather than whatever was typed. One reader and one parser, so the two cannot
// disagree about what a service names.
package svcconfig

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// Args reads one service's argument list.
//
// found=false means the service is genuinely not installed. An error means the answer could NOT be established
// (no service manager, access denied, an unreadable or unparseable configuration) and must not be read as an
// absence.
func Args(name string) (args []string, found bool, err error) {
	// SC_MANAGER_CONNECT, not mgr.Connect: mgr.Connect asks for SC_MANAGER_ALL_ACCESS, which a reader does not
	// need and an unprivileged caller is refused. Connect to enumerate, then open the one service for
	// SERVICE_QUERY_CONFIG.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, false, fmt.Errorf("open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(scm)

	h, err := windows.OpenService(scm, windows.StringToUTF16Ptr(name), windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open %s for reading: %w", name, err)
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return nil, true, fmt.Errorf("read %s configuration: %w", name, err)
	}
	_, args, derr := Decompose(cfg.BinaryPathName)
	if derr != nil {
		return nil, true, fmt.Errorf("%s: %w", name, derr)
	}
	return args, true, nil
}

// Decompose separates an ImagePath into the executable and its arguments with Windows' own rules
// (DecomposeCommandLine, the rules CommandLineToArgvW and CreateProcess use), so a quoted value with spaces, an
// escaped quote, an empty argument and a trailing backslash all read back as the service will receive them.
//
// An unparseable ImagePath is an error, not an empty argument list.
func Decompose(imagePath string) (exe string, args []string, err error) {
	p := strings.TrimSpace(imagePath)
	if p == "" {
		return "", nil, fmt.Errorf("the ImagePath is empty")
	}
	parts, err := windows.DecomposeCommandLine(p)
	if err != nil {
		return "", nil, fmt.Errorf("parse the ImagePath %q: %w", imagePath, err)
	}
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return "", nil, fmt.Errorf("the ImagePath %q names no executable", imagePath)
	}
	return parts[0], parts[1:], nil
}

// Compose rebuilds a service command line from an executable and its arguments, quoting and escaping each one the
// way CreateProcess reads it back.
func Compose(exe string, args []string) string {
	return windows.ComposeCommandLine(append([]string{exe}, args...))
}
