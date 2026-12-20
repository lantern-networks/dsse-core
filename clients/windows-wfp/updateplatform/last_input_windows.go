//go:build windows

package updateplatform

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows half of last_input.go: the reporter, and how the service starts it in a session.

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	procGetLastInputInfo  = user32.NewProc("GetLastInputInfo")
	procGetTickCount      = kernel32.NewProc("GetTickCount")
	procGetTickCount64    = kernel32.NewProc("GetTickCount64")
	reporterTimeout       = 10 * time.Second
	reporterOutputLimit   = 256
	reporterDesktop       = `winsta0\default`
	errReporterWrongPlace = errors.New("the reporter is not running in the session it was started for")
)

// ReportLastInput is the reporter (dsse-updater.exe --report-last-input): it writes how long ago the last input in
// its own session was, and returns the exit code.
func ReportLastInput(w io.Writer) int {
	var li struct {
		cbSize uint32
		dwTime uint32
	}
	li.cbSize = uint32(unsafe.Sizeof(li))
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&li))); r == 0 {
		return 1
	}
	now, _, _ := procGetTickCount.Call()
	_, _ = io.WriteString(w, formatLastInput(uint32(now)-li.dwTime)) // both wrap at 49.7 days; the difference does not
	return 0
}

// reporterIdle is how observeSessions reads a session's idle time when the terminal-services API has none. A
// variable for the tests.
var reporterIdle = func(sessionID uint32) (time.Duration, bool) {
	exe, arg, err := reporterCommand()
	if err != nil {
		return 0, false
	}
	out, err := runReporterInSession(sessionID, exe, arg)
	if err != nil {
		return 0, false
	}
	up, _, _ := procGetTickCount64.Call()
	return parseLastInput(out, time.Duration(up)*time.Millisecond)
}

// reporterCommand is the reporter: this process's own image (dsse-updater.exe) with --report-last-input. A variable
// for the tests, whose image is the test binary.
var reporterCommand = func() (exe, arg string, err error) {
	exe, err = os.Executable()
	return exe, "--" + ReportLastInputFlag, err
}

// reporterSession is the session the OS says a process runs in. A variable for the tests.
var reporterSession = func(pid uint32) (uint32, error) {
	var s uint32
	err := windows.ProcessIdToSessionId(pid, &s)
	return s, err
}

// runReporterInSession starts exe in session sessionID as this process's own account (SYSTEM for the service; it
// needs SeTcbPrivilege to move a token to another session), with no window, and returns what it wrote. The only
// handle it inherits is the write end of a pipe made for it.
func runReporterInSession(sessionID uint32, exe, arg string) (string, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &self); err != nil {
		return "", err
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityIdentification, windows.TokenPrimary, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	sid := sessionID
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), uint32(unsafe.Sizeof(sid))); err != nil {
		return "", fmt.Errorf("move the token to session %d: %w", sessionID, err)
	}

	var rd, wr windows.Handle
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err := windows.CreatePipe(&rd, &wr, &sa, 0); err != nil {
		return "", err
	}
	rf := os.NewFile(uintptr(rd), "reporter") // owns rd from here
	defer rf.Close()
	wrOpen := true
	defer func() {
		if wrOpen {
			windows.CloseHandle(wr)
		}
	}()
	if err := windows.SetHandleInformation(rd, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return "", err
	}

	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return "", err
	}
	defer attrs.Delete()
	handles := []windows.Handle{wr}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return "", err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	si.StdOutput, si.StdErr = wr, wr
	si.Desktop, _ = windows.UTF16PtrFromString(reporterDesktop)
	cmd, err := windows.UTF16PtrFromString(syscall.EscapeArg(exe) + " " + arg)
	if err != nil {
		return "", err
	}
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return "", err
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, true,
		windows.CREATE_NO_WINDOW|windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, nil, nil,
		&si.StartupInfo, &pi); err != nil {
		return "", fmt.Errorf("start the reporter in session %d: %w", sessionID, err)
	}
	defer windows.CloseHandle(pi.Process)
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(wr) // the child holds the only write end now: EOF comes when it exits
	wrOpen = false

	// The OS, not the child, says where it runs.
	if got, err := reporterSession(pi.ProcessId); err != nil || got != sessionID {
		_ = windows.TerminateProcess(pi.Process, 1)
		return "", errors.Join(errReporterWrongPlace, err)
	}

	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		var buf bytes.Buffer
		_, err := io.Copy(&buf, io.LimitReader(rf, int64(reporterOutputLimit)+1))
		done <- result{buf.Bytes(), err}
	}()
	ev, err := windows.WaitForSingleObject(pi.Process, uint32(reporterTimeout/time.Millisecond))
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		<-done
		return "", fmt.Errorf("the reporter in session %d did not finish in %v", sessionID, reporterTimeout)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil || code != 0 {
		<-done
		return "", fmt.Errorf("the reporter in session %d ended with %d (%v)", sessionID, code, err)
	}
	r := <-done
	if len(r.out) > reporterOutputLimit {
		return "", fmt.Errorf("the reporter in session %d wrote more than %d bytes", sessionID, reporterOutputLimit)
	}
	return string(r.out), nil
}
