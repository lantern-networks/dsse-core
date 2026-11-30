package certreload

import (
	"sort"
	"strings"
	"sync"
)

// The certificate files this process presents or serves, for the fleet view's word on when they end (B4).
var (
	presentedMu    sync.Mutex
	presentedFiles = map[string]bool{}
)

// NotePresented records a certificate file this process presents or serves.
func NotePresented(certFile string) {
	if certFile = strings.TrimSpace(certFile); certFile == "" {
		return
	}
	presentedMu.Lock()
	presentedFiles[certFile] = true
	presentedMu.Unlock()
}

// PresentedFiles are the certificate files this process presents or serves.
func PresentedFiles() []string {
	presentedMu.Lock()
	defer presentedMu.Unlock()
	out := make([]string, 0, len(presentedFiles))
	for f := range presentedFiles {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
