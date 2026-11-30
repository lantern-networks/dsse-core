package certreload

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// ReadAtHandshake is a certificate and key presented as their files are at each new connection.
//
// ★ THE DEPLOYMENT RENEWS ITS CERTIFICATES IN PLACE (B4, decided 2026-11-21). The renewal service writes a later
// certificate for the same key over the file a process reads, and a pair loaded once at start would be presented
// until the process happened to restart — past its end, for a process that runs longer than a certificate lives.
// Read here, a renewal is presented from the next connection on, with no restart. The files are looked at (two
// stats) at each handshake and read again only when either has changed; a pair that does not load — a file read
// while it was being written — leaves the last pair that did, and says so at most once a minute.
type ReadAtHandshake struct {
	certFile, keyFile string

	mu      sync.Mutex
	current *tls.Certificate
	seen    [2]fileStamp
	warned  time.Time
}

type fileStamp struct {
	size    int64
	modTime time.Time
}

func stampOf(path string) (fileStamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{info.Size(), info.ModTime()}, nil
}

// NewReadAtHandshake loads the pair; it fails when the pair does not load now, so nothing starts without one.
func NewReadAtHandshake(certFile, keyFile string) (*ReadAtHandshake, error) {
	p := &ReadAtHandshake{certFile: strings.TrimSpace(certFile), keyFile: strings.TrimSpace(keyFile)}
	c, k, err := p.stamps()
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(p.certFile, p.keyFile)
	if err != nil {
		return nil, err
	}
	p.current, p.seen = &pair, [2]fileStamp{c, k}
	NotePresented(p.certFile)
	return p, nil
}

func (p *ReadAtHandshake) stamps() (fileStamp, fileStamp, error) {
	c, err := stampOf(p.certFile)
	if err != nil {
		return fileStamp{}, fileStamp{}, err
	}
	k, err := stampOf(p.keyFile)
	return c, k, err
}

// Current is the pair as the files are now, or the last pair that loaded.
func (p *ReadAtHandshake) Current() *tls.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, k, err := p.stamps()
	if err == nil && [2]fileStamp{c, k} == p.seen {
		return p.current
	}
	if err == nil {
		pair, lerr := tls.LoadX509KeyPair(p.certFile, p.keyFile)
		if lerr == nil {
			p.current, p.seen = &pair, [2]fileStamp{c, k}
			return p.current
		}
		err = lerr
	}
	if time.Since(p.warned) > time.Minute {
		p.warned = time.Now()
		log.Printf("★ certificate %s could not be read again (%v) — presenting the one read before", p.certFile, err)
	}
	return p.current
}

// GetCertificate serves the pair (tls.Config.GetCertificate).
func (p *ReadAtHandshake) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := p.Current(); c != nil {
		return c, nil
	}
	return nil, fmt.Errorf("no certificate for %s", p.certFile)
}

// GetClientCertificate presents the pair (tls.Config.GetClientCertificate).
func (p *ReadAtHandshake) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return p.GetCertificate(nil)
}
