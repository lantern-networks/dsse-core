package main

// A plain http connection is decided when it opens and is then relayed as bytes. A client may send a second request on
// it, for another site at the same address, and that site's own rule was never asked. requestWatch reads along: it lets
// the bytes through as they come and asks permit about every request, before the last byte of its head — without which
// a server does not answer — goes on. What an earlier request was allowed is not remembered: the rules may have changed.
//
// It has to find where each request ends, so anything two readers could delimit differently ends the connection: both a
// length and a chunked body, a repeated length or Host, a bare line feed, a folded header. A connection that does not
// speak http is recognised by its first bytes and left alone. Of a TLS connection the server name is read, once.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lantern-networks/dsse-core/interception"
)

type watchState int

const (
	watchStart watchState = iota // before a request line, or its first bytes
	watchHeader
	watchBody
	watchChunkSize
	watchChunkEnd
	watchTrailer
	watchTLS
	watchPassing // not http, or no longer: nothing more is read here
)

type requestWatch struct {
	net.Conn
	// permit is asked with how the client speaks, "https" or "http", and the site; "" when it names none.
	permit func(scheme, name string) bool
	// http2 lets a client that starts with http/2 through; its requests are not read.
	http2 bool

	state    watchState
	inLine   bool   // some of the current line has been read
	line     []byte // the current line, or a ClientHello
	heads    int    // requests whose head has been read
	tls      bool
	ech      bool  // the ClientHello permit is asked about carries the ECH extension
	switched bool  // a request asked for another protocol, so what follows may not be http
	left     int64 // of a body or a chunk
	chunk    bool
	head     requestHead
}

type requestHead struct {
	hosts            []string
	length           int64
	hasHost, hasSize bool
	chunked, connect bool
	old              bool // http/1.0
}

// maxWatchedLine bounds what is kept to read one line of a head.
const maxWatchedLine = 256 << 10

func (w *requestWatch) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if n > 0 && !w.feed(p[:n]) {
		_ = w.Conn.Close()
		return 0, io.EOF
	}
	return n, err
}

// The bridge half-closes through these; embedding net.Conn does not promote them.
func (w *requestWatch) CloseWrite() error {
	if c, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return errors.ErrUnsupported // the bridge then ends the whole flow, which is how a device is told
}

// WaitsForDevice too: without it a download the browser paused is ended as an idle flow.
func (w *requestWatch) WaitsForDevice() int {
	if c, ok := w.Conn.(interface{ WaitsForDevice() int }); ok {
		return c.WaitsForDevice()
	}
	return 0
}

func (w *requestWatch) CloseRead() error {
	if c, ok := w.Conn.(interface{ CloseRead() error }); ok {
		return c.CloseRead()
	}
	return nil
}

// feed reads the next bytes of the connection and reports whether they may go on.
func (w *requestWatch) feed(b []byte) bool {
	for len(b) > 0 {
		switch w.state {
		case watchPassing:
			return true
		case watchTLS:
			w.line = append(w.line, b...)
			return w.clientHello()
		case watchBody:
			n := int64(len(b))
			if n > w.left {
				n = w.left
			}
			b, w.left = b[n:], w.left-n
			if w.left == 0 {
				w.state = watchStart
				if w.chunk {
					w.state = watchChunkEnd
				}
			}
			continue
		}
		if w.state == watchStart && !w.inLine && b[0] == 0x16 && w.mayNotBeHTTP() {
			w.state, w.tls = watchTLS, true
			continue
		}
		part, rest, whole := b, []byte(nil), false
		if at := bytes.IndexByte(b, '\n'); at >= 0 {
			part, rest, whole = b[:at+1], b[at+1:], true
		}
		w.line, w.inLine, b = append(w.line, part...), true, rest
		if w.state == watchStart && !beginsRequestLine(w.line) {
			return w.notHTTP()
		}
		if len(w.line) > maxWatchedLine {
			return w.state == watchStart && w.notHTTP()
		}
		if !whole {
			return true
		}
		line := string(w.line)
		w.line, w.inLine = w.line[:0], false
		text, ok := strings.CutSuffix(line, "\r\n")
		if w.state == watchStart && strings.Trim(line, "\r\n") == "" {
			continue // servers skip empty lines before a request
		}
		if !ok || strings.ContainsAny(text, "\r\x00") {
			if w.state == watchStart && !strings.Contains(strings.ToLower(line), "http/") {
				return w.notHTTP()
			}
			return false
		}
		if !w.readLine(text) {
			return false
		}
	}
	return true
}

// mayNotBeHTTP: at the start of a connection, or after a request that asked for another protocol.
func (w *requestWatch) mayNotBeHTTP() bool { return w.heads == 0 || w.switched }

func (w *requestWatch) notHTTP() bool {
	if !w.mayNotBeHTTP() {
		return false
	}
	w.state, w.line = watchPassing, nil
	return true
}

func (w *requestWatch) clientHello() bool {
	if len(w.line) < 5 || len(w.line) < 5+int(w.line[3])<<8+int(w.line[4]) {
		return true
	}
	name, _, err := interception.PeekClientHelloSNI(bytes.NewReader(w.line))
	w.ech = interception.ClientHelloOffersECH(w.line)
	w.state, w.line = watchPassing, nil
	name = plainHostName(name)
	if err != nil {
		name = ""
	}
	return w.permit("https", name)
}

var requestLine = regexp.MustCompile("^([!#$%&'*+.^_`|~0-9A-Za-z-]+) ([^ \t]+) HTTP/1\\.([01])$")

// beginsRequestLine reports whether b can be the start of a request line: a method, then a space.
func beginsRequestLine(b []byte) bool {
	b = bytes.TrimLeft(b, "\r\n")
	for i, c := range b {
		if c == ' ' || c == '\t' {
			return i > 0
		}
		if i >= 64 || !isTokenByte(c) {
			return false
		}
	}
	return true
}

func isTokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func (w *requestWatch) readLine(line string) bool {
	switch w.state {
	case watchStart:
		line = strings.TrimLeft(line, "\r\n")
		m := requestLine.FindStringSubmatch(line)
		if m == nil {
			if line == "PRI * HTTP/2.0" && w.http2 {
				return w.notHTTP() && w.permit("http", "")
			}
			return !strings.Contains(strings.ToLower(line), "http/") && w.notHTTP()
		}
		w.head = requestHead{connect: m[1] == "CONNECT", old: m[3] == "0"}
		w.state = watchHeader
		target := m[2]
		if !w.head.connect {
			_, after, absolute := strings.Cut(target, "://")
			if !absolute || strings.HasPrefix(target, "/") {
				return true
			}
			target, _, _ = strings.Cut(after, "/")
			target, _, _ = strings.Cut(target, "?")
		}
		return w.names(target)
	case watchHeader:
		if line == "" {
			return w.endOfHead()
		}
		return w.header(line)
	case watchChunkSize:
		size, _, _ := strings.Cut(line, ";")
		n, err := strconv.ParseUint(strings.TrimRight(size, " \t"), 16, 60)
		if err != nil {
			return false
		}
		if w.left, w.state = int64(n), watchBody; n == 0 {
			w.state = watchTrailer
		}
	case watchChunkEnd:
		w.state = watchChunkSize
		return line == ""
	case watchTrailer:
		if line == "" {
			w.state = watchStart
		}
	}
	return true
}

func (w *requestWatch) header(line string) bool {
	key, value, ok := strings.Cut(line, ":")
	if !ok || key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		if !isTokenByte(key[i]) {
			return false // a folded line, a space before the colon
		}
	}
	value = strings.Trim(value, " \t")
	switch strings.ToLower(key) {
	case "host":
		if w.head.hasHost {
			return false
		}
		w.head.hasHost = true
		return value == "" || w.names(value)
	case "content-length":
		n, err := strconv.ParseUint(value, 10, 62)
		if err != nil || w.head.hasSize || value[0] == '+' {
			return false
		}
		w.head.hasSize, w.head.length = true, int64(n)
	case "transfer-encoding":
		if w.head.chunked || w.head.old || !strings.EqualFold(value, "chunked") {
			return false
		}
		w.head.chunked = true
	case "upgrade":
		w.switched = true
	}
	return true
}

// names notes a site a request is for. What is not a name or an address is refused: it would be read here as one site
// and might be read elsewhere as another.
func (w *requestWatch) names(authority string) bool {
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return true
	}
	host = plainHostName(host)
	for i := 0; i < len(host); i++ {
		if c := host[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	if host != "" {
		w.head.hosts = append(w.head.hosts, host)
	}
	return host != ""
}

func (w *requestWatch) endOfHead() bool {
	h := w.head
	if h.chunked && h.hasSize || h.connect && (h.chunked || h.length > 0) {
		return false
	}
	w.heads++
	w.switched = w.switched || h.connect
	if len(h.hosts) == 0 {
		h.hosts = []string{""}
	}
	for _, name := range slices.Compact(h.hosts) {
		if !w.permit("http", name) {
			return false
		}
	}
	w.state, w.left, w.chunk = watchStart, h.length, h.chunked
	if h.chunked {
		w.state = watchChunkSize
	} else if h.length > 0 {
		w.state = watchBody
	}
	return true
}

// plainHostName is one spelling per name.
func plainHostName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
