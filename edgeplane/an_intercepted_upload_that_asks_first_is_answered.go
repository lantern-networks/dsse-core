package edgeplane

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// expectContinueExchange answers one intercepted HTTP/1.1 request that carries `Expect: 100-continue`: the client
// holds its body until the server says to go on, or until it is tired of waiting (.NET gives up after 350 ms).
//
// The Edge is that server. It used to say nothing and to pass the header on, so every such upload waited, and a
// destination that answered before the body arrived ended the exchange with the body still on its way.
//
// The interim response goes out when the body is first read, never earlier: a request policy refuses without
// reading its body is answered at once and the client never sends the upload. The writer and the body share one
// lock, so the interim response is never written into, or after, the final one.
type expectContinueExchange struct {
	mu        sync.Mutex
	w         io.Writer
	body      io.ReadCloser
	continued bool // the interim response was sent: the client sends the body
	answered  bool // the final response has begun
	err       error
}

// takeExpectContinue removes the hop's Expect header from req and returns the exchange when the client is waiting
// for an answer, or nil when it is not (no such header, no body, or HTTP/1.0, which has no interim responses).
func takeExpectContinue(w io.Writer, req *http.Request) *expectContinueExchange {
	waiting := false
	for _, value := range req.Header.Values("Expect") {
		for _, token := range strings.Split(value, ",") {
			waiting = waiting || strings.EqualFold(strings.TrimSpace(token), "100-continue")
		}
	}
	if !waiting {
		return nil
	}
	req.Header.Del("Expect")
	if !req.ProtoAtLeast(1, 1) || req.ContentLength == 0 || req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	x := &expectContinueExchange{w: w, body: req.Body}
	req.Body = expectContinueBody{x}
	return x
}

// Write carries the final response.
func (x *expectContinueExchange) Write(p []byte) (int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.answered = true
	return x.w.Write(p)
}

// bodyWithheld settles whether the client was ever told to send its body. After it reports true the interim
// response is not sent any more, so the connection cannot carry another request: whether the body follows is the
// client's choice, and the next bytes could be either.
func (x *expectContinueExchange) bodyWithheld() bool {
	if x == nil {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.answered = true
	return !x.continued
}

type expectContinueBody struct{ x *expectContinueExchange }

func (b expectContinueBody) Read(p []byte) (int, error) {
	x := b.x
	x.mu.Lock()
	if !x.continued && x.err == nil {
		if x.answered {
			x.err = http.ErrBodyReadAfterClose
		} else if _, err := io.WriteString(x.w, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			x.err = err
		} else {
			x.continued = true
		}
	}
	err := x.err
	x.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return x.body.Read(p)
}

func (b expectContinueBody) Close() error {
	x := b.x
	x.mu.Lock()
	continued := x.continued
	if !continued && x.err == nil {
		x.err = http.ErrBodyReadAfterClose
	}
	x.mu.Unlock()
	if !continued {
		// The body http.ReadRequest returns drains itself on Close, and this one may never arrive.
		return nil
	}
	return x.body.Close()
}
