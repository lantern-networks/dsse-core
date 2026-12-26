package edgeplane

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// ReconcileSWGEgressContentEncoding fixes the browser-mimic impedance mismatch documented in
// docs/handoff_edge_browser_mimic_content_encoding_mismatch.md. The egress mimics Chrome UPSTREAM (utls ClientHello
// + Chrome header order) to defeat bot mitigation, so Cloudflare may apply Content-Encoding: br as a "browser"
// optimization keyed on the fingerprint — even when the ACTUAL downstream client never advertised br. The egress
// otherwise passes Content-Encoding through un-decoded (browseregress DisableCompression: true, on the assumption
// the downstream is a browser). A NON-browser client (a Rust reqwest-based client, CLIs, SDKs) then feeds raw brotli to its JSON
// parser and fails ("error decoding response body").
//
// This reconciles the two: when the upstream response carries a Content-Encoding the downstream client did NOT
// accept (per its original Accept-Encoding), decompress the body to identity and strip Content-Encoding +
// Content-Length so the client receives bytes it can read. A client that DID advertise the encoding (every browser
// accepts br) is passed through unchanged — native decode and the current pass-through performance are preserved.
// A single, known encoding is handled; an unknown or stacked encoding is left untouched (never corrupt the body).
func ReconcileSWGEgressContentEncoding(clientReq *http.Request, resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if ce == "" || ce == "identity" {
		return
	}
	if clientAcceptsEncoding(clientReq, ce) {
		return // the client asked for this encoding (e.g. a browser accepting br) — pass through; it decodes natively.
	}
	// The client can't decode what the origin returned. Decompress to identity if we recognize the (single) coding.
	decoded, ok := decodeContentEncoding(ce, resp.Body)
	if !ok {
		// A decoder may consume a header before deciding that it cannot
		// decode. In that case decoded replays the consumed bytes.
		if decoded != nil {
			resp.Body = decoded
		}
		return // unknown/stacked coding we can't safely decode — leave untouched rather than risk corrupting it.
	}
	resp.Body = decoded
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length") // the identity length differs from the compressed length…
	resp.ContentLength = -1           // …and is unknown post-decode → relay as unknown-length (streamed/chunked).
}

// decodedEgressBody closes both the decoder's buffers and the original upstream
// response. A decoder's Close does not in general close its source.
type decodedEgressBody struct {
	io.Reader
	decoder  io.Closer
	upstream io.Closer
	once     sync.Once
	err      error
}

func (b *decodedEgressBody) Close() error {
	b.once.Do(func() {
		if b.decoder != nil {
			b.err = b.decoder.Close()
		}
		if b.upstream != nil {
			b.err = errors.Join(b.err, b.upstream.Close())
		}
	})
	return b.err
}

// headerCaptureReader records only the bytes used to initialize a decoder.
// Recording must stop after successful initialization: the decoder retains
// this reader for the full response stream.
type headerCaptureReader struct {
	source    io.Reader
	consumed  bytes.Buffer
	recording bool
}

func (r *headerCaptureReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if r.recording && n > 0 {
		_, _ = r.consumed.Write(p[:n])
	}
	return n, err
}

func (r *headerCaptureReader) stop() {
	r.recording = false
	r.consumed.Reset()
}

// decoderInit records bytes consumed while checking a coding's header. If
// initialization fails, the returned body replays those bytes unchanged.
func decoderInit(body io.ReadCloser, open func(io.Reader) (io.ReadCloser, error)) (io.ReadCloser, bool) {
	recorder := &headerCaptureReader{source: body, recording: true}
	decoder, err := open(recorder)
	if err != nil {
		return &decodedEgressBody{Reader: io.MultiReader(bytes.NewReader(recorder.consumed.Bytes()), body), upstream: body}, false
	}
	recorder.stop()
	return &decodedEgressBody{Reader: decoder, decoder: decoder, upstream: body}, true
}

// decodeContentEncoding wraps body in a decompressor for one known coding.
// Unknown codings are unchanged; a failed decoder header check is replayable.
func decodeContentEncoding(ce string, body io.ReadCloser) (io.ReadCloser, bool) {
	switch ce {
	case "br":
		return &decodedEgressBody{Reader: brotli.NewReader(body), upstream: body}, true
	case "gzip", "x-gzip":
		return decoderInit(body, func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) })
	case "zstd":
		return decoderInit(body, func(r io.Reader) (io.ReadCloser, error) {
			zr, err := zstd.NewReader(r)
			if err != nil {
				return nil, err
			}
			return zr.IOReadCloser(), nil
		})
	case "deflate":
		// RFC 7230 specifies zlib wrapping, but deployed servers also send
		// raw DEFLATE. Replay every byte consumed by the failed zlib header
		// check before trying raw DEFLATE.
		recorder := &headerCaptureReader{source: body, recording: true}
		zr, err := zlib.NewReader(recorder)
		if err == nil {
			recorder.stop()
			return &decodedEgressBody{Reader: zr, decoder: zr, upstream: body}, true
		}
		fr := flate.NewReader(io.MultiReader(bytes.NewReader(recorder.consumed.Bytes()), body))
		return &decodedEgressBody{Reader: fr, decoder: fr, upstream: body}, true
	}
	return body, false
}

// ErrContentTooLarge means a decoded body passed the caller's limit, so not all of it was looked at.
var ErrContentTooLarge = errors.New("decoded content exceeds the inspection limit")

// RequestContentCodings returns the codings an upload declares, in the order they were applied. It returns none
// when there are none to undo, and when one is not a coding this Edge can undo.
func RequestContentCodings(header http.Header) []string {
	var codings []string
	for _, coding := range strings.Split(strings.ToLower(strings.Join(header.Values("Content-Encoding"), ",")), ",") {
		switch coding = strings.TrimSpace(coding); coding {
		case "", "identity":
		case "br", "gzip", "x-gzip", "zstd", "deflate":
			codings = append(codings, coding)
		default:
			return nil
		}
	}
	return codings
}

// DecodeRequestContent undoes the codings of a buffered upload so that it can be inspected; the upload itself is
// forwarded as it came. An error means that not all of it was decoded: the data does not decode to its end, grows
// past limit, or is followed by other bytes. What could be decoded is returned with the error, because a
// destination may be as lenient, and a byte too many must not hide the rest from inspection. read reads what a
// decoder gives, up to a number of bytes; the caller accounts for the memory there.
func DecodeRequestContent(codings []string, data []byte, limit int, read func(io.Reader, int) ([]byte, error)) ([]byte, error) {
	var failed error
	for i := len(codings) - 1; i >= 0; i-- {
		var err error
		data, err = decodeWholeContent(codings[i], data, limit, read)
		failed = errors.Join(failed, err)
	}
	return data, failed
}

// RequestContentDecoder undoes the codings of an upload as it passes, for a caller that cannot hold it. The second
// result releases the decoders.
func RequestContentDecoder(codings []string, body io.Reader) (io.Reader, func(), error) {
	var open []func()
	release := func() {
		for _, f := range open {
			f()
		}
	}
	for i := len(codings) - 1; i >= 0; i-- {
		if codings[i] == "zstd" {
			zr, err := newUploadZstdReader(body)
			if err != nil {
				return nil, release, err
			}
			open, body = append(open, zr.Close), zr
			continue
		}
		decoded, ok := decodeContentEncoding(codings[i], io.NopCloser(body))
		if !ok {
			return nil, release, fmt.Errorf("the content is not %s", codings[i])
		}
		body = decoded
	}
	return body, release, nil
}

// newUploadZstdReader holds the window, which is the sender's choice and is allocated up front, to the 8 MiB that
// RFC 8878 recommends every decoder to support, and refuses beyond.
func newUploadZstdReader(r io.Reader) (*zstd.Decoder, error) {
	return zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20))
}

func decodeWholeContent(coding string, data []byte, limit int, read func(io.Reader, int) ([]byte, error)) ([]byte, error) {
	src := bytes.NewReader(data) // a ByteReader: gzip and flate read no further than their own end
	var decoder io.Reader
	switch coding {
	case "br":
		decoder = brotli.NewReader(src)
	case "zstd":
		zr, err := newUploadZstdReader(src)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		decoder = zr
	case "deflate":
		zr, err := zlib.NewReader(src)
		if err == nil {
			decoder = zr
			break
		}
		src.Reset(data) // raw DEFLATE, as some senders do
		decoder = flate.NewReader(src)
	default:
		zr, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		decoder = zr
	}
	out, err := read(decoder, limit+1)
	switch {
	case err != nil:
		return out, err
	case len(out) > limit:
		return out, ErrContentTooLarge
	case src.Len() > 0:
		return out, errors.New("bytes follow the encoded content")
	}
	return out, nil
}

// clientAcceptsEncoding reports whether the intercepted client's original Accept-Encoding permits the coding ce
// (identity is always acceptable). Absent/empty Accept-Encoding means only identity is acceptable (RFC 7231).
// Honors "*" and q=0 ("br;q=0" = not acceptable).
func clientAcceptsEncoding(r *http.Request, ce string) bool {
	ce = strings.ToLower(strings.TrimSpace(ce))
	if ce == "" || ce == "identity" {
		return true
	}
	if r == nil {
		return false
	}
	ae := strings.TrimSpace(r.Header.Get("Accept-Encoding"))
	if ae == "" {
		return false
	}
	starSeen, starOK := false, false
	for _, part := range strings.Split(ae, ",") {
		fields := strings.Split(part, ";")
		token := strings.ToLower(strings.TrimSpace(fields[0]))
		if token == "" {
			continue
		}
		q := 1.0
		for _, f := range fields[1:] {
			f = strings.ToLower(strings.TrimSpace(f))
			if strings.HasPrefix(f, "q=") {
				if v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(f, "q=")), 64); err == nil {
					q = v
				}
			}
		}
		if token == ce {
			return q > 0
		}
		if token == "*" {
			starSeen, starOK = true, q > 0
		}
	}
	if starSeen {
		return starOK
	}
	return false
}
