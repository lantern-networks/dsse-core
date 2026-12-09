package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// backup_sealed.go — the encryption a backup file is written in.
//
// A backup holds what the deployment's database holds, and that includes every organization's CA keys in the
// clear, with the deployment's own authority beside them. So a backup is never written unencrypted, and the
// key that opens it is a file the operator keeps OUTSIDE the deployment: a backup kept with the key it is
// sealed under is lost with it, and taken with it.
//
// The file is sealed in chunks, each under AES-256-GCM with a nonce made of a random prefix, the chunk's number
// and whether it is the last (the STREAM construction). That is what lets a reader refuse, rather than accept
// a shorter or rearranged file: a chunk moved is opened under the wrong number, and a file cut at a chunk
// boundary ends on a chunk that was not sealed as the last. The header — the format, which key, the prefix —
// is authenticated with every chunk.

const (
	sealedBackupMagic     = "DSSE-BACKUP-1\n"
	sealedBackupChunk     = 1 << 20
	sealedBackupKeyBytes  = 32
	sealedBackupKeyIDLen  = 8
	sealedBackupPrefixLen = 7
	sealedBackupHeaderLen = len(sealedBackupMagic) + sealedBackupKeyIDLen + sealedBackupPrefixLen + 4
)

// backupKeyID names a key without revealing it, so a file can say which key it needs.
func backupKeyID(key []byte) []byte {
	sum := sha256.Sum256(append([]byte("DSSE backup key id\x00"), key...))
	return sum[:sealedBackupKeyIDLen]
}

// writeNewBackupKey makes a key and writes it to path, readable by its owner only. It never overwrites: a key
// replaced by mistake is every backup sealed under it lost.
func writeNewBackupKey(path string) error {
	key := make([]byte, sealedBackupKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write the backup key: %w", err)
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readBackupKey reads a key written by writeNewBackupKey.
func readBackupKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the backup key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != sealedBackupKeyBytes {
		return nil, fmt.Errorf("%s is not a backup key (a 32-byte key in base64, as -new-backup-key writes it)", path)
	}
	return key, nil
}

type sealedBackupWriter struct {
	out    io.Writer
	aead   cipher.AEAD
	header []byte
	prefix []byte
	buf    []byte
	n      uint32
	closed bool
	err    error
}

// newSealedBackupWriter writes the header and returns a writer whose Close seals the last chunk. A file without
// its last chunk is refused when read, so Close must be called and its error checked.
func newSealedBackupWriter(out io.Writer, key []byte) (io.WriteCloser, error) {
	aead, err := backupAEAD(key)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, sealedBackupPrefixLen)
	if _, err := rand.Read(prefix); err != nil {
		return nil, err
	}
	header := make([]byte, 0, sealedBackupHeaderLen)
	header = append(header, sealedBackupMagic...)
	header = append(header, backupKeyID(key)...)
	header = append(header, prefix...)
	header = binary.BigEndian.AppendUint32(header, sealedBackupChunk)
	if _, err := out.Write(header); err != nil {
		return nil, err
	}
	return &sealedBackupWriter{out: out, aead: aead, header: header, prefix: prefix, buf: make([]byte, 0, sealedBackupChunk)}, nil
}

func (w *sealedBackupWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.closed {
		return 0, errors.New("sealed backup is closed")
	}
	written := 0
	for len(p) > 0 {
		// A full chunk is sealed only once more data arrives, so the last chunk is always the one Close seals.
		if len(w.buf) == sealedBackupChunk {
			if w.err = w.seal(false); w.err != nil {
				return written, w.err
			}
		}
		take := min(sealedBackupChunk-len(w.buf), len(p))
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		written += take
	}
	return written, nil
}

func (w *sealedBackupWriter) seal(last bool) error {
	if w.n == ^uint32(0) {
		return errors.New("sealed backup is too large")
	}
	sealed := w.aead.Seal(nil, backupNonce(w.prefix, w.n, last), w.buf, w.header)
	if _, err := w.out.Write(sealed); err != nil {
		return err
	}
	w.n++
	w.buf = w.buf[:0]
	return nil
}

func (w *sealedBackupWriter) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if w.err != nil {
		return w.err
	}
	w.err = w.seal(true)
	return w.err
}

type sealedBackupReader struct {
	in     io.Reader
	aead   cipher.AEAD
	header []byte
	prefix []byte
	n      uint32
	plain  []byte
	ahead  []byte
	done   bool
}

// newSealedBackupReader checks the header against key and returns a reader that fails — never returns a short
// read as the end — on a file that was cut, rearranged, altered, or sealed under another key.
func newSealedBackupReader(in io.Reader, key []byte) (io.Reader, error) {
	header := make([]byte, sealedBackupHeaderLen)
	if _, err := io.ReadFull(in, header); err != nil {
		return nil, fmt.Errorf("this is not a DSSE backup (the header is incomplete)")
	}
	if !bytes.HasPrefix(header, []byte(sealedBackupMagic)) {
		return nil, fmt.Errorf("this is not a DSSE backup")
	}
	at := len(sealedBackupMagic)
	if !bytes.Equal(header[at:at+sealedBackupKeyIDLen], backupKeyID(key)) {
		return nil, fmt.Errorf("this backup was sealed under a different key")
	}
	at += sealedBackupKeyIDLen
	prefix := append([]byte(nil), header[at:at+sealedBackupPrefixLen]...)
	at += sealedBackupPrefixLen
	if binary.BigEndian.Uint32(header[at:]) != sealedBackupChunk {
		return nil, fmt.Errorf("this backup is sealed in chunks this installer does not read")
	}
	aead, err := backupAEAD(key)
	if err != nil {
		return nil, err
	}
	return &sealedBackupReader{in: in, aead: aead, header: header, prefix: prefix}, nil
}

func (r *sealedBackupReader) Read(p []byte) (int, error) {
	for len(r.plain) == 0 {
		if r.done {
			return 0, io.EOF
		}
		if err := r.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}

// next opens one chunk. Whether it is the last is decided by whether anything follows it, and the chunk must
// have been sealed as such: a file cut after a full chunk ends on one sealed as not-last, and is refused.
func (r *sealedBackupReader) next() error {
	size := sealedBackupChunk + r.aead.Overhead()
	chunk := r.ahead
	if chunk == nil {
		chunk = make([]byte, size)
		n, err := io.ReadFull(r.in, chunk)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("this backup ends early: its last part is missing")
			}
			return err
		}
		chunk = chunk[:n]
	}
	r.ahead = nil
	last := len(chunk) < size
	if !last {
		ahead := make([]byte, size)
		n, err := io.ReadFull(r.in, ahead)
		switch {
		case n == 0 && errors.Is(err, io.EOF):
			last = true
		case err != nil && !errors.Is(err, io.ErrUnexpectedEOF):
			return err
		default:
			r.ahead = ahead[:n]
		}
	}
	plain, err := r.aead.Open(nil, backupNonce(r.prefix, r.n, last), chunk, r.header)
	if err != nil {
		return fmt.Errorf("this backup is damaged, cut short or rearranged (part %d does not open)", r.n)
	}
	r.n++
	r.plain = plain
	r.done = last
	return nil
}

func backupAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != sealedBackupKeyBytes {
		return nil, fmt.Errorf("a backup key is %d bytes", sealedBackupKeyBytes)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func backupNonce(prefix []byte, n uint32, last bool) []byte {
	nonce := make([]byte, 0, 12)
	nonce = append(nonce, prefix...)
	nonce = binary.BigEndian.AppendUint32(nonce, n)
	if last {
		return append(nonce, 1)
	}
	return append(nonce, 0)
}
