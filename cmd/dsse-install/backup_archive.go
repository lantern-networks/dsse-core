package main

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// backup_archive.go — what is inside a sealed backup: named entries, one after another, each written as it is
// read. A database dump's size is not known until it ends, so an entry is a run of length-prefixed pieces
// ended by an empty one, rather than a size and then the bytes. The whole run is compressed and then sealed
// (backup_sealed.go), so its integrity is the seal's.

const (
	backupArchiveMagic = "DSSE-BACKUP-ARCHIVE-1\n"
	backupEntryFile    = 'F'
	backupEntryEnd     = 'E'
	backupPiece        = 256 << 10
)

type backupArchiveWriter struct {
	gz  *gzip.Writer
	buf *bufio.Writer
}

func newBackupArchiveWriter(out io.Writer) (*backupArchiveWriter, error) {
	gz := gzip.NewWriter(out)
	w := &backupArchiveWriter{gz: gz, buf: bufio.NewWriter(gz)}
	if _, err := w.buf.WriteString(backupArchiveMagic); err != nil {
		return nil, err
	}
	return w, nil
}

// Add writes one entry from r, to its end.
func (w *backupArchiveWriter) Add(name string, mode uint32, r io.Reader) error {
	if err := checkBackupEntryName(name); err != nil {
		return err
	}
	if err := w.buf.WriteByte(backupEntryFile); err != nil {
		return err
	}
	if err := writeBackupUvarint(w.buf, uint64(len(name))); err != nil {
		return err
	}
	if _, err := w.buf.WriteString(name); err != nil {
		return err
	}
	if err := writeBackupUvarint(w.buf, uint64(mode)); err != nil {
		return err
	}
	piece := make([]byte, backupPiece)
	for {
		n, err := io.ReadFull(r, piece)
		if n > 0 {
			if werr := writeBackupUvarint(w.buf, uint64(n)); werr != nil {
				return werr
			}
			if _, werr := w.buf.Write(piece[:n]); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read %s for the backup: %w", name, err)
		}
	}
	return writeBackupUvarint(w.buf, 0)
}

// Close marks the end, so a reader can tell an archive that ended from one that was cut.
func (w *backupArchiveWriter) Close() error {
	if err := w.buf.WriteByte(backupEntryEnd); err != nil {
		return err
	}
	if err := w.buf.Flush(); err != nil {
		return err
	}
	return w.gz.Close()
}

// readBackupArchive calls each for every entry, with a reader that yields that entry's bytes. each must read
// the entry or return an error; what it leaves unread is skipped.
func readBackupArchive(in io.Reader, each func(name string, mode uint32, r io.Reader) error) error {
	gz, err := gzip.NewReader(in)
	if err != nil {
		return fmt.Errorf("the backup's contents are not readable: %w", err)
	}
	br := bufio.NewReader(gz)
	magic := make([]byte, len(backupArchiveMagic))
	if _, err := io.ReadFull(br, magic); err != nil || string(magic) != backupArchiveMagic {
		return fmt.Errorf("the backup's contents are not in a form this installer reads")
	}
	for {
		kind, err := br.ReadByte()
		if err != nil {
			return fmt.Errorf("the backup's contents end early")
		}
		switch kind {
		case backupEntryEnd:
			// Nothing may follow the end, and the compressed stream must end cleanly too.
			if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
				return fmt.Errorf("the backup's contents go on after their end")
			}
			return nil
		case backupEntryFile:
		default:
			return fmt.Errorf("the backup's contents are not in a form this installer reads")
		}
		nameLen, err := binary.ReadUvarint(br)
		if err != nil || nameLen == 0 || nameLen > 4096 {
			return fmt.Errorf("the backup's contents are damaged (an entry name)")
		}
		name := make([]byte, nameLen)
		if _, err := io.ReadFull(br, name); err != nil {
			return fmt.Errorf("the backup's contents end early")
		}
		if err := checkBackupEntryName(string(name)); err != nil {
			return err
		}
		mode, err := binary.ReadUvarint(br)
		if err != nil || mode > 0o7777 {
			return fmt.Errorf("the backup's contents are damaged (the mode of %s)", name)
		}
		entry := &backupEntryReader{br: br}
		if err := each(string(name), uint32(mode), entry); err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, entry); err != nil {
			return err
		}
	}
}

type backupEntryReader struct {
	br     *bufio.Reader
	remain uint64
	done   bool
}

func (r *backupEntryReader) Read(p []byte) (int, error) {
	for r.remain == 0 {
		if r.done {
			return 0, io.EOF
		}
		n, err := binary.ReadUvarint(r.br)
		if err != nil {
			return 0, fmt.Errorf("the backup's contents end early")
		}
		if n == 0 {
			r.done = true
			return 0, io.EOF
		}
		if n > backupPiece {
			return 0, fmt.Errorf("the backup's contents are damaged (a piece is too long)")
		}
		r.remain = n
	}
	if uint64(len(p)) > r.remain {
		p = p[:r.remain]
	}
	n, err := r.br.Read(p)
	r.remain -= uint64(n)
	if err != nil && n == 0 {
		return 0, fmt.Errorf("the backup's contents end early")
	}
	return n, nil
}

// checkBackupEntryName refuses a name that could land outside the directory it is restored into.
func checkBackupEntryName(name string) error {
	clean := path.Clean(name)
	if name == "" || clean != name || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") ||
		strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("the backup names an entry %q that is not a plain relative path", name)
	}
	return nil
}

func writeBackupUvarint(w io.Writer, v uint64) error {
	var b [binary.MaxVarintLen64]byte
	_, err := w.Write(b[:binary.PutUvarint(b[:], v)])
	return err
}
