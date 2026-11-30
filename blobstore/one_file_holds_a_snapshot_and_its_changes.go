package blobstore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// one_file_holds_a_snapshot_and_its_changes.go — a store kept in ONE file: a snapshot, and after it one record
// for each change recorded since.
//
// ★★★ RECORDING ONE ENROLMENT WROTE EVERY DEVICE, ON THE MACHINE AT THE DOOR (measured on three regions with
// fifty thousand devices). The Edge that takes an enrolment keeps its own copy of the ledger in a file, and
// encoded and wrote all of it — thirteen megabytes — before answering each device, under the lock every
// admission decision takes. Enrolment took 0.12 s with a small ledger and two to three seconds with a large
// one. So a change is recorded as one record, and the whole is written only now and then.
//
// ★★★ THIS IS A WRITE-AHEAD LOG, AND IT KEEPS A LOG'S RULES — ALL OF THEM. The records were first kept in a
// second file beside the store, and every review found a state of the two files read wrongly. In one file
// those states cannot exist; what was left was found next, one rule at a time, and each was a rule every log
// keeps: a record says how long it is and is checked as a whole, so that a damaged one is not taken for one
// whose write did not finish; each record is chained to the one before it and the first to the snapshot, so
// that a record from an earlier snapshot is not read after a later one; and a reader takes the writer's lock,
// so that it never reads a record between its write and its flush. They are kept here together:
//
//	dsse-snapshot-and-changes-v1 <id> <length> <sha256>      the first line
//	<the snapshot, exactly that many bytes>
//	<length> <check> <sum> <writer> <change>                  one record for each change, one line each
//
// <length> is the length of <change> and <check> a check of <length> alone, so a length that does not check is
// damage, never "the rest is still to come". <sum> covers the sum of the record before it (for the first, the
// first line of the file), the writer's mark and the change.
//
// WRITING THE WHOLE makes a new file — a new id, the snapshot, no records — and puts it in the old one's place
// by a rename. A reader, and a start after a stop at any moment, finds the old file with all its records or
// the new one with none.
//
// RECORDING A CHANGE adds one record to the end and flushes it, holding the lock beside the file. A record that
// could not be flushed is cut off again before the lock is given up.
//
// READING takes the same lock, shared, and changes nothing on disk. Where the file ends there may be the
// beginning of a record whose write did not finish — bytes that are what a record begins with, and nothing
// else — and after them zero bytes, which is what a file system shows of space it gave a write that did not
// finish. That is the end of the store; anything else that does not check is damage, and is refused. A record
// whose bytes are all there and do not check, the last one included, is damage.
//
// WHAT A STORE READS IS FLUSHED BEFORE ANYTHING IS ANSWERED ON IT (ninth review of 2026-11-19). A writer that
// stopped between writing and flushing — a record written and not flushed, a file renamed into place and its
// directory not flushed — leaves what every reader sees and a power cut takes away. Something answered as done
// because of what was read — an organization found already erased — would be undone with it. So the store
// flushes the file it read and the directory its name is in, before it hands back what it read, and a store
// that cannot is not read. A reader that is not the store (ReadFileBetweenWrites) answers nothing as done, and
// does not.
//
// THE LOCK A READER WAITS ON IS THE FILE'S OWN (eighth review of 2026-11-19). Every change made where the file
// stands — a record added, cut off again, a write through in place — is made holding the file itself locked
// exclusively, and a reader holds it shared while it reads. A lock file beside the name was a property of the
// NAME: a reader given a symbolic link to the ledger took another one and read a record its writer was taking
// back, and a reader who could read a list could not open the lock file another user had made. The file's lock
// is shared by every name of it, and anybody who may read the file may take it. A whole write puts a new file
// in place by a rename and changes nothing of the old one, so a reader that was reading the old one read a
// whole store; it reads again when it finds the name now gives another file. Writers keep a lock file beside
// the file's one name between them: it exists before the file does, and orders the first two writers too.
//
// The name every write uses is the file's one name, every symbolic link on the way resolved (oneNameOf): a
// whole write by rename to a link would put a file in the link's place, and leave whoever reads by the file's
// other name reading a store nobody writes any more. A second name made as a hard link is a COPY from the next
// whole write on: give a reader the same path, or a symbolic link to it.
//
// That name is found the way the system finds it, and it is confirmed to be the one the system finds (ninth
// review): "link/.." is where the link leads, and up from there — not the directory the link stands in, which is
// what the same text means to anything that tidies a path before it is resolved. A store given such a path wrote
// its first file in a directory nobody read it from, answered the write as done, and was empty when opened again.
// A name that cannot be confirmed is not written.
//
// WHAT A FAILURE LEAVES. A change that fails is taken back at once, by cutting the file back to where it
// ended. If that cannot be done either, this process knows exactly which bytes it tried to add and nothing
// else: it records nothing more after them, and the next whole write — which replaces the file whatever
// stands at its end — is made only if what stands there is the beginning of those bytes, and so nobody
// else's. Every record carries the mark of the process that wrote it, so the same change recorded by another
// process is never taken for this one's.
//
// WHOSE FILE IT IS, before each write, is told by its first line — byte for byte — the last bytes before
// where this process left it ending, and its length: records are only ever added, and every whole write makes
// a new id. A file that differs in any of them was written by someone else, or damaged, and is not written.
//
// A file that cannot be replaced — one mounted alone into a container — is written through in place instead,
// from its first byte on and cut to length afterwards; it is never emptied first. A stop in the middle of
// that leaves part of each: the new first line with the old records after it, which are chained to the old
// one and fail, or a snapshot that fails its digest. It is refused at the next start rather than read as a
// store that was never written, or as a mixture of two.

const (
	snapshotAndChangesMagic = "dsse-snapshot-and-changes-v1"
	// The first line: the name, an id, a length and a digest, the spaces between and the end of line.
	snapshotAndChangesFirstLineAtMost = len(snapshotAndChangesMagic) + 1 + 32 + 1 + 20 + 1 + 64 + 1

	// A record, by where each part begins: <length:8> <check:8> <sum:64> <writer:32> <change>\n
	recordLengthCheckAt = 9
	recordSumAt         = 18
	recordWriterAt      = recordSumAt + 64 + 1
	recordChangeAt      = recordWriterAt + 32 + 1
	// The last bytes before its end that a process remembers of the file, and finds there before it writes.
	tailRemembered = 256
)

// ErrFileDamaged is a file this store wrote that cannot be read as it writes them. It is left as it is.
var ErrFileDamaged = errors.New("the store's file does not check")

// ChangeJournal is what a file store adds when it can record a change without writing the whole again.
type ChangeJournal interface {
	// LoadWithChanges returns the snapshot and the changes recorded since it was written, oldest first.
	LoadWithChanges() (snapshot []byte, changes [][]byte, err error)
	// AppendChange records one change durably. It is refused before the store has been written whole in this
	// form, while an earlier write is not settled, and when the file is not as this process left it.
	AppendChange(change []byte) error
	// ChangesRecorded is how many changes, and how many bytes of them, stand after the snapshot.
	ChangesRecorded() (count int, bytes int64)
}

// Seams, so that a disk that fails at one step can be tested.
var (
	writeWholeFile      = durablefile.Write
	writeIntoOneFile    = func(f *os.File, b []byte, at int64) (int, error) { return f.WriteAt(b, at) }
	syncOneFile         = func(f *os.File) error { return f.Sync() }
	closeOneFile        = func(f *os.File) error { return f.Close() }
	syncDirOfOneFile    = durablefile.SyncDir
	writeThroughOneFile = writeThroughInPlace
	flushTheFileRead    = flushWhatWasRead
	// What finds the directory a name stands in, every link on the way followed; and what runs when a store
	// that was looked for was not there, before it is looked for again.
	resolveDirectory   = filepath.EvalSymlinks
	whenNoFileWasFound = func() {}
)

type fileForm int

const (
	formNotRead     fileForm = iota
	formPlain                // no file, or the snapshot alone as earlier releases wrote it
	formWithChanges          // a first line, the snapshot, and one record for each change
)

// SnapshotAndChangesFile is a store in one file that can record a change as one record.
type SnapshotAndChangesFile struct {
	Path string
	Perm os.FileMode

	mu     sync.Mutex
	writer string // the mark on the records this process writes
	form   fileForm
	// formPlain: the digest of the bytes read ("absent" for no file).
	plain string
	// formWithChanges: the first line, where the snapshot and the records this process accounts for end, the
	// sum the next record is chained to, the last bytes before that end, and how many records and bytes of
	// records that is.
	first       []byte
	end         int64
	chain       string
	tail        []byte
	changes     int
	changeBytes int64
	// loose is bytes after end that nobody was told were recorded. looseRead says which kind: read there by this
	// process (the beginning of a record somebody never finished — exactly these bytes stand there), or a record
	// this process failed to add and could not take back (any beginning of it may stand there).
	loose     []byte
	looseRead bool
	// torn is the digest of the file as a write through in place by this process left it when it failed.
	torn string
	// unflushed is set while the file's place in its directory is not known to be flushed: after a whole write
	// whose directory could not be flushed. It is flushed before a record is added. (What is read is flushed
	// as it is read; see LoadWithChanges.)
	unflushed bool
}

// NewSnapshotAndChangesFile is a store at path that records changes in the same file as its snapshot.
func NewSnapshotAndChangesFile(path string) *SnapshotAndChangesFile {
	return &SnapshotAndChangesFile{Path: path}
}

// oneNameOf is the name a file is read and written by, whatever name it was given: every symbolic link on the
// way to it resolved, a link to a file not made yet included. A file that does not exist yet is named by its
// directory, resolved, and its own name.
//
// Nothing here tidies a path before it is resolved: the directory part is resolved as written, the way the
// system resolves it, and the directory found is confirmed to be the one the system finds. A name that cannot be
// confirmed is an error, and nothing is written by it.
func oneNameOf(path string) (string, error) {
	given := path
	for hops := 0; hops < 40; hops++ {
		dir, base := splitLastName(path)
		if base == "" || base == "." || base == ".." {
			return "", fmt.Errorf("%q does not end in the name of a file", given)
		}
		real, err := resolveDirectory(dir)
		if err != nil {
			return "", fmt.Errorf("the directory of %q cannot be found: %w", given, err)
		}
		// The directory found is the one the system opens by the same text: "link/.." is where the link leads,
		// and up from there.
		asOpened, oerr := os.Stat(dir)
		asFound, ferr := os.Stat(real)
		if oerr != nil || ferr != nil || !os.SameFile(asOpened, asFound) {
			return "", fmt.Errorf("the directory of %q cannot be named as the system names it", given)
		}
		// real has no link in it and base is one name: putting them together changes neither.
		name := filepath.Join(real, base)
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			return name, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return name, nil
		}
		target, err := os.Readlink(name)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			// As written: what the target says is resolved by the next turn, the same way.
			target = real + string(filepath.Separator) + target
		}
		path = target
	}
	return "", fmt.Errorf("%q leads through too many links", given)
}

// splitLastName splits path at its last separator, as written: the directory part keeps every "." and ".." in it
// (durablefile.DirAsWritten), and the last part is what follows the separator, whatever it is.
func splitLastName(path string) (dir, base string) {
	i := len(path) - 1
	for i >= len(filepath.VolumeName(path)) && !os.IsPathSeparator(path[i]) {
		i--
	}
	return durablefile.DirAsWritten(path), path[i+1:]
}

// readBetweenWrites reads the file at path holding the file itself locked, shared: between two of the changes
// its writers make where it stands. A file that the name no longer gives once the lock is held was replaced
// whole meanwhile; what was read of it is a whole store, an earlier one, and the file the name gives now is read
// instead.
//
// flush is for the store itself: the file that was read, and the directory its name is in, are flushed before
// it is handed back, so that nothing is answered on bytes a power cut can take away.
func readBetweenWrites(path string, flush bool) ([]byte, error) {
	for {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		unlock, err := lockOpenFile(f, false)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		raw, rerr := io.ReadAll(f)
		replaced := false
		if opened, serr := f.Stat(); serr == nil {
			now, nerr := os.Stat(path)
			replaced = nerr == nil && !os.SameFile(opened, now)
		}
		if rerr == nil && !replaced && flush {
			rerr = flushRead(f, path)
		}
		unlock()
		_ = f.Close()
		if rerr != nil {
			return nil, rerr
		}
		if !replaced {
			return raw, nil
		}
	}
}

// flushRead flushes an open file that was read, and the directory its one name is in.
func flushRead(f *os.File, path string) error {
	if err := flushTheFileRead(f); err != nil {
		return fmt.Errorf("what was read of %q could not be flushed, so nothing is answered on it: %w", path, err)
	}
	name, err := oneNameOf(path)
	if err != nil {
		return err
	}
	if err := syncDirOfOneFile(filepath.Dir(name)); err != nil {
		return fmt.Errorf("the place of %q in its directory could not be flushed, so nothing is answered on what was read: %w", path, err)
	}
	return nil
}

func newFileMark() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func isLowerHex(c byte) bool { return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') }

func isHexOf(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHex(s[i]) {
			return false
		}
	}
	return true
}

// wholeFileFor is the file a whole write makes: the first line, the snapshot, and no records.
func wholeFileFor(id string, snapshot []byte) []byte {
	sum := sha256.Sum256(snapshot)
	first := snapshotAndChangesMagic + " " + id + " " + strconv.Itoa(len(snapshot)) + " " + hex.EncodeToString(sum[:]) + "\n"
	out := make([]byte, 0, len(first)+len(snapshot)+1)
	out = append(out, first...)
	out = append(out, snapshot...)
	return append(out, '\n')
}

// chainStart is what the first record after a snapshot is chained to: the file's first line, which names its
// id and the snapshot's length and digest.
func chainStart(firstLine []byte) string {
	sum := sha256.Sum256(firstLine)
	return hex.EncodeToString(sum[:])
}

// lengthCheckOf is the check of a record's length, by which a length that was damaged is told from one whose
// record is still to come.
func lengthCheckOf(length string) string {
	sum := sha256.Sum256([]byte("dsse-record-length " + length))
	return hex.EncodeToString(sum[:4])
}

func recordSumOf(prev, writer string, change []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{' '})
	h.Write([]byte(writer))
	h.Write([]byte{' '})
	h.Write(change)
	return hex.EncodeToString(h.Sum(nil))
}

// recordAfter is one change as a record chained to prev, and the sum the record after it is chained to.
func recordAfter(prev, writer string, change []byte) (record []byte, sum string) {
	length := fmt.Sprintf("%08x", len(change))
	sum = recordSumOf(prev, writer, change)
	record = make([]byte, 0, recordChangeAt+len(change)+1)
	record = append(record, length...)
	record = append(record, ' ')
	record = append(record, lengthCheckOf(length)...)
	record = append(record, ' ')
	record = append(record, sum...)
	record = append(record, ' ')
	record = append(record, writer...)
	record = append(record, ' ')
	record = append(record, change...)
	return append(record, '\n'), sum
}

// beginsARecord reports whether b — fewer bytes than the record it would begin — is what a record begins with:
// hex digits and spaces where a record has them. The change and the end of line cannot be checked until they
// are all there.
func beginsARecord(b []byte) bool {
	for i, c := range b {
		switch {
		case i >= recordChangeAt:
			return true
		case i == recordLengthCheckAt-1 || i == recordSumAt-1 || i == recordWriterAt-1 || i == recordChangeAt-1:
			if c != ' ' {
				return false
			}
		case !isLowerHex(c):
			return false
		}
	}
	return true
}

type recordRead int

const (
	recordWhole      recordRead = iota
	recordUnfinished            // the end of the store: a record whose write did not finish, or nothing
	recordDamaged
)

// readRecord reads the record at the beginning of rest, chained to prev. Of rest, the first upTo bytes stand
// before the zero bytes the file ends with, if any.
func readRecord(rest []byte, upTo int, prev string) (change []byte, sum string, size int, how recordRead, why string) {
	there := rest[:upTo]
	if len(there) == 0 {
		return nil, "", 0, recordUnfinished, ""
	}
	if len(there) < recordSumAt {
		if !beginsARecord(there) {
			return nil, "", 0, recordDamaged, "the file ends with bytes no record begins with"
		}
		return nil, "", 0, recordUnfinished, ""
	}
	length, check := string(there[:recordLengthCheckAt-1]), string(there[recordLengthCheckAt:recordSumAt-1])
	if there[recordLengthCheckAt-1] != ' ' || there[recordSumAt-1] != ' ' || !isHexOf(length, 8) || !isHexOf(check, 8) ||
		lengthCheckOf(length) != check {
		return nil, "", 0, recordDamaged, "a record's length does not check"
	}
	n, err := strconv.ParseUint(length, 16, 32)
	if err != nil {
		return nil, "", 0, recordDamaged, "a record's length does not check"
	}
	size = recordChangeAt + int(n) + 1
	if len(there) < size {
		// Not all of it is there, so it is the last thing in the file: a write that did not finish, if what is
		// there is what a record begins with.
		if !beginsARecord(there) {
			return nil, "", 0, recordDamaged, "the file ends with bytes no record begins with"
		}
		return nil, "", 0, recordUnfinished, ""
	}
	r := there[:size]
	sum, writer := string(r[recordSumAt:recordWriterAt-1]), string(r[recordWriterAt:recordChangeAt-1])
	if r[recordWriterAt-1] != ' ' || r[recordChangeAt-1] != ' ' || r[size-1] != '\n' || !isHexOf(sum, 64) || !isHexOf(writer, 32) {
		return nil, "", 0, recordDamaged, "a record is not laid out, or does not end, as this store writes one"
	}
	change = r[recordChangeAt : size-1]
	if recordSumOf(prev, writer, change) != sum {
		return nil, "", 0, recordDamaged, "a record does not check against the snapshot and the records before it"
	}
	return change, sum, size, recordWhole, ""
}

// firstLineOf reads the first line of a file in this form from its first bytes.
func firstLineOf(head []byte) (id string, length int64, digest string, size int, ok bool) {
	if len(head) > snapshotAndChangesFirstLineAtMost {
		head = head[:snapshotAndChangesFirstLineAtMost]
	}
	end := bytes.IndexByte(head, '\n')
	if end < 0 {
		return "", 0, "", 0, false
	}
	fields := strings.Split(string(head[:end]), " ")
	if len(fields) != 4 || fields[0] != snapshotAndChangesMagic || !isHexOf(fields[1], 32) || !isHexOf(fields[3], 64) {
		return "", 0, "", 0, false
	}
	length, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || length < 0 || strconv.FormatInt(length, 10) != fields[2] {
		return "", 0, "", 0, false
	}
	return fields[1], length, fields[3], end + 1, true
}

// isInThisForm reports whether bytes begin as a file this store writes. Anything else is the snapshot alone,
// as earlier releases wrote it.
func isInThisForm(raw []byte) bool {
	return bytes.HasPrefix(raw, []byte(snapshotAndChangesMagic+" "))
}

// IsSnapshotAndChanges reports whether bytes begin as a file of a store kept as a snapshot and its changes.
func IsSnapshotAndChanges(raw []byte) bool { return isInThisForm(raw) }

// readFile is a file in this form, as read.
type readFile struct {
	first       []byte
	snapshot    []byte
	changes     [][]byte
	end         int64  // where the snapshot and the records that check end
	chain       string // the sum of the last of those records, or of the first line
	changeBytes int64  // the bytes of those records
	loose       []byte // what stands after end: the beginning of a record never finished, and zero bytes
}

func lastBytes(b []byte) []byte {
	if len(b) > tailRemembered {
		b = b[len(b)-tailRemembered:]
	}
	return append([]byte(nil), b...)
}

// readSnapshotAndChanges reads a file in this form. Every error is damage. The end of the store — the beginning
// of a record whose write did not finish, zero bytes after it, or nothing — is not; it is returned as loose.
func readSnapshotAndChanges(raw []byte) (readFile, error) {
	var out readFile
	_, length, digest, at, ok := firstLineOf(raw)
	if !ok {
		return out, errors.New("the first line is not one this store writes")
	}
	if length > int64(len(raw)) || int64(len(raw)-at) < length+1 {
		return out, errors.New("the file is shorter than the snapshot its first line names")
	}
	snapshot := raw[at : int64(at)+length]
	if sum := sha256.Sum256(snapshot); hex.EncodeToString(sum[:]) != digest {
		return out, errors.New("the snapshot is not the one its first line names")
	}
	if raw[int64(at)+length] != '\n' {
		return out, errors.New("the snapshot does not end where its first line says")
	}
	out.first, out.snapshot = raw[:at], snapshot
	out.chain = chainStart(out.first)
	out.end = int64(at) + length + 1
	// Where the bytes that are not zero end.
	stop := int64(len(raw))
	for stop > out.end && raw[stop-1] == 0 {
		stop--
	}
	for {
		rest := raw[out.end:]
		change, sum, size, how, why := readRecord(rest, int(stop-out.end), out.chain)
		switch how {
		case recordDamaged:
			return out, errors.New(why)
		case recordUnfinished:
			if len(rest) > 0 {
				out.loose = append([]byte(nil), rest...)
			}
			return out, nil
		}
		out.changes = append(out.changes, append([]byte(nil), change...))
		out.chain = sum
		out.end += int64(size)
		out.changeBytes += int64(size)
	}
}

// ReadSnapshotAndChanges reads bytes a store of this kind wrote, for a reader that has the bytes and not the
// store: the snapshot, and the changes recorded after it, oldest first. inThisForm is false, and nothing else is
// returned, when the bytes are not in this form: they are then the snapshot alone, as earlier releases wrote it.
//
// It exists because the file is read by more than its store — a start seeds from it, and a move to a shared
// database carries it across. A reader that takes the snapshot and leaves the changes takes an earlier state
// for the store. Such a reader reads the file with ReadFileBetweenWrites.
func ReadSnapshotAndChanges(raw []byte) (snapshot []byte, changes [][]byte, inThisForm bool, err error) {
	if !isInThisForm(raw) {
		return nil, nil, false, nil
	}
	read, err := readSnapshotAndChanges(raw)
	if err != nil {
		return nil, nil, true, fmt.Errorf("%w: %v", ErrFileDamaged, err)
	}
	return read.snapshot, read.changes, true, nil
}

// ReadFileBetweenWrites reads the file of a store kept as a snapshot and its changes, for a reader that is not
// the store: holding the file locked as its writers do for each change they make where it stands, so that what
// is read is the file between two writes. Read without it, a record that was written and then could not be
// flushed is read in the moment before it is cut off again — a change its writer reported as failed (seventh
// review: a device enabled by a change that failed was carried into the shared database by a move that read it
// in that moment). Any name of the file waits on the same lock, and a reader needs nothing but to be allowed to
// read the file.
func ReadFileBetweenWrites(path string) ([]byte, error) {
	return readBetweenWrites(path, false)
}

// readStore reads a store's file between writes, flushed (readBetweenWrites); nil for a store never written.
//
// Every read of the file is that one (ninth review of 2026-11-19). When no file was found, the store was looked
// at again by an ordinary read, and a file made in between was read there — without waiting for a record its
// writer was flushing or taking back. Now what is looked at again is only whether anything stands by the name:
// nothing is a store never written; a link that leads nowhere is refused, as it always was; and a file is read
// between writes, like any other.
func readStore(path string) ([]byte, error) {
	for {
		raw, err := readBetweenWrites(path, true)
		if !errors.Is(err, os.ErrNotExist) {
			return raw, err
		}
		whenNoFileWasFound()
		if _, lerr := os.Lstat(path); errors.Is(lerr, os.ErrNotExist) {
			return nil, nil
		} else if lerr != nil {
			return nil, lerr
		}
		if _, serr := os.Stat(path); serr != nil {
			return nil, err
		}
	}
}

// LoadWithChanges reads the snapshot and the changes recorded after it, between two writes, and flushes what it
// read. It changes nothing on disk.
func (p *SnapshotAndChangesFile) LoadWithChanges() ([]byte, [][]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raw, err := readStore(p.Path)
	if err != nil {
		return nil, nil, err
	}
	// Whatever is read now replaces what this process knew; a file that cannot be read is not known, and is
	// not written by this process until it has been.
	p.form, p.plain, p.first, p.end, p.chain, p.tail = formNotRead, "", nil, 0, "", nil
	p.changes, p.changeBytes = 0, 0
	p.loose, p.looseRead, p.torn, p.unflushed = nil, false, "", false
	if !isInThisForm(raw) {
		p.form, p.plain = formPlain, digestOf(raw)
		return raw, nil, nil
	}
	read, err := readSnapshotAndChanges(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %q: %v", ErrFileDamaged, p.Path, err)
	}
	p.form, p.first, p.end, p.chain = formWithChanges, read.first, read.end, read.chain
	p.tail = lastBytes(raw[:read.end])
	p.changes, p.changeBytes = len(read.changes), read.changeBytes
	p.loose, p.looseRead = read.loose, true
	// ★ A FILE THAT IS READ MAY NOT BE IN ITS DIRECTORY FOR GOOD — and was not, until the first record added
	// after the read flushed the directory. An answer given on the read alone came before that: an erasure found
	// already done after a restart answered "done" over a file a power cut could still take back (ninth review).
	// readStore flushed the file and its directory before handing it back; nothing read is left unflushed.
	return read.snapshot, read.changes, nil
}

// Load is the snapshot of a store that has no changes after it. A store that has them is read with
// LoadWithChanges: handing back the snapshot alone would be handing back an earlier state as the store.
func (p *SnapshotAndChangesFile) Load() ([]byte, error) {
	snapshot, changes, err := p.LoadWithChanges()
	if err != nil {
		return nil, err
	}
	if len(changes) > 0 {
		return nil, fmt.Errorf("the store %q holds %d changes after its snapshot; it is read with them or not at all", p.Path, len(changes))
	}
	return snapshot, nil
}

// fileIsAsLeftLocked reports whether the open file is the one this process last read or wrote: the same first
// line, byte for byte; the same last bytes before where it ended; ending there — or, where bytes stand after
// that end, exactly the ones it read there, or a beginning of the record it failed to add. Anything else was
// written by another process, or damaged, and writing would erase it.
func (p *SnapshotAndChangesFile) fileIsAsLeftLocked(f *os.File) error {
	other := func(what string) error {
		return fmt.Errorf("%w: %q %s — another process is writing the same store, or the file was damaged, and writing would erase what is there",
			ErrConcurrentWriter, p.Path, what)
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	at := func(off int64, n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := io.ReadFull(io.NewSectionReader(f, off, int64(n)), b)
		return b, err
	}
	if info.Size() < int64(len(p.first)) {
		return other("is not the file this process wrote")
	}
	head, err := at(0, len(p.first))
	if err != nil {
		return err
	}
	if !bytes.Equal(head, p.first) {
		// ★ SEVENTH REVIEW: only the id in this line was compared, and a length or a digest in it that had
		// changed was written after — answered as recorded, in a file no start could read.
		return other("does not begin as this process left it")
	}
	past := info.Size() - p.end
	switch {
	case past < 0 || past > int64(len(p.loose)):
		return other("does not end where this process left it")
	case p.looseRead && past != int64(len(p.loose)):
		return other("does not end where this process read it")
	}
	tail, err := at(p.end-int64(len(p.tail)), len(p.tail))
	if err != nil {
		return err
	}
	if !bytes.Equal(tail, p.tail) {
		return other("does not end as this process left it")
	}
	if past == 0 {
		return nil
	}
	standing, err := at(p.end, int(past))
	if err != nil {
		return err
	}
	if !bytes.Equal(standing, p.loose[:past]) {
		return other("ends with bytes this process did not write")
	}
	return nil
}

// AppendChange records one change as one record at the end of the file.
//
// A failure before the record reached the file, or one whose record was taken back, is marked ErrWriteNotCommitted:
// nothing of it stands. Any other failure may have left it, in part or whole.
func (p *SnapshotAndChangesFile) AppendChange(change []byte) error {
	written := false
	err := p.appendChange(change, &written)
	if err != nil && !written {
		return beforeWriting(err)
	}
	return err
}

func (p *SnapshotAndChangesFile) appendChange(change []byte, written *bool) error {
	if bytes.IndexByte(change, '\n') >= 0 {
		return errors.New("a change is recorded as one line")
	}
	if int64(len(change)) > 0xffffffff {
		return errors.New("a change is longer than one record holds; the store is written whole")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.form != formWithChanges {
		return fmt.Errorf("the store %q has not been written whole in this form yet; it is written whole", p.Path)
	}
	if p.torn != "" || (len(p.loose) > 0 && !p.looseRead) {
		// The caller writes the store whole, which replaces whatever the last write left.
		return fmt.Errorf("the last write to %q is not settled; the store is written whole", p.Path)
	}
	if p.writer == "" {
		mark, err := newFileMark()
		if err != nil {
			return err
		}
		p.writer = mark
	}
	name, err := oneNameOf(p.Path)
	if err != nil {
		return err
	}
	return withFileLock(name, func() error {
		if p.unflushed {
			// A record added to a file whose place in its directory is not confirmed would go with it.
			if err := syncDirOfOneFile(filepath.Dir(name)); err != nil {
				return fmt.Errorf("the last whole write of %q is not confirmed on disk: %v", p.Path, err)
			}
			p.unflushed = false
		}
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		// The file itself, held exclusively from before it is checked until the record is flushed or taken
		// back: a reader, by whatever name, waits for that.
		unlock, err := lockOpenFile(f, true)
		if err != nil {
			_ = f.Close()
			return err
		}
		done := func() { unlock(); _ = f.Close() }
		if err := p.fileIsAsLeftLocked(f); err != nil {
			done()
			return err
		}
		if len(p.loose) > 0 {
			// The beginning of a record somebody never finished stands at the end. Nobody was told of it; it is
			// cut off before a record is added. If the cut fails, all of it may stand there or none: from now
			// on it is treated as bytes that may stand in part, which a whole write replaces.
			if err := f.Truncate(p.end); err != nil {
				p.looseRead = false
				done()
				return err
			}
			p.loose, p.looseRead = nil, false
		}
		record, sum := recordAfter(p.chain, p.writer, change)
		*written = true
		_, err = writeIntoOneFile(f, record, p.end)
		if err == nil {
			err = syncOneFile(f)
		}
		if err != nil {
			// Taken back at once, before the lock is given up — a reader waits for it, and finds the file as
			// it was: the file is cut to where it ended.
			uerr := f.Truncate(p.end)
			if uerr == nil {
				uerr = syncOneFile(f)
			}
			done()
			if uerr != nil {
				// Not taken back. This process knows which bytes it tried to add, and nothing else: any
				// beginning of them may stand there.
				p.loose, p.looseRead = record, false
				return fmt.Errorf("%w; and the record could not be taken back (%v), so nothing more is recorded after it until the store is written whole", err, uerr)
			}
			// Taken back, and flushed so: nothing of it stands.
			return beforeWriting(err)
		}
		// Flushed: a reader may read it from here on.
		unlock()
		if err := closeOneFile(f); err != nil {
			// Flushed, and then an error: whether the record stands is not certain to this process.
			p.loose, p.looseRead = record, false
			return fmt.Errorf("the record was flushed and the file then reported %w; nothing more is recorded after it until the store is written whole", err)
		}
		p.tail = lastBytes(append(append([]byte(nil), p.tail...), record...))
		p.end += int64(len(record))
		p.chain = sum
		p.changes++
		p.changeBytes += int64(len(record))
		return nil
	})
}

// ChangesRecorded is how many changes stand after the snapshot, and how many bytes stand after it: theirs, and
// those of the beginning of a record whose write did not finish, which a whole write is the one to take away.
func (p *SnapshotAndChangesFile) ChangesRecorded() (int, int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changes, p.changeBytes + int64(len(p.loose))
}

// StillAsRead reports, as nil, that the file is still as this process last read or wrote it — for a caller that
// answers on what it read without writing (an erasure that finds nothing to erase): another writer may have
// written what this process did not see since (eleventh review of 2026-11-20). It is checked under the writers'
// lock, as a write would check it.
func (p *SnapshotAndChangesFile) StillAsRead() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	name, err := oneNameOf(p.Path)
	if err != nil {
		return err
	}
	return withFileLock(name, func() error { return p.nobodyElseWroteLocked(name) })
}

// Save writes the store whole: a new file with this snapshot and no records, in the old one's place.
//
// A failure before the file was touched is marked ErrWriteNotCommitted: the store is as it was. Any other failure
// may have left the new file, or part of it.
func (p *SnapshotAndChangesFile) Save(data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	name, err := oneNameOf(p.Path)
	if err != nil {
		return beforeWriting(err)
	}
	touched := false
	err = withFileLock(name, func() error { return p.saveLocked(name, data, &touched) })
	if err != nil && !touched {
		return beforeWriting(err)
	}
	return err
}

// nobodyElseWroteLocked refuses a whole write over a file this process did not leave as it is.
func (p *SnapshotAndChangesFile) nobodyElseWroteLocked(name string) error {
	other := func(what string) error {
		return fmt.Errorf("%w: %q %s — another process is writing the same store, and writing would erase what it recorded",
			ErrConcurrentWriter, p.Path, what)
	}
	if p.torn != "" {
		// The file as this process's own failed write through it left it, byte for byte.
		raw, err := FilePersister{Path: name}.Load()
		if err != nil {
			return err
		}
		if digestOf(raw) != p.torn {
			return other("is not as this process's last write left it")
		}
		return nil
	}
	switch p.form {
	case formNotRead:
		// A file this process has not read is not its to replace, unless there is nothing in it.
		raw, err := FilePersister{Path: name}.Load()
		if err != nil {
			return err
		}
		if len(raw) > 0 {
			return fmt.Errorf("%q holds a store this process has not read; it is read before it is written", p.Path)
		}
		return nil
	case formPlain:
		raw, err := FilePersister{Path: name}.Load()
		if err != nil {
			return err
		}
		if digestOf(raw) != p.plain {
			return other("changed underneath this process")
		}
		return nil
	default:
		f, err := os.Open(name)
		if errors.Is(err, os.ErrNotExist) {
			return other("is gone")
		}
		if err != nil {
			return err
		}
		defer f.Close()
		return p.fileIsAsLeftLocked(f)
	}
}

func (p *SnapshotAndChangesFile) wroteWholeLocked(content []byte) {
	firstEnds := bytes.IndexByte(content, '\n') + 1
	p.form, p.plain = formWithChanges, ""
	p.first = append([]byte(nil), content[:firstEnds]...)
	p.end, p.chain, p.tail = int64(len(content)), chainStart(p.first), lastBytes(content)
	p.changes, p.changeBytes = 0, 0
	p.loose, p.looseRead, p.torn, p.unflushed = nil, false, "", false
}

func (p *SnapshotAndChangesFile) saveLocked(name string, data []byte, touched *bool) error {
	if err := p.nobodyElseWroteLocked(name); err != nil {
		return err
	}
	id, err := newFileMark()
	if err != nil {
		return err
	}
	content := wholeFileFor(id, data)
	perm := p.Perm
	if perm == 0 {
		perm = 0o600
	}
	werr := writeWholeFile(name, content, perm)
	// A copy that could not be made beside the file did not touch it (durablefile.ErrStagingFailed).
	*touched = !errors.Is(werr, durablefile.ErrStagingFailed)
	switch {
	case werr == nil:
		p.wroteWholeLocked(content)
		return nil
	case errors.Is(werr, durablefile.ErrReplacedNotFlushed):
		// The new file is in place, whole; only whether it stays there through a power cut is not confirmed.
		// If it does not, the earlier file is there, whole, with its records.
		p.wroteWholeLocked(content)
		p.unflushed = true
		return savedDurabilityWarning{}
	case errors.Is(werr, durablefile.ErrStagingFailed):
		// The file was not touched.
		return werr
	}
	// The file could not be replaced: one mounted alone into a container cannot be. It is written through in
	// place — from its first byte on, and cut to length afterwards; never emptied first.
	if terr := writeThroughOneFile(name, content, perm); terr != nil {
		if errors.Is(terr, ErrWriteNotCommitted) {
			// The file was not opened, or not locked: it is as it was, and is said to be (thirteenth review of
			// 2026-11-20: the write through was taken for one that had begun, and the change it carried stood in
			// memory).
			return fmt.Errorf("replace %q: %v; write through it: %w", p.Path, werr, terr)
		}
		// Part of each may stand there now. This process remembers exactly what, so that its next whole write
		// replaces that and nothing anyone else wrote; a start meanwhile finds a file that does not check.
		p.torn = "not read"
		if after, rerr := (FilePersister{Path: name}).Load(); rerr == nil {
			p.torn = digestOf(after)
		}
		return fmt.Errorf("replace %q: %v; write through it: %w", p.Path, werr, terr)
	}
	p.wroteWholeLocked(content)
	return ErrSavedWithoutAtomicity
}

// writeThroughInPlace writes content over the file from its first byte and cuts the file to that length,
// holding the file itself exclusively, as a record is added: a reader waits for the whole of it.
//
// A failure to open or lock the file, or a first write of no byte, is marked ErrWriteNotCommitted: nothing of
// content reached it.
func writeThroughInPlace(path string, content []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, perm)
	if err != nil {
		return beforeWriting(err)
	}
	unlock, err := lockOpenFile(f, true)
	if err != nil {
		_ = f.Close()
		return beforeWriting(err)
	}
	written, err := writeIntoOneFile(f, content, 0)
	if err != nil && written == 0 {
		// Not one byte reached the file: it is as it was (fourteenth review of 2026-11-20).
		unlock()
		_ = f.Close()
		return beforeWriting(err)
	}
	if err == nil {
		err = syncOneFile(f)
	}
	if err == nil {
		err = f.Truncate(int64(len(content)))
	}
	if err == nil {
		err = syncOneFile(f)
	}
	// Given up before the descriptor is closed: given up after, it could be another file's by then.
	unlock()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

var (
	_ Persister     = (*SnapshotAndChangesFile)(nil)
	_ ChangeJournal = (*SnapshotAndChangesFile)(nil)
)
