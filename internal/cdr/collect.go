package cdr

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const batch = 1000

// open reads a log from its start, as it was before it was compressed: the offsets are of the text.
func open(path string) (io.Reader, io.Closer, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	switch filepath.Ext(path) {
	case ".bz2":
		return bzip2.NewReader(file), file, nil
	case ".gz":
		reader, err := gzip.NewReader(file)
		if err != nil {
			file.Close()
			return nil, nil, err
		}
		return reader, file, nil
	}
	return file, file, nil
}

// skip moves a reader forward; a plain file is moved by the system, a compressed one is read through.
func skip(reader io.Reader, closer io.Closer, n int64) error {
	if n == 0 {
		return nil
	}
	if file, ok := closer.(*os.File); ok && reader == io.Reader(file) {
		_, err := file.Seek(n, io.SeekStart)
		return err
	}
	_, err := io.CopyN(io.Discard, reader, n)
	return err
}

// readRange gives n bytes of the text of a log from a place.
func readRange(path string, from, n int64) ([]byte, error) {
	reader, closer, err := open(path)
	if err != nil {
		return nil, err
	}
	defer closer.Close()
	if err := skip(reader, closer, from); err != nil {
		return nil, err
	}
	data := make([]byte, n)
	read, err := io.ReadFull(reader, data)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return data[:read], nil
}

// paths are the rotations of a log, oldest first, and the log itself last.
func paths(log string) []string {
	base := filepath.Base(log)
	pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(base) + `\.(\d+)(?:\.(?:bz2|gz))?$`)
	type rotation struct {
		number int
		path   string
	}
	var rotations []rotation
	entries, _ := os.ReadDir(filepath.Dir(log))
	for _, entry := range entries {
		if found := pattern.FindStringSubmatch(entry.Name()); found != nil {
			n, _ := strconv.Atoi(found[1])
			rotations = append(rotations, rotation{n, filepath.Join(filepath.Dir(log), entry.Name())})
		}
	}
	sort.Slice(rotations, func(i, j int) bool { return rotations[i].number > rotations[j].number })
	var result []string
	for _, r := range rotations {
		result = append(result, r.path)
	}
	return append(result, log)
}

type source struct {
	id     string
	offset int64
}

// CollectLog reads what is new in a log of Postfix and in its rotations, and says how many lines it took. What is read
// and where it stopped are written together, so a crash repeats at most a batch and never skips one.
func (d *DB) CollectLog(log string) (int, error) {
	previous, hadPrevious := getState(d.sql, "active_source")
	seen := map[string]bool{}
	active := ""
	count := 0
	// The rotations are listed before the log itself is read: a rotation in between leaves the previous log under a
	// name that was not listed. A second look finds it, and only what is missing then is a gap.
	for range 2 {
		for _, path := range paths(log) {
			taken, id, err := d.collectFile(path, path == log, seen)
			if errors.Is(err, fs.ErrNotExist) {
				continue // a rotation raced the listing: the next look settles it
			}
			if err != nil {
				return count, err
			}
			count += taken
			if path == log && id != "" {
				active = id
			}
		}
		if !hadPrevious || previous == "" || seen[previous] {
			break
		}
	}
	if _, err := os.Stat(log); err != nil {
		return count, errors.New("active maillog unavailable")
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return count, err
	}
	defer tx.Rollback()
	if hadPrevious && previous != "" && !seen[previous] {
		if err := recordGap(tx, previous, "previous active log unavailable; possible rotation gap"); err != nil {
			return count, err
		}
	}
	if active != "" {
		if err := setState(tx, "active_source", active); err != nil {
			return count, err
		}
	}
	if err := setState(tx, "last_success", strconv.FormatFloat(now(), 'f', 6, 64)); err != nil {
		return count, err
	}
	if err := setState(tx, "last_lines", strconv.Itoa(count)); err != nil {
		return count, err
	}
	return count, tx.Commit()
}

func (d *DB) collectFile(path string, isActive bool, seen map[string]bool) (taken int, id string, err error) {
	reader, closer, err := open(path)
	if err != nil {
		return 0, "", err
	}
	defer closer.Close()
	info, err := os.Stat(path)
	if err != nil {
		return 0, "", err
	}
	buffered := bufio.NewReaderSize(reader, maxLine+1)
	first, err := buffered.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return 0, "", errors.New("oversized first log line")
	}
	if err != nil {
		return 0, "", nil // no complete first line yet: nothing to identify it by
	}
	firstHash := digestBytes(first)

	var found *source
	var checkpoint []byte
	rows, err := d.sql.Query("SELECT id, offset, anchor FROM sources WHERE first_hash=? ORDER BY last_seen DESC", firstHash)
	if err != nil {
		return 0, "", err
	}
	type candidate struct {
		id, anchor string
		offset     int64
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.offset, &c.anchor); err != nil {
			rows.Close()
			return 0, "", err
		}
		candidates = append(candidates, c)
	}
	rows.Close()
	for _, c := range candidates {
		want := min(c.offset, 4096)
		data, err := readRange(path, max(0, c.offset-4096), want)
		if err == nil && int64(len(data)) == want && digestBytes(data) == c.anchor {
			found, checkpoint = &source{c.id, c.offset}, data
			break
		}
	}
	var identity string
	var offset int64
	if found != nil {
		identity, offset = found.id, found.offset
	} else {
		identity = digest(fmt.Sprintf("%s:%s", firstHash, fileIdentity(info)))
	}
	seen[identity] = true

	// from the offset on, with a new reader
	reader2, closer2, err := open(path)
	if err != nil {
		return 0, "", err
	}
	defer closer2.Close()
	if err := skip(reader2, closer2, offset); err != nil {
		return 0, "", err
	}
	stream := bufio.NewReaderSize(reader2, maxLine+1)
	tail := checkpoint // the last 4096 bytes taken, which say where this is the next time
	reference := info.ModTime()
	for {
		processed, err := d.collectBatch(stream, identity, firstHash, reference, &offset, &tail)
		taken += processed
		if err != nil {
			return taken, identity, err
		}
		if processed < batch {
			return taken, identity, nil
		}
	}
}

func (d *DB) collectBatch(stream *bufio.Reader, identity, firstHash string, reference time.Time, offset *int64, tail *[]byte) (int, error) {
	tx, err := d.sql.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	processed := 0
	position := *offset
	var consumed []byte
	for processed < batch {
		raw, err := stream.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return 0, errors.New("oversized log line; cursor retained")
		}
		if err != nil {
			break // the end, or a line that is not finished: it is not taken
		}
		if err := processLine(tx, string(raw), digest(fmt.Sprintf("%s:%d", identity, position)), reference, ""); err != nil {
			return 0, err
		}
		if d.afterLine != nil {
			if err := d.afterLine(); err != nil {
				return 0, err
			}
		}
		position += int64(len(raw))
		consumed = append(consumed, raw...)
		processed++
	}
	anchor := append(append([]byte{}, *tail...), consumed...)
	if len(anchor) > 4096 {
		anchor = anchor[len(anchor)-4096:]
	}
	if _, err := tx.Exec("INSERT INTO sources VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET offset=excluded.offset,anchor=excluded.anchor,last_seen=excluded.last_seen",
		identity, firstHash, position, digestBytes(anchor), now()); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	*offset, *tail = position, anchor
	return processed, nil
}

var journalctl = []string{"journalctl", "--no-pager", "-o", "json"}

func runJournal(command []string) (io.Reader, error) {
	cmd := exec.Command(command[0], command[1:]...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", command[0], err)
	}
	return &out, nil
}

type journalEntry struct {
	cursor  string
	micros  int64
	message string
	epoch   string
	ordinal *int64
}

// CollectJournal reads the journal of a container (Docker's journald driver) from the cursor that was kept. The cursor
// travels with the rows it produced; a cursor that cannot be read is an error, never a restart from the beginning.
func (d *DB) CollectJournal(container string) (int, error) {
	command := append(append([]string{}, journalctl...), "CONTAINER_NAME="+container)
	if cursor, ok := getState(d.sql, "journal_cursor"); ok && cursor != "" {
		command = append(command, "--after-cursor", cursor)
	}
	output, err := d.journal(command)
	if err != nil {
		return 0, err
	}
	scanner := bufio.NewReaderSize(output, 2*maxLine+1)
	count := 0
	var pending []journalEntry
	for {
		raw, err := scanner.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return count, errors.New("oversized journal entry; cursor retained")
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if item, ok := parseJournal(raw); ok {
				pending = append(pending, item)
			}
		}
		if len(pending) >= batch {
			if err := d.storeJournal(pending); err != nil {
				return count, err
			}
			count += len(pending)
			pending = nil
		}
		if err != nil {
			break
		}
	}
	if err := d.storeJournal(pending); err != nil {
		return count, err
	}
	count += len(pending)
	tx, err := d.sql.Begin()
	if err != nil {
		return count, err
	}
	defer tx.Rollback()
	for key, value := range map[string]string{"active_source": "journal:" + container,
		"last_success": strconv.FormatFloat(now(), 'f', 6, 64), "last_lines": strconv.Itoa(count)} {
		if err := setState(tx, key, value); err != nil {
			return count, err
		}
	}
	return count, tx.Commit()
}

func parseJournal(raw []byte) (journalEntry, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return journalEntry{}, false
	}
	text := func(key string) string {
		var s string
		json.Unmarshal(fields[key], &s)
		return s
	}
	var message string
	if err := json.Unmarshal(fields["MESSAGE"], &message); err != nil {
		var bytesList []byte // journald sends text that is not UTF-8 as a list of bytes
		if json.Unmarshal(fields["MESSAGE"], &bytesList) != nil {
			return journalEntry{}, false
		}
		message = strings.ToValidUTF8(string(bytesList), "�")
	}
	micros, err := strconv.ParseInt(text("__REALTIME_TIMESTAMP"), 10, 64)
	if text("__CURSOR") == "" || err != nil {
		return journalEntry{}, false
	}
	item := journalEntry{cursor: text("__CURSOR"), micros: micros, message: message, epoch: text("CONTAINER_LOG_EPOCH")}
	if ordinal, err := strconv.ParseInt(text("CONTAINER_LOG_ORDINAL"), 10, 64); err == nil {
		item.ordinal = &ordinal
	}
	return item, true
}

func (d *DB) storeJournal(entries []journalEntry) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	epoch, hasEpoch := getState(tx, "journal_epoch")
	lastText, hasLast := getState(tx, "journal_ordinal")
	last, _ := strconv.ParseInt(lastText, 10, 64)
	for _, item := range entries {
		if item.ordinal != nil {
			// in the same epoch the next message has to follow the last; a new epoch begins at 1; anything else means
			// that journald dropped entries before they were read (the first read has nothing to compare with)
			var expected int64 = -1
			switch {
			case hasEpoch && epoch == item.epoch && hasLast:
				expected = last + 1
			case hasEpoch:
				expected = 1
			}
			if expected >= 0 && *item.ordinal != expected {
				if err := recordGap(tx, item.cursor, "journal entries missing; possible rotation gap"); err != nil {
					return err
				}
			}
			epoch, last, hasEpoch, hasLast = item.epoch, *item.ordinal, true, true
		}
		when := isoUTC(time.Unix(item.micros/1000000, 0))
		if err := processLine(tx, item.message, digest("journal:"+item.cursor), time.Time{}, when); err != nil {
			return err
		}
	}
	if err := setState(tx, "journal_cursor", entries[len(entries)-1].cursor); err != nil {
		return err
	}
	if hasEpoch {
		if err := setState(tx, "journal_epoch", epoch); err != nil {
			return err
		}
		if err := setState(tx, "journal_ordinal", strconv.FormatInt(last, 10)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

var _ = sql.ErrNoRows
var _ = syscall.EINVAL
