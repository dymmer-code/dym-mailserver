// Package cdr keeps the record of what the mail server sent: one row per attempt to deliver a message to a recipient,
// built from the log of Postfix (or the journal of its container) and kept in a SQLite file. No bodies, subjects or
// passwords are stored. The file is the one the collector of before wrote, and continues from where that one stopped.
package cdr

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const maxLine = 65536

// DB is the record, open.
type DB struct {
	sql *sql.DB
	// afterLine is for the tests: a failure after each line, to see that a batch is all or nothing.
	afterLine func() error
	// journal runs journalctl; the tests give their own output.
	journal func(command []string) (io.Reader, error)
}

const schema = `
CREATE TABLE IF NOT EXISTS transmissions (
  id TEXT PRIMARY KEY, queue_id TEXT NOT NULL, sender TEXT,
  message_id TEXT, message_date TEXT, date_seen INTEGER NOT NULL DEFAULT 0,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, closed INTEGER NOT NULL DEFAULT 0,
  notification_queue_id TEXT);
CREATE TABLE IF NOT EXISTS current_queue (queue_id TEXT PRIMARY KEY, transmission_id TEXT NOT NULL
  REFERENCES transmissions(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
  transmission_id TEXT NOT NULL REFERENCES transmissions(id) ON DELETE CASCADE,
  happened_at TEXT NOT NULL, timestamp_inferred INTEGER NOT NULL,
  recipient TEXT NOT NULL, original_recipient TEXT, transport TEXT NOT NULL,
  relay TEXT NOT NULL, delay TEXT NOT NULL, delays TEXT NOT NULL, tls TEXT,
  dsn TEXT NOT NULL, outcome TEXT NOT NULL, smtp_code INTEGER, response TEXT NOT NULL,
  response_truncated INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS transmissions_last_seen ON transmissions(last_seen);
CREATE INDEX IF NOT EXISTS events_transmission ON events(transmission_id);
CREATE INDEX IF NOT EXISTS events_recipient ON events(recipient);
CREATE TABLE IF NOT EXISTS sources (id TEXT PRIMARY KEY, first_hash TEXT NOT NULL, offset INTEGER NOT NULL, anchor TEXT NOT NULL, last_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gaps (id TEXT PRIMARY KEY, detected_at REAL NOT NULL, reason TEXT NOT NULL);
`

// Open opens the file, creating it and its tables if they are not there.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(30000)")
	if err != nil {
		return nil, err
	}
	// one connection: the pragmas are of the connection, and nobody else writes while this one holds the lock
	db.SetMaxOpenConns(1)
	for _, statement := range []string{
		"PRAGMA foreign_keys=ON",
		"PRAGMA journal_mode=DELETE", // a bounded rollback journal, no growing WAL
		"PRAGMA synchronous=FULL",
		"PRAGMA max_page_count=131072", // 512 MiB with pages of 4 KiB
		schema,
	} {
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			return nil, err
		}
	}
	return &DB{sql: db, journal: runJournal}, nil
}

// Close closes the file.
func (d *DB) Close() error { return d.sql.Close() }

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func digestBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func normalize(address string) string {
	at := strings.LastIndex(address, "@")
	if at < 0 {
		return address
	}
	return address[:at+1] + strings.ToLower(address[at+1:])
}

// Identity is the hash that tells the same message to the same recipient apart from any other, or "" if the sender,
// the message-id or the date are not known.
func Identity(sender, recipient, messageID, messageDate string) string {
	if sender == "" || messageID == "" || messageDate == "" {
		return ""
	}
	return digest(`["smtp-cdr-v1",` + jsonString(normalize(sender)) + "," + jsonString(normalize(recipient)) + "," +
		jsonString(messageID) + "," + jsonString(messageDate) + "]")
}

var srs0 = regexp.MustCompile(`(?i)^SRS0[=+-][^=]+=[^=]+=([^=@]+)=([^@]+)@[^@]+$`)

// OriginalSender is the envelope sender before SRS rewrote it, or "".
func OriginalSender(sender string) string {
	if found := srs0.FindStringSubmatch(sender); found != nil {
		return found[2] + "@" + found[1]
	}
	return ""
}

// jsonString writes a string as the collector of before did (Python's json.dumps without escaping non-ASCII), so the
// identities of what was already recorded do not change.
func jsonString(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range value {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return out.String()
}

func setState(x execer, key, value string) error {
	_, err := x.Exec("INSERT INTO state VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}

func getState(x execer, key string) (string, bool) {
	var value string
	if err := x.QueryRow("SELECT value FROM state WHERE key=?", key).Scan(&value); err != nil {
		return "", false
	}
	return value, true
}

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func recordGap(x execer, id, reason string) error {
	_, err := x.Exec("INSERT OR IGNORE INTO gaps VALUES (?,?,?)", id, now(), reason)
	return err
}

var (
	entry     = regexp.MustCompile(`postfix(?:/[^\s/]+)*/(cleanup|qmgr|smtp|relay|error|bounce)\[\d+\]: ([A-Za-z0-9]+): (.*)$`)
	attemptRE = regexp.MustCompile(`^to=<([^>]*)>, (?:orig_to=<([^>]*)>, )?relay=([^,]+), (?:conn_use=\d+, )?delay=([^,]+), delays=([^,]+), (?:tls=([^,]+), )?dsn=([0-9.]+), status=(sent|deferred|bounced) \((.*)\)$`)
	fromRE    = regexp.MustCompile(`^from=<([^>]*)>,`)
	noticeRE  = regexp.MustCompile(`^sender (?:non-delivery|delay) notification: ([A-Za-z0-9]+)$`)
	dateRE    = regexp.MustCompile(`(?i)^(?:info|warning): header Date: (.*?) from .*: cdr-date$`)
	codeRE    = regexp.MustCompile(`(?:^|\bsaid: )([245]\d\d)(?:[ -]|$)`)
	isoRE     = regexp.MustCompile(`^\d{4}-\d\d-\d\dT`)
)

func isoUTC(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond() != 0 {
		return t.Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
	}
	return t.Format("2006-01-02T15:04:05Z")
}

// timestamp reads the time of a line of the log of Postfix. The one of the jail has no year (RFC 3164, UTC): the
// nearest year to the time of the file is taken, and the guess is reported.
func timestamp(line string, reference time.Time) (when string, inferred bool, err error) {
	first, _, _ := strings.Cut(line, " ")
	if isoRE.MatchString(first) {
		t, err := time.Parse(time.RFC3339Nano, first)
		if err != nil {
			return "", false, err
		}
		return isoUTC(t), false, nil
	}
	if len(line) < 15 {
		return "", false, errors.New("invalid log timestamp")
	}
	var best time.Time
	found := false
	for _, year := range []int{reference.Year() - 1, reference.Year(), reference.Year() + 1} {
		t, err := time.ParseInLocation("2006 Jan _2 15:04:05", fmt.Sprintf("%d %s", year, line[:15]), time.UTC)
		if err != nil {
			continue
		}
		if !found || absDuration(t.Sub(reference)) < absDuration(best.Sub(reference)) {
			best, found = t, true
		}
	}
	if !found {
		return "", false, errors.New("invalid log timestamp")
	}
	return isoUTC(best), true, nil
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func parseDate(value string) (any, bool) {
	t, err := mail.ParseDate(value)
	if err != nil {
		return nil, false
	}
	if _, offset := t.Zone(); offset == 0 && strings.Contains(value, "-0000") {
		return nil, false // a date that does not say its zone is not one
	}
	return isoUTC(t), true
}

func transmission(x execer, queue, eventID string, at float64, fresh bool) (string, error) {
	var id string
	var closed int
	err := x.QueryRow("SELECT t.id, t.closed FROM current_queue c JOIN transmissions t ON t.id=c.transmission_id WHERE c.queue_id=?", queue).Scan(&id, &closed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && fresh && closed != 0) {
		id = digest("cedar:" + queue + ":" + eventID)
		if _, err := x.Exec("INSERT INTO transmissions(id,queue_id,first_seen,last_seen) VALUES (?,?,?,?)", id, queue, at, at); err != nil {
			return "", err
		}
		if _, err := x.Exec("INSERT INTO current_queue VALUES (?,?) ON CONFLICT(queue_id) DO UPDATE SET transmission_id=excluded.transmission_id", queue, id); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	_, err = x.Exec("UPDATE transmissions SET last_seen=? WHERE id=?", at, id)
	return id, err
}

// processLine records what a line of the log says, if it says anything about the delivery. `when` is given when the
// time is exact (the journal); otherwise it is read from the line.
func processLine(x execer, line, eventID string, reference time.Time, when string) error {
	match := entry.FindStringSubmatch(strings.TrimRight(line, "\n"))
	if match == nil {
		return nil
	}
	component, queue, body := match[1], match[2], match[3]
	metadata := component == "cleanup" && (strings.Contains(body, "message-id=") || strings.Contains(body, ": cdr-date"))
	var sender []string
	if component == "qmgr" {
		sender = fromRE.FindStringSubmatch(body)
	}
	var attempt []string
	if component == "smtp" || component == "relay" || component == "error" {
		attempt = attemptRE.FindStringSubmatch(body)
	}
	removed := component == "qmgr" && body == "removed"
	var notice []string
	if component == "bounce" {
		notice = noticeRE.FindStringSubmatch(body)
	}
	if !(metadata || sender != nil || attempt != nil || removed || notice != nil) {
		// a record of a delivery that cannot be read must never pass for covered
		if (component == "smtp" || component == "relay" || component == "error") && strings.Contains(body, "status=") {
			return recordGap(x, eventID, "unparsed delivery record")
		}
		return nil
	}
	inferred := false
	if when == "" {
		var err error
		if when, inferred, err = timestamp(line, reference); err != nil {
			return err
		}
	}
	at, err := time.Parse(time.RFC3339Nano, when)
	if err != nil {
		return err
	}
	tid, err := transmission(x, queue, eventID, float64(at.UnixNano())/1e9, metadata || sender != nil)
	if err != nil {
		return err
	}
	run := func(query string, args ...any) error { _, err := x.Exec(query, args...); return err }
	if sender != nil {
		if err := run("UPDATE transmissions SET sender=? WHERE id=?", sender[1], tid); err != nil {
			return err
		}
	}
	if component == "cleanup" && strings.HasPrefix(body, "message-id=") {
		id := strings.TrimSpace(strings.TrimPrefix(body, "message-id="))
		var value any
		if id != "" && len(id) <= 998 {
			value = id
		}
		if err := run("UPDATE transmissions SET message_id=? WHERE id=?", value, tid); err != nil {
			return err
		}
	}
	if component == "cleanup" && strings.Contains(body, ": cdr-date") {
		if found := dateRE.FindStringSubmatch(body); found != nil {
			// several Date fields make the correlation impossible instead of choosing one; the text is not kept
			date, _ := parseDate(found[1])
			if err := run("UPDATE transmissions SET message_date=CASE WHEN date_seen=0 THEN ? ELSE NULL END, date_seen=date_seen+1 WHERE id=?", date, tid); err != nil {
				return err
			}
		}
	}
	if removed {
		if err := run("UPDATE transmissions SET closed=1 WHERE id=?", tid); err != nil {
			return err
		}
	}
	if notice != nil {
		if err := run("UPDATE transmissions SET notification_queue_id=? WHERE id=?", notice[1], tid); err != nil {
			return err
		}
	}
	if sender != nil && strings.Contains(body, ", status=expired,") {
		// expiring is a local end, not an answer of the remote server
		type pending struct{ recipient, original any }
		var rows []pending
		cursor, err := x.Query(`SELECT e.recipient, e.original_recipient FROM events e WHERE transmission_id=?
		  AND seq=(SELECT max(e2.seq) FROM events e2 WHERE e2.transmission_id=e.transmission_id AND e2.recipient=e.recipient)
		  AND outcome='deferred'`, tid)
		if err != nil {
			return err
		}
		for cursor.Next() {
			var p pending
			if err := cursor.Scan(&p.recipient, &p.original); err != nil {
				cursor.Close()
				return err
			}
			rows = append(rows, p)
		}
		cursor.Close()
		for _, row := range rows {
			if err := run(`INSERT OR IGNORE INTO events(event_id,transmission_id,happened_at,timestamp_inferred,
			  recipient,original_recipient,transport,relay,delay,delays,dsn,outcome,smtp_code,response)
			  VALUES (?,?,?,?,?,?,'qmgr','none','','','','expired',NULL,'queue lifetime exceeded')`,
				digest(eventID+":"+fmt.Sprint(row.recipient)), tid, when, boolInt(inferred), row.recipient, row.original); err != nil {
				return err
			}
		}
	}
	if attempt != nil {
		recipient, original, relay, delay, delays, tls, dsn, result, response := attempt[1], attempt[2], attempt[3], attempt[4], attempt[5], attempt[6], attempt[7], attempt[8], attempt[9]
		var code any
		if found := codeRE.FindStringSubmatch(response); found != nil {
			code, _ = strconv.Atoi(found[1])
		}
		outcome := map[string]string{"sent": "accepted_remote", "deferred": "deferred", "bounced": "failed"}[result]
		if component == "error" {
			outcome = "deferred"
			if result == "bounced" {
				outcome = "failed"
			}
		}
		if len(relay) > 1024 {
			relay = relay[:1024]
		}
		truncated := len(response) > 4096
		if truncated {
			response = strings.ToValidUTF8(response[:4096], "")
		}
		return run(`INSERT OR IGNORE INTO events(event_id,transmission_id,happened_at,timestamp_inferred,
		  recipient,original_recipient,transport,relay,delay,delays,tls,dsn,outcome,smtp_code,response,response_truncated)
		  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			eventID, tid, when, boolInt(inferred), recipient, nullIfEmpty(original), component, relay, delay, delays,
			nullIfEmpty(tls), dsn, outcome, code, response, boolInt(truncated))
	}
	return nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// Prune forgets what is older than the days it is kept, and the closed transmissions that never had an attempt.
func (d *DB) Prune(days int) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cutoff := now() - float64(days)*86400
	for _, statement := range []struct {
		query string
		arg   float64
	}{
		{"DELETE FROM transmissions WHERE last_seen < ?", cutoff},
		{"DELETE FROM transmissions WHERE closed=1 AND last_seen < ? AND NOT EXISTS (SELECT 1 FROM events e WHERE e.transmission_id=transmissions.id)", now() - 86400},
		{"DELETE FROM sources WHERE last_seen < ?", cutoff},
	} {
		if _, err := tx.Exec(statement.query, statement.arg); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Export gives the events after a sequence number, oldest first, as rows with every column of the event and of its
// transmission, plus the logical hash.
func (d *DB) Export(after int64, limit int, logicalHash, queue string) ([]map[string]any, error) {
	query := `SELECT e.*,t.queue_id,t.sender,t.message_id,t.message_date,t.closed,t.notification_queue_id
	  FROM events e JOIN transmissions t ON t.id=e.transmission_id WHERE e.seq > ?`
	args := []any{after}
	if queue != "" {
		query += " AND t.queue_id=?"
		args = append(args, queue)
	}
	rows, err := d.sql.Query(query+" ORDER BY e.seq", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := []map[string]any{}
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, err
		}
		item := map[string]any{}
		for i, name := range columns {
			if b, ok := values[i].([]byte); ok {
				values[i] = string(b)
			}
			item[name] = values[i]
		}
		text := func(key string) string { s, _ := item[key].(string); return s }
		hash := Identity(text("sender"), text("recipient"), text("message_id"), text("message_date"))
		if hash != "" {
			item["logical_hash"] = hash
		} else {
			item["logical_hash"] = nil
		}
		item["metadata_complete"] = hash != ""
		if original := OriginalSender(text("sender")); original != "" {
			item["original_sender"] = original
		} else {
			item["original_sender"] = nil
		}
		if logicalHash != "" && hash != logicalHash {
			continue
		}
		result = append(result, item)
		if len(result) >= limit {
			break
		}
	}
	return result, rows.Err()
}

// Health is what the record knows about itself.
func (d *DB) Health() (map[string]any, error) {
	h := map[string]any{}
	for key, query := range map[string]string{
		"events":                     "SELECT count(*) FROM events",
		"transmissions":              "SELECT count(*) FROM transmissions",
		"incomplete_metadata_events": "SELECT count(*) FROM events e JOIN transmissions t ON t.id=e.transmission_id WHERE t.sender IS NULL OR t.message_id IS NULL OR t.message_date IS NULL",
		"gaps":                       "SELECT count(*) FROM gaps",
		"last_seq":                   "SELECT coalesce(max(seq),0) FROM events",
		"oldest_seq":                 "SELECT min(seq) FROM events",
	} {
		var value sql.NullInt64
		if err := d.sql.QueryRow(query).Scan(&value); err != nil {
			return nil, err
		}
		if value.Valid {
			h[key] = value.Int64
		} else {
			h[key] = nil
		}
	}
	var pages, size int64
	if err := d.sql.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		return nil, err
	}
	if err := d.sql.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		return nil, err
	}
	h["database_bytes"] = pages * size
	for _, key := range []string{"last_success", "last_lines"} {
		if value, ok := getState(d.sql, key); ok {
			h[key] = value
		} else {
			h[key] = nil
		}
	}
	return h, nil
}

// MarshalJSON helpers: the output is the same as before (no escaping of < > & or of non-ASCII text).
func Encode(value any) ([]byte, error) {
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}
