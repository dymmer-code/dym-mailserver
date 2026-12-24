package cdr

import (
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func line(component, body string) string {
	return fmt.Sprintf("Oct  3 04:00:00 postfix postfix/%s[123]: %s\n", component, body)
}

type fixture struct {
	t    *testing.T
	root string
	log  string
	db   *DB
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{t: t, root: root, log: filepath.Join(root, "maillog")}
	os.WriteFile(f.log, nil, 0o600)
	f.reopen()
	t.Cleanup(func() { f.db.Close() })
	return f
}

func (f *fixture) reopen() {
	if f.db != nil {
		f.db.Close()
	}
	db, err := Open(filepath.Join(f.root, "cdr.sqlite"))
	if err != nil {
		f.t.Fatal(err)
	}
	f.db = db
}

func (f *fixture) write(lines ...string) {
	f.t.Helper()
	file, err := os.OpenFile(f.log, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	for _, l := range lines {
		file.WriteString(l)
	}
}

func (f *fixture) collect() {
	f.t.Helper()
	if _, err := f.db.CollectLog(f.log); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) rows() []map[string]any {
	f.t.Helper()
	rows, err := f.db.Export(0, 1000, "", "")
	if err != nil {
		f.t.Fatal(err)
	}
	return rows
}

func (f *fixture) gaps() int64 {
	h, err := f.db.Health()
	if err != nil {
		f.t.Fatal(err)
	}
	return h["gaps"].(int64)
}

func (f *fixture) seed() { f.seedQueue("ABC123") }

func (f *fixture) seedQueue(q string) {
	f.write(
		line("cleanup", q+": info: header Date: Sat, 3 Oct 2026 04:00:00 +0000 from localhost; from=<Sender@EXAMPLE.COM> to=<a@example.net>: cdr-date"),
		line("cleanup", q+": message-id=<message@EXAMPLE.COM>"),
		line("qmgr", q+": from=<Sender@example.com>, size=1000, nrcpt=2 (queue active)"))
}

func attempt(recipient, status, dsn, reply string) string {
	return line("smtp", "ABC123: to=<"+recipient+">, relay=mx.example.net[192.0.2.1]:25, delay=2, delays=0.1/0.1/1/0.8, dsn="+dsn+", status="+status+" ("+reply+")")
}

func sent() string { return attempt("a@example.net", "sent", "2.0.0", "250 2.0.0 queued") }

func outcomes(rows []map[string]any) string {
	var out []string
	for _, r := range rows {
		out = append(out, r["outcome"].(string))
	}
	return strings.Join(out, ",")
}

func TestTheIdentityKeepsTheCaseOfTheLocalPartAndIsUnambiguous(t *testing.T) {
	a := Identity("X@EXAMPLE.COM", "Y@EXAMPLE.NET", "<m>", "d")
	if a == "" || a != Identity("X@example.com", "Y@example.net", "<m>", "d") {
		t.Fatal("the domain is not case sensitive")
	}
	if Identity("X@x", "y@x", "<m>", "d") == Identity("x@x", "y@x", "<m>", "d") || Identity("ab", "c", "<m>", "d") == Identity("a", "bc", "<m>", "d") {
		t.Fatal("not told apart")
	}
	if Identity("x@x", "y@y", "", "") != "" {
		t.Fatal("an identity was invented")
	}
	// the same hashes the collector of before gave, or the history would be told twice
	if got := Identity("x@example.com", "y@example.net", "<m>", "d"); got != "d7850ad5a647ef0611c4a7cb2780bc3bb141311fbaf1c54bfbaa5686f8f012ea" {
		t.Fatal(got)
	}
	if got := Identity("Sé@example.com", "y@example.net", "<m>", "d"); got != "98f05d77fb2b7ac498effea0f66cbb2136a6297d2162aeb3df25f6574d7bed62" {
		t.Fatal(got)
	}
}

func TestRetriesMultipleRecipientsAndLocalDeliveryNotIncluded(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(attempt("a@example.net", "deferred", "4.7.1", "450 4.7.1 try later"), sent(),
		attempt("b@example.net", "bounced", "5.1.1", "550 5.1.1 unknown"),
		line("lmtp", "ABC123: to=<local@example.com>, relay=local, dsn=2.0.0, status=sent (250 saved)"))
	f.collect()
	rows := f.rows()
	if got := outcomes(rows); got != "deferred,accepted_remote,failed" {
		t.Fatal(got)
	}
	if rows[0]["logical_hash"] != rows[1]["logical_hash"] || rows[1]["logical_hash"] == rows[2]["logical_hash"] {
		t.Fatal("the hashes of the same message and of another recipient")
	}
	if rows[0]["smtp_code"] != int64(450) || rows[0]["message_date"] != "2026-10-03T04:00:00Z" || rows[1]["message_id"] != "<message@EXAMPLE.COM>" {
		t.Fatal(rows[0], rows[1])
	}
	f.collect()
	if len(f.rows()) != 3 {
		t.Fatal("a second run counted again")
	}
}

func TestAReusedConnectionAndTheTLSFieldAreUnderstood(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(strings.Replace(sent(), ", delay=", ", conn_use=3, delay=", 1), strings.Replace(attempt("b@example.net", "sent", "2.0.0", "250 ok"), ", dsn=", ", tls=verified, dsn=", 1))
	f.collect()
	rows := f.rows()
	if len(rows) != 2 || rows[0]["relay"] != "mx.example.net[192.0.2.1]:25" || rows[1]["tls"] != "verified" || f.gaps() != 0 {
		t.Fatal(rows, f.gaps())
	}
}

func TestMissingMetadataIsExplicitAndNotInvented(t *testing.T) {
	f := newFixture(t)
	f.write(attempt("a@example.net", "deferred", "4.4.1", "connect to mx[192.0.2.1]:25: Connection timed out"))
	f.collect()
	row := f.rows()[0]
	if row["logical_hash"] != nil || row["smtp_code"] != nil || row["metadata_complete"] != false {
		t.Fatal(row)
	}
}

func TestAReusedQueueAndARepeatedMessageAreSeparateTransmissions(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(sent(), line("qmgr", "ABC123: removed"))
	f.collect()
	f.seed()
	f.write(sent())
	f.collect()
	rows := f.rows()
	if len(rows) != 2 || rows[0]["logical_hash"] != rows[1]["logical_hash"] || rows[0]["transmission_id"] == rows[1]["transmission_id"] {
		t.Fatal(rows)
	}
}

func TestARotatedCompressedLogAThatRestartAndAPartialLineDoNotReplayNorLoseEvents(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(sent())
	f.collect()
	f.write(attempt("b@example.net", "sent", "2.0.0", "250 ok"))
	content, _ := os.ReadFile(f.log)
	if err := os.WriteFile(f.log+".0.bz2", bzip2Compress(t, content), 0o600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(f.log, []byte(line("qmgr", "ABC123: removed")), 0o600)
	f.collect()
	if len(f.rows()) != 2 {
		t.Fatal(len(f.rows()))
	}
	f.reopen()
	f.collect()
	if len(f.rows()) != 2 {
		t.Fatal("a restart replayed")
	}
	partial := strings.Replace(sent(), "a@example.net", "c@example.net", 1)
	f.write(partial[:len(partial)-1])
	f.collect()
	if len(f.rows()) != 2 {
		t.Fatal("an unfinished line was read")
	}
	f.write("\n")
	f.collect()
	if len(f.rows()) != 3 {
		t.Fatal(len(f.rows()))
	}
}

func TestCopyTruncateWithTheSameFirstLineIsAGapAndNewEventsAreNotSkipped(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(sent())
	f.collect()
	content, _ := os.ReadFile(f.log)
	first := strings.SplitAfterN(string(content), "\n", 2)[0]
	os.WriteFile(f.log, []byte(first), 0o600)
	f.write(line("cleanup", "ABC123: message-id=<different@example.com>"),
		line("qmgr", "ABC123: from=<other@example.com>, size=999, nrcpt=1 (queue active)"),
		attempt("new@example.net", "sent", "2.0.0", "250 ok"))
	f.collect()
	if len(f.rows()) != 2 || f.gaps() == 0 {
		t.Fatal(len(f.rows()), f.gaps())
	}
}

func TestARotationWhileTheOlderLogsAreReadIsNotAGap(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.collect()
	f.write(sent())
	if err := os.WriteFile(f.log+".1", []byte(line("qmgr", "OLD: removed")), 0o600); err != nil {
		t.Fatal(err)
	}
	rotated := false
	f.db.afterLine = func() error {
		if rotated {
			return nil
		}
		rotated = true
		if err := os.Rename(f.log, f.log+".0"); err != nil {
			return err
		}
		return os.WriteFile(f.log, []byte(line("qmgr", "NEW: removed")), 0o600)
	}
	f.collect()
	if !rotated || len(f.rows()) != 1 || f.gaps() != 0 {
		t.Fatal(rotated, len(f.rows()), f.gaps())
	}
}

func TestAMissingRotationIsReported(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.collect()
	os.WriteFile(f.log, []byte(line("qmgr", "OTHER: removed")), 0o600)
	f.collect()
	if f.gaps() == 0 {
		t.Fatal("no gap")
	}
}

func TestTheCursorAndTheEventsGoTogetherOrNotAtAll(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(sent())
	f.db.afterLine = func() error { return fmt.Errorf("synthetic crash") }
	if _, err := f.db.CollectLog(f.log); err == nil {
		t.Fatal("no error")
	}
	f.db.afterLine = nil
	if len(f.rows()) != 0 {
		t.Fatal("part of a batch stayed")
	}
	f.collect()
	if len(f.rows()) != 1 {
		t.Fatal(len(f.rows()))
	}
}

func TestAClosedQueueIsNotADeliveryAndTheNoticeIsOnlyLinked(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(attempt("a@example.net", "bounced", "5.1.1", "550 missing"), line("bounce", "ABC123: sender non-delivery notification: DSN123"), line("qmgr", "ABC123: removed"))
	f.collect()
	row := f.rows()[0]
	if row["outcome"] != "failed" || row["notification_queue_id"] != "DSN123" {
		t.Fatal(row)
	}
}

func TestExpiringInTheQueueIsALocalTerminalEvent(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(attempt("a@example.net", "deferred", "4.4.1", "connection timed out"), line("qmgr", "ABC123: from=<Sender@example.com>, status=expired, returned to sender"))
	f.collect()
	rows := f.rows()
	if outcomes(rows) != "deferred,expired" || rows[1]["smtp_code"] != nil || rows[1]["transport"] != "qmgr" {
		t.Fatal(rows)
	}
}

func TestDuplicateDatesAreNotUsedForTheIdentity(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(line("cleanup", "ABC123: info: header Date: Sat, 3 Oct 2026 05:00:00 +0000 from localhost: cdr-date"), sent())
	f.collect()
	if f.rows()[0]["logical_hash"] != nil {
		t.Fatal("a date was chosen")
	}
}

func TestAnUnknownDeliverySyntaxIsAGapAndARemoteTextCannotInjectRecords(t *testing.T) {
	f := newFixture(t)
	f.write(line("smtp", "ABC123: unexpected syntax status=sent"))
	f.collect()
	if f.gaps() != 1 {
		t.Fatal(f.gaps())
	}
	f.seed()
	f.write(attempt("a@example.net", "sent", "2.0.0", "250 accepted <script>alert(1)</script>"))
	f.collect()
	rows := f.rows()
	if len(rows) != 1 || !strings.Contains(rows[0]["response"].(string), "<script>") {
		t.Fatal(rows)
	}
}

func TestOldMetadataIsDeletedWithoutReplayingTheCursor(t *testing.T) {
	f := newFixture(t)
	f.seed()
	f.write(sent(), line("qmgr", "ABC123: removed"))
	f.collect()
	if _, err := f.db.sql.Exec("UPDATE transmissions SET last_seen=0"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Prune(90); err != nil {
		t.Fatal(err)
	}
	f.collect()
	if len(f.rows()) != 0 {
		t.Fatal("it came back")
	}
}

func TestTheOriginalSenderBehindSRSIsGiven(t *testing.T) {
	if got := OriginalSender("SRS0=HHH=TT=example.org=ann@fwd.test"); got != "ann@example.org" {
		t.Fatal(got)
	}
	if OriginalSender("ann@example.org") != "" {
		t.Fatal("a plain sender has no original")
	}
}

func TestTheJournalIsReadFromItsCursorAndAHoleInItIsAGap(t *testing.T) {
	f := newFixture(t)
	entry := func(cursor, micros, message, epoch string, ordinal int) string {
		return fmt.Sprintf(`{"__CURSOR":%q,"__REALTIME_TIMESTAMP":%q,"MESSAGE":%q,"CONTAINER_LOG_EPOCH":%q,"CONTAINER_LOG_ORDINAL":"%d"}`+"\n", cursor, micros, message, epoch, ordinal)
	}
	var commands [][]string
	journal := func(command []string) (io.Reader, error) {
		commands = append(commands, command)
		if len(commands) == 1 {
			return bytes.NewBufferString(entry("c1", "1790999999000000", "postfix/cleanup[1]: Q1: message-id=<m@x>", "e", 1) +
				entry("c2", "1791000000000000", "postfix/smtp[2]: Q1: to=<a@b.test>, relay=mx[1.2.3.4]:25, delay=1, delays=1/0/0/0, dsn=2.0.0, status=sent (250 ok)", "e", 2)), nil
		}
		return bytes.NewBufferString(entry("c3", "1791000001000000", "postfix/qmgr[3]: Q1: removed", "e", 4)), nil
	}
	f.db.journal = journal
	if _, err := f.db.CollectJournal("postfix"); err != nil {
		t.Fatal(err)
	}
	if len(f.rows()) != 1 || f.gaps() != 0 {
		t.Fatal(len(f.rows()), f.gaps())
	}
	if _, err := f.db.CollectJournal("postfix"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(commands[1], " "); !strings.Contains(got, "--after-cursor c2") || !strings.Contains(got, "CONTAINER_NAME=postfix") {
		t.Fatal("it did not go on from where it was:", got)
	}
	if f.gaps() != 1 {
		t.Fatal("the missing entry was not noticed:", f.gaps())
	}
}

func bzip2Compress(t *testing.T, content []byte) []byte {
	t.Helper()
	// the standard library only reads bzip2: the same tool that rotates the logs makes the file
	cmd := exec.Command("bzip2", "-c")
	cmd.Stdin = bytes.NewReader(content)
	out, err := cmd.Output()
	if err != nil {
		t.Skip("bzip2 is not installed:", err)
	}
	if _, err := bzip2.NewReader(bytes.NewReader(out)).Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	return out
}
