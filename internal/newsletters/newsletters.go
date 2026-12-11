// Package newsletters tells Dymmer what happened to the messages its newsletters sent through this server. Two sources:
// the SMTP record of the server (every attempt of a message whose envelope sender is `bounce+<token>@domain`) and, if a
// mailbox is given, the bounces that other servers send back later to that sender. Dymmer checks that the token, the
// recipient and the domain belong together, so nothing here has to be trusted.
//
// The mailbox is never changed. The place reached is only kept once Dymmer has answered, so a failure is retried.
package newsletters

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/files"
	"github.com/dymmer-code/dym-mailserver/internal/mailbox"
)

const (
	maxBatch    = 200
	maxResponse = 300
	maxPages    = 20
	page        = 1000
	maxMessage  = 1 << 20
	keep        = 60 * 24 * time.Hour
	maxDepth    = 5
)

var (
	sender   = regexp.MustCompile(`(?i)^bounce\+([0-9a-f]{32})@`)
	inHeader = regexp.MustCompile(`(?i)bounce\+([0-9a-f]{32})@`)
	outcomes = map[string]bool{"accepted_remote": true, "deferred": true, "failed": true, "expired": true}
)

// Attempt is one row of the SMTP record.
type Attempt struct {
	Seq               int    `json:"seq"`
	Sender            string `json:"sender"`
	Recipient         string `json:"recipient"`
	OriginalRecipient string `json:"original_recipient"`
	Outcome           string `json:"outcome"`
	DSN               string `json:"dsn"`
	Response          string `json:"response"`
	QueueID           string `json:"queue_id"`
	HappenedAt        string `json:"happened_at"`
}

// CDR is the SMTP record: its rows after a sequence number, and the last one.
type CDR interface {
	Export(after, limit int) ([]Attempt, error)
	LastSeq() (int, error)
}

// API is what the deposit needs of Dymmer.
type API interface {
	DepositNewsletterEvents(context.Context, []dymmer.NewsletterEvent) error
}

// Command runs a program and gives its output; a failure is never an empty answer.
type Command func(args ...string) ([]byte, error)

// CommandCDR reads the SMTP record through its own program: `<it> export --after N --limit M` and `<it> status`.
type CommandCDR struct{ Run Command }

// Export gives the rows after a sequence number.
func (c CommandCDR) Export(after, limit int) ([]Attempt, error) {
	output, err := c.Run("export", "--after", strconv.Itoa(after), "--limit", strconv.Itoa(limit))
	if err != nil {
		return nil, fmt.Errorf("the SMTP record could not be read: %w", err)
	}
	var rows []Attempt
	if err := json.Unmarshal(output, &rows); err != nil {
		return nil, errors.New("the SMTP record did not answer as it should")
	}
	return rows, nil
}

// LastSeq gives the sequence number of its last row.
func (c CommandCDR) LastSeq() (int, error) {
	output, err := c.Run("status")
	if err != nil {
		return 0, fmt.Errorf("the SMTP record could not be asked: %w", err)
	}
	var status struct {
		LastSeq int `json:"last_seq"`
	}
	if err := json.Unmarshal(output, &status); err != nil {
		return 0, errors.New("the SMTP record did not answer as it should")
	}
	return status.LastSeq, nil
}

// Depositor deposits what is new.
type Depositor struct {
	API     API
	CDR     CDR
	Doveadm mailbox.Doveadm
	// Mailbox receives the later bounces; empty: none.
	Mailbox string
	// Max is how many of the newest messages of the mailbox are read in a run, SinceDays how far back they are searched.
	Max, SinceDays int
	StateFile      string
	DryRun         bool
	Log            func(string)
	Now            func() time.Time
}

// Result is what a run did, or would do.
type Result struct{ Attempts, Bounces int }

type state struct {
	Cursor   int              `json:"cursor"`
	Messages map[string]int64 `json:"messages"`
}

// Run deposits the new attempts and the new bounces.
func (d Depositor) Run(ctx context.Context) (Result, error) {
	var result Result
	done, err := d.load()
	if err != nil {
		return result, err
	}
	if result.Attempts, err = d.attempts(ctx, &done); err != nil {
		return result, err
	}
	result.Bounces, err = d.bounces(ctx, &done)
	return result, err
}

func (d Depositor) attempts(ctx context.Context, done *state) (int, error) {
	cursor := done.Cursor
	last, err := d.CDR.LastSeq()
	if err != nil {
		return 0, err
	}
	if last < cursor {
		d.Log("the SMTP record was started again: reading it from the beginning")
		cursor, done.Cursor = 0, 0
	}
	sent := 0
	for range maxPages {
		rows, err := d.CDR.Export(cursor, page)
		if err != nil {
			return sent, err
		}
		if len(rows) == 0 {
			break
		}
		var events []dymmer.NewsletterEvent
		for _, row := range rows {
			cursor = max(cursor, row.Seq)
			if event, ok := fromAttempt(row); ok {
				events = append(events, event)
			}
		}
		sent += len(events)
		if d.DryRun {
			continue
		}
		if err := d.send(ctx, events); err != nil {
			return sent, err
		}
		done.Cursor = cursor
		if err := d.save(*done); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

func (d Depositor) bounces(ctx context.Context, done *state) (int, error) {
	if d.Mailbox == "" {
		return 0, nil
	}
	pending, err := d.search(*done)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, m := range pending {
		raw, err := d.fetch(m[1])
		if err != nil {
			return sent, err
		}
		var events []dymmer.NewsletterEvent
		if len(raw) <= maxMessage {
			events = fromBounce(raw)
		}
		sent += len(events)
		if d.DryRun {
			continue
		}
		if err := d.send(ctx, events); err != nil {
			return sent, err
		}
		done.Messages[m[0]] = d.Now().Unix()
		if err := d.save(*done); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

func (d Depositor) send(ctx context.Context, events []dymmer.NewsletterEvent) error {
	for start := 0; start < len(events); start += maxBatch {
		if err := d.API.DepositNewsletterEvents(ctx, events[start:min(start+maxBatch, len(events))]); err != nil {
			return err
		}
	}
	return nil
}

// search gives the newest messages that are not done, oldest first, as {guid:uid, uid}: only the pair tells a message apart.
func (d Depositor) search(done state) ([][2]string, error) {
	since := d.Now().UTC().AddDate(0, 0, -d.SinceDays).Format("2006-01-02")
	output, err := d.Doveadm("search", "-u", d.Mailbox, "mailbox", "INBOX", "SINCE", since)
	if err != nil {
		return nil, fmt.Errorf("the mailbox of the bounces could not be searched: %w", err)
	}
	words := strings.Fields(string(output))
	var pending [][2]string
	for i := 0; i+1 < len(words); i += 2 {
		id := words[i] + ":" + words[i+1]
		if _, ok := done.Messages[id]; !ok {
			pending = append(pending, [2]string{id, words[i+1]})
		}
	}
	return pending[max(len(pending)-d.Max, 0):], nil
}

func (d Depositor) fetch(uid string) ([]byte, error) {
	output, err := d.Doveadm("fetch", "-u", d.Mailbox, "text", "mailbox", "INBOX", "uid", uid)
	if err != nil {
		return nil, fmt.Errorf("message %s could not be read: %w", uid, err)
	}
	return []byte(strings.TrimLeft(strings.TrimPrefix(string(output), "text:"), "\r\n")), nil
}

// fromAttempt is the event of an attempt, if the message was of a newsletter.
func fromAttempt(a Attempt) (dymmer.NewsletterEvent, bool) {
	found := sender.FindStringSubmatch(a.Sender)
	if found == nil || !outcomes[a.Outcome] {
		return dymmer.NewsletterEvent{}, false
	}
	recipient := a.OriginalRecipient
	if recipient == "" {
		recipient = a.Recipient
	}
	return dymmer.NewsletterEvent{Token: strings.ToLower(found[1]), Recipient: recipient, Outcome: a.Outcome, DSN: a.DSN,
		Response: cut(a.Response, maxResponse), QueueID: a.QueueID, At: a.HappenedAt}, true
}

// fromBounce is the events of a bounce another server sent back (RFC 3464) for a message of a newsletter.
func fromBounce(raw []byte) []dymmer.NewsletterEvent {
	message, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		return nil
	}
	token := ""
	for _, name := range []string{"To", "X-Original-To", "Delivered-To"} {
		for _, value := range message.Header[textproto.CanonicalMIMEHeaderKey(name)] {
			if found := inHeader.FindStringSubmatch(value); found != nil {
				token = strings.ToLower(found[1])
				break
			}
		}
		if token != "" {
			break
		}
	}
	if token == "" {
		return nil
	}
	at := ""
	if when, err := mail.ParseDate(message.Header.Get("Date")); err == nil {
		at = when.UTC().Format("2006-01-02T15:04:05Z")
	}
	var events []dymmer.NewsletterEvent
	walk(message.Header.Get("Content-Type"), message.Body, 0, func(block textproto.MIMEHeader) {
		recipient := address(block.Get("Original-Recipient"))
		if recipient == "" {
			recipient = address(block.Get("Final-Recipient"))
		}
		if recipient == "" || !strings.EqualFold(strings.TrimSpace(block.Get("Action")), "failed") {
			return
		}
		events = append(events, dymmer.NewsletterEvent{Token: token, Recipient: recipient, Outcome: "failed",
			DSN:      cut(strings.TrimSpace(block.Get("Status")), 20),
			Response: cut(strings.Join(strings.Fields(block.Get("Diagnostic-Code")), " "), maxResponse), At: at})
	})
	return events
}

// walk gives each block of every delivery-status part. It does not enter the messages that are attached.
func walk(contentType string, body io.Reader, depth int, block func(textproto.MIMEHeader)) {
	kind, params, err := mime.ParseMediaType(contentType)
	if err != nil || depth > maxDepth {
		return
	}
	switch {
	case kind == "message/delivery-status":
		reader := textproto.NewReader(bufio.NewReader(body))
		for {
			header, err := reader.ReadMIMEHeader()
			if len(header) > 0 {
				block(header)
			}
			if err != nil {
				return
			}
		}
	case strings.HasPrefix(kind, "multipart/") && params["boundary"] != "":
		parts := multipart.NewReader(body, params["boundary"])
		for {
			part, err := parts.NextPart()
			if err != nil {
				return
			}
			walk(part.Header.Get("Content-Type"), part, depth+1, block)
		}
	}
}

// address is `rfc822; ann@example.com`; anything else is not an address.
func address(value string) string {
	kind, rest, found := strings.Cut(value, ";")
	if !found || !strings.EqualFold(strings.TrimSpace(kind), "rfc822") {
		return ""
	}
	return strings.TrimSpace(rest)
}

// cut keeps at most n bytes, never half of a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (d Depositor) load() (state, error) {
	done := state{Messages: map[string]int64{}}
	content, err := os.ReadFile(d.StateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return done, nil
	}
	if err == nil {
		err = json.Unmarshal(content, &done)
	}
	if err != nil || done.Messages == nil {
		return state{}, fmt.Errorf("the state of the newsletter events (%s) is not what it should be", d.StateFile)
	}
	return done, nil
}

// save keeps the state, without the messages too old to come back.
func (d Depositor) save(done state) error {
	limit := d.Now().Add(-keep).Unix()
	for id, at := range done.Messages {
		if at < limit {
			delete(done.Messages, id)
		}
	}
	content, err := json.Marshal(done)
	if err != nil {
		return err
	}
	return files.Replace(d.StateFile, string(content), 0o600)
}
