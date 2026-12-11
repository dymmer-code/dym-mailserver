package dmarc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/files"
	"github.com/dymmer-code/dym-mailserver/internal/mailbox"
)

const (
	maxMessage    = 20 << 20
	maxBatch      = 50      // reports of a request, which is Dymmer's limit
	maxBatchBytes = 4 << 20 // and what keeps a request well under the size a web server takes
	keep          = 60 * 24 * time.Hour
)

// API is what the deposit needs of Dymmer.
type API interface {
	DepositDMARC(context.Context, []dymmer.Report) ([]dymmer.DepositResult, error)
}

// Depositor reads the new messages of a mailbox, never changing or deleting any, and deposits their reports.
type Depositor struct {
	API       API
	Doveadm   mailbox.Doveadm
	Mailbox   string
	Reporters map[string][]string
	// Max is how many of the newest messages are read in a run, SinceDays how far back they are searched.
	Max, SinceDays int
	// StateFile keeps what is done, so that it is not done again.
	StateFile string
	DryRun    bool
	Log       func(string)
	Signers   func(raw []byte, at time.Time) []string
	Now       func() time.Time
}

// Result is what a run did, or would do.
type Result struct{ Messages, Reports, Verified int }

type state struct {
	Messages map[string]int64 `json:"messages"`
	Reports  map[string]int64 `json:"reports"`
}

type message struct{ id, uid string }

// Run deposits what is new. Nothing is marked done unless Dymmer answers for it.
func (d Depositor) Run(ctx context.Context) (Result, error) {
	var result Result
	done, err := d.load()
	if err != nil {
		return result, err
	}
	pending, err := d.search(done)
	if err != nil || len(pending) == 0 {
		return result, err
	}
	result.Messages = len(pending)

	// The same report arrives in several messages: one is sent, the verified copy if there is one.
	groups := make([][]string, len(pending))
	var order []string
	chosen := map[string]dymmer.Report{}
	for i, m := range pending {
		reports, err := d.read(m.uid)
		if err != nil {
			return result, err
		}
		for _, report := range reports {
			key := identity(report)
			groups[i] = append(groups[i], key)
			if _, ok := done.Reports[key]; ok {
				continue
			}
			before, ok := chosen[key]
			if !ok {
				order = append(order, key)
			}
			if !ok || (report.Verified && !before.Verified) {
				chosen[key] = report
			}
		}
	}
	var reports []dymmer.Report
	for _, key := range order {
		report := chosen[key]
		reports = append(reports, report)
		if report.Verified {
			result.Verified++
		}
	}
	result.Reports = len(reports)

	if d.DryRun {
		for _, report := range reports {
			proof := "NOT verified"
			if report.Verified {
				proof = "verified by " + *report.Signer
			}
			d.Log(fmt.Sprintf("would deposit %s of %s (%s, %s, %d lines)", report.ReportID, report.Domain, report.Organization, proof, len(report.Rows)))
		}
		return result, nil
	}

	now := d.Now().Unix()
	retry := map[string]bool{}
	for _, batch := range batches(reports) {
		results, err := d.API.DepositDMARC(ctx, batch)
		if err != nil {
			return result, err
		}
		for i, report := range batch {
			key := identity(report)
			switch outcome := results[i].Result; outcome {
			case "accepted", "replaced", "duplicate":
				done.Reports[key] = now
			case "rate_limited":
				retry[key] = true
				d.Log(fmt.Sprintf("Dymmer is not taking more reports of %s from %s today", report.Domain, report.Organization))
			default:
				done.Reports[key] = now
				d.Log(fmt.Sprintf("Dymmer did not take report %s of %s: %.40q %.80q", report.ReportID, report.Domain, outcome, results[i].Reason))
			}
		}
	}
next:
	for i, m := range pending {
		for _, key := range groups[i] {
			if retry[key] {
				continue next
			}
		}
		done.Messages[m.id] = now
	}
	return result, d.save(done)
}

// search gives the newest messages that are not done, oldest first. doveadm answers "<mailbox guid> <uid>" and the guid
// is the one of the mailbox: only the pair tells a message apart.
func (d Depositor) search(done state) ([]message, error) {
	since := d.Now().UTC().AddDate(0, 0, -d.SinceDays).Format("2006-01-02")
	output, err := d.Doveadm("search", "-u", d.Mailbox, "mailbox", "INBOX", "SINCE", since, "SUBJECT", "Report domain:")
	if err != nil {
		return nil, fmt.Errorf("the mailbox of the reports could not be searched: %w", err)
	}
	words := strings.Fields(string(output))
	var pending []message
	for i := 0; i+1 < len(words); i += 2 {
		m := message{words[i] + ":" + words[i+1], words[i+1]}
		if _, ok := done.Messages[m.id]; !ok {
			pending = append(pending, m)
		}
	}
	return pending[max(len(pending)-d.Max, 0):], nil
}

// read gives the reports of one message. What cannot be taken is logged and left; only doveadm failing is an error.
func (d Depositor) read(uid string) ([]dymmer.Report, error) {
	output, err := d.fetch("text", uid)
	if err != nil {
		return nil, err
	}
	raw := bytes.TrimLeft(bytes.TrimPrefix(output, []byte("text:")), "\r\n")
	if len(raw) > maxMessage {
		d.Log(fmt.Sprintf("message %s: it is larger than %d bytes", uid, maxMessage))
		return nil, nil
	}
	documents, err := attachments(raw)
	if err == nil && len(documents) == 0 {
		err = errors.New("no report attached")
	}
	if err != nil {
		d.Log(fmt.Sprintf("message %s: %v", uid, err))
		return nil, nil
	}
	var reports []dymmer.Report
	for _, document := range documents {
		report, err := parseReport(document)
		if err != nil {
			d.Log(fmt.Sprintf("message %s: a report was skipped: %v", uid, err))
			continue
		}
		reports = append(reports, report)
	}
	if len(reports) == 0 {
		return nil, nil
	}
	if signer := verifiedSigner(raw, d.Signers(raw, d.received(uid)), d.Reporters); signer != "" {
		for i := range reports {
			reports[i].Verified, reports[i].Signer = true, &signer
		}
	}
	return reports, nil
}

func (d Depositor) fetch(field, uid string) ([]byte, error) {
	output, err := d.Doveadm("fetch", "-u", d.Mailbox, field, "mailbox", "INBOX", "uid", uid)
	if err != nil {
		return nil, fmt.Errorf("message %s could not be read: %w", uid, err)
	}
	return output, nil
}

// received is when Dovecot saved the message, its own record and no header. Without it, the zero time: now.
func (d Depositor) received(uid string) time.Time {
	output, err := d.fetch("date.received", uid)
	if err != nil {
		return time.Time{}
	}
	_, value, _ := strings.Cut(string(output), ":")
	at, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(value), time.Local)
	if err != nil {
		return time.Time{}
	}
	return at
}

// identity is the same for the same report received twice.
func identity(r dymmer.Report) string {
	content, _ := json.Marshal([]string{r.Domain, strings.ToLower(r.Organization), r.ReportID, r.Begin, r.End})
	return fmt.Sprintf("%x", sha256.Sum256(content))[:32]
}

func batches(reports []dymmer.Report) (all [][]dymmer.Report) {
	start, size := 0, 0
	for i, report := range reports {
		content, _ := json.Marshal(report)
		if i > start && (i-start >= maxBatch || size+len(content) > maxBatchBytes) {
			all, start, size = append(all, reports[start:i]), i, 0
		}
		size += len(content)
	}
	if start < len(reports) {
		all = append(all, reports[start:])
	}
	return all
}

func (d Depositor) load() (state, error) {
	done := state{map[string]int64{}, map[string]int64{}}
	content, err := os.ReadFile(d.StateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return done, nil
	}
	if err == nil {
		err = json.Unmarshal(content, &done)
	}
	if err != nil || done.Messages == nil || done.Reports == nil {
		return done, fmt.Errorf("the state of the reports (%s) is not what it should be", d.StateFile)
	}
	return done, nil
}

// save keeps the state, without what is too old to come back.
func (d Depositor) save(done state) error {
	limit := d.Now().Add(-keep).Unix()
	for _, kept := range []map[string]int64{done.Messages, done.Reports} {
		for key, at := range kept {
			if at < limit {
				delete(kept, key)
			}
		}
	}
	content, err := json.Marshal(done)
	if err != nil {
		return err
	}
	return files.Replace(d.StateFile, string(content), 0o600)
}
