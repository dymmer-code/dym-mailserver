package dmarc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const google = "noreply-dmarc-support@google.com"

func TestOnlyAKnownReporterSignedByItsDomainIsVerified(t *testing.T) {
	reporters := DefaultReporters()
	signer := func(from string, signers ...string) string {
		return verifiedSigner([]byte("From: "+from+"\nSubject: x\n\nbody"), signers, reporters)
	}
	for from, domain := range map[string]string{
		google: "google.com", `"DMARC" <dmarcreport@microsoft.com>`: "notification.microsoft.com", "NoReply-DMARC-Support@Google.com": "google.com",
	} {
		if got := signer(from, domain); got != domain {
			t.Fatal(from, got)
		}
	}
	for _, bad := range [][2]string{
		{"someone@outlook.com", "outlook.com"}, {"noreply-dmarc-support@evil.test", "evil.test"}, {google, "evil.test"},
		{google, "notgoogle.com"}, {google, "google.com.evil.test"}, {"dmarcreport@microsoft.com", "microsoft.com.evil.test"},
		{google + ", " + google, "google.com"},
	} {
		if got := signer(bad[0], bad[1]); got != "" {
			t.Fatal(bad, got)
		}
	}
	two := []byte("From: " + google + "\nFrom: " + google + "\n\nbody")
	if verifiedSigner(two, []string{"google.com"}, reporters) != "" || verifiedSigner([]byte("Subject: x\n\ny"), []string{"google.com"}, reporters) != "" {
		t.Fatal("two or no From were verified")
	}
}

// The fixture is a report mail signed for google.com whose signature expired on 2026-01-10.
func TestSignersJudgesTheSignatureAsOfTheDayTheMailArrived(t *testing.T) {
	message, err := os.ReadFile("../dkimverify/testdata/report.eml")
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile("../dkimverify/testdata/key.txt")
	if err != nil {
		t.Fatal(err)
	}
	signers := Signers(func(string) ([]string, error) { return []string{strings.TrimSpace(string(key))}, nil })
	arrived := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	// doveadm gives the lines with or without the CR
	for _, raw := range [][]byte{message, bytes.ReplaceAll(message, []byte("\r\n"), []byte("\n"))} {
		if got := signers(raw, arrived); !slices.Equal(got, []string{"google.com"}) {
			t.Fatal(got)
		}
	}
	if got := signers(message, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Fatal("expired", got)
	}
	found, err := attachments(message)
	if err != nil || len(found) != 1 || verifiedSigner(message, []string{"google.com"}, DefaultReporters()) != "google.com" {
		t.Fatal(len(found), err)
	}
}

type api struct {
	sent   [][]dymmer.Report
	answer func([]dymmer.Report) ([]dymmer.DepositResult, error)
}

func (a *api) DepositDMARC(_ context.Context, reports []dymmer.Report) ([]dymmer.DepositResult, error) {
	a.sent = append(a.sent, reports)
	if a.answer != nil {
		return a.answer(reports)
	}
	return slices.Repeat([]dymmer.DepositResult{{Result: "accepted"}}, len(reports)), nil
}

func (a *api) ids() (ids []string) {
	for _, group := range a.sent {
		for _, report := range group {
			ids = append(ids, report.ReportID)
		}
	}
	return
}

// box is a Depositor over a fake doveadm: `messages` is the mailbox, by uid.
func box(t *testing.T, messages map[string][]byte) (Depositor, *api, *[]string) {
	t.Helper()
	var logs []string
	server := &api{}
	const guid = "c92f64f7000000000000000000000000"
	return Depositor{
		API: server, Mailbox: "reports@x.test", Reporters: DefaultReporters(), Max: 100, SinceDays: 14,
		StateFile: filepath.Join(t.TempDir(), "dmarc.json"),
		Log:       func(line string) { logs = append(logs, line) },
		Signers:   func([]byte, time.Time) []string { return []string{"google.com"} },
		Now:       func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
		Doveadm: func(args ...string) ([]byte, error) {
			line := strings.Join(args, " ")
			uid := args[len(args)-1]
			switch {
			case line == `search -u reports@x.test mailbox INBOX SINCE 2026-11-17 SUBJECT Report domain:`:
				var uids []int
				for uid := range messages {
					n, _ := strconv.Atoi(uid)
					uids = append(uids, n)
				}
				slices.Sort(uids)
				var out strings.Builder
				for _, n := range uids {
					fmt.Fprintf(&out, "%s %d\n", guid, n)
				}
				return []byte(out.String()), nil
			case strings.HasPrefix(line, "fetch -u reports@x.test text mailbox INBOX uid "):
				return append([]byte("text:\n"), messages[uid]...), nil
			case strings.HasPrefix(line, "fetch -u reports@x.test date.received mailbox INBOX uid "):
				return []byte("date.received: 2026-11-30 10:00:00\n"), nil
			}
			t.Fatal("doveadm", line)
			return nil, nil
		},
	}, server, &logs
}

func report(from, id string) []byte { return email(from, gzipped(feedbackXML("example.com", id, 1))) }

func run(t *testing.T, d Depositor) Result {
	t.Helper()
	result, err := d.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestEachMessageIsDepositedOnce(t *testing.T) {
	messages := map[string][]byte{"1": report(google, "1")}
	d, server, _ := box(t, messages)
	if got := run(t, d); got != (Result{Messages: 1, Reports: 1, Verified: 1}) {
		t.Fatalf("%+v", got)
	}
	sent := server.sent[0][0]
	if !sent.Verified || sent.Signer == nil || *sent.Signer != "google.com" {
		t.Fatalf("%+v", sent)
	}
	server.sent = nil
	if got := run(t, d); got != (Result{}) || server.sent != nil {
		t.Fatal(got, server.sent)
	}
	messages["2"] = report(google, "2") // the next one arrives in the same mailbox
	run(t, d)
	if !slices.Equal(server.ids(), []string{"2"}) {
		t.Fatal(server.ids())
	}
}

func TestTheSameReportIsSentOnceAndItsVerifiedCopy(t *testing.T) {
	d, server, _ := box(t, map[string][]byte{"1": report("someone@outlook.com", "1"), "2": report(google, "1")})
	run(t, d)
	if len(server.ids()) != 1 || !server.sent[0][0].Verified {
		t.Fatalf("%+v", server.sent)
	}
	server.sent = nil
	if run(t, d); server.sent != nil {
		t.Fatal(server.sent)
	}
}

func TestAMailThatDoesNotProveItsSenderGoesUnverified(t *testing.T) {
	d, server, _ := box(t, map[string][]byte{"1": report("someone@outlook.com", "1")})
	run(t, d)
	if sent := server.sent[0][0]; sent.Verified || sent.Signer != nil {
		t.Fatalf("%+v", sent)
	}
}

func TestADryRunSendsAndRemembersNothing(t *testing.T) {
	d, server, logs := box(t, map[string][]byte{"1": report(google, "1")})
	d.DryRun = true
	run(t, d)
	if _, err := os.Stat(d.StateFile); server.sent != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatal(server.sent, err)
	}
	if !strings.Contains(strings.Join(*logs, "\n"), "would deposit 1 of example.com (google.com, verified by google.com, 1 lines)") {
		t.Fatal(*logs)
	}
}

func TestAFailureMarksNothing(t *testing.T) {
	d, server, _ := box(t, map[string][]byte{"1": report(google, "1")})
	server.answer = func([]dymmer.Report) ([]dymmer.DepositResult, error) { return nil, dymmer.ErrMaintenance }
	if _, err := d.Run(context.Background()); !errors.Is(err, dymmer.ErrMaintenance) {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.StateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	server.answer, server.sent = nil, nil
	if run(t, d); len(server.ids()) != 1 {
		t.Fatal(server.ids())
	}
}

func TestAFailedMailboxQueryIsNotAnEmptyMailbox(t *testing.T) {
	d, _, _ := box(t, nil)
	d.Doveadm = func(...string) ([]byte, error) { return nil, errors.New("exit status 75") }
	if _, err := d.Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
}

func TestWhatDymmerDoesNotTake(t *testing.T) {
	for outcome, again := range map[string]bool{"unknown_domain": false, "rate_limited": true} {
		d, server, logs := box(t, map[string][]byte{"1": report(google, "1")})
		server.answer = func([]dymmer.Report) ([]dymmer.DepositResult, error) {
			return []dymmer.DepositResult{{Result: outcome}}, nil
		}
		run(t, d)
		server.sent = nil
		run(t, d)
		if (len(server.sent) == 1) != again || len(*logs) == 0 {
			t.Fatal(outcome, server.sent, *logs)
		}
	}
}

func TestAMessageWithNothingToDepositIsLeftBehind(t *testing.T) {
	d, server, logs := box(t, map[string][]byte{"1": []byte("From: a@b.test\n\nhello\n"), "2": email(google, []byte("<feedback>broken"))})
	run(t, d)
	run(t, d)
	if all := strings.Join(*logs, "\n"); server.sent != nil || strings.Count(all, "no report attached") != 1 || !strings.Contains(all, "cannot be read") {
		t.Fatal(server.sent, *logs)
	}
}

func TestRequestsAreSplit(t *testing.T) {
	messages := map[string][]byte{}
	for n := range maxBatch + 5 {
		messages[strconv.Itoa(n+1)] = report(google, strconv.Itoa(n+1))
	}
	d, server, _ := box(t, messages)
	run(t, d)
	if len(server.sent) != 2 || len(server.sent[0]) != maxBatch || len(server.sent[1]) != 5 {
		t.Fatal(len(server.sent))
	}
}

func TestOnlyTheNewestAreReadAndTheStateForgetsTheOld(t *testing.T) {
	d, server, _ := box(t, map[string][]byte{"1": report(google, "1"), "2": report(google, "2"), "3": report(google, "3")})
	d.Max = 2
	run(t, d)
	if !slices.Equal(server.ids(), []string{"2", "3"}) {
		t.Fatal(server.ids())
	}
	os.WriteFile(d.StateFile, []byte(`{"messages":{"old":1},"reports":{"old":1}}`), 0o600)
	run(t, d)
	if content, _ := os.ReadFile(d.StateFile); strings.Contains(string(content), `"old"`) {
		t.Fatal(string(content))
	}
}
