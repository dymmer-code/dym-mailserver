package mailbox

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func retention(a *api, d *doveadm, apply bool) Retention {
	return Retention{API: a, Doveadm: d.run, Folders: []string{"Junk", "Trash", "Gone"}, Days: 60, Apply: apply,
		Now: func() time.Time { return time.Unix(100*86400, 0) }}
}

func folders() *doveadm {
	return &doveadm{answers: map[string]string{
		"mailbox status": `[{"mailbox":"INBOX","messages":"1"},{"mailbox":"Junk","messages":"2"},{"mailbox":"Trash","messages":"0"}]`,
		"mailbox Junk":   `[{"uid":"1","size.virtual":"10"},{"uid":"2","size.virtual":"5"}]`,
		"mailbox Trash":  `[]`,
	}}
}

func TestRetentionOnlySimulatesUnlessItApplies(t *testing.T) {
	a, d := &api{mailboxes: []string{"ann@one.test"}}, folders()
	snapshots := 0
	r := retention(a, d, false)
	r.Snapshot = func() error { snapshots++; return nil }
	result, err := r.Run(context.Background())
	if err != nil || result.Messages != 2 || result.Bytes != 15 || snapshots != 0 {
		t.Fatal(result, err, snapshots)
	}
	if all := strings.Join(d.asked, "\n"); strings.Contains(all, "expunge") || strings.Contains(all, "purge") {
		t.Fatal(all)
	}
}

func TestRetentionExpiresAfterASnapshot(t *testing.T) {
	a, d := &api{mailboxes: []string{"ann@one.test"}}, folders()
	r := retention(a, d, true)
	r.Snapshot = func() error { d.asked = append(d.asked, "snapshot"); return nil }
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(d.asked, "\n")
	want := "snapshot\nexpunge -u ann@one.test mailbox Junk savedbefore 3456000\npurge -u ann@one.test"
	if !strings.HasSuffix(all, want) {
		t.Fatal(all)
	}
}

func TestNothingIsExpiredWithoutItsSnapshot(t *testing.T) {
	a, d := &api{mailboxes: []string{"ann@one.test"}}, folders()
	r := retention(a, d, true)
	r.Snapshot = func() error { return errors.New("no space") }
	if _, err := r.Run(context.Background()); err == nil || strings.Contains(strings.Join(d.asked, "\n"), "expunge") {
		t.Fatal(err, d.asked)
	}
}

func TestAMailboxThatFailsIsLeftWholeAndTheRestAreDone(t *testing.T) {
	a, d := &api{mailboxes: []string{"ann@one.test", "bob@one.test"}}, folders()
	d.fail = "fetch -u ann@one.test uid size.virtual mailbox Trash"
	result, err := retention(a, d, true).Run(context.Background())
	if err == nil || len(result.Failed) != 1 || !strings.HasPrefix(result.Failed[0], "ann@one.test: ") {
		t.Fatal(result.Failed, err)
	}
	all := strings.Join(d.asked, "\n")
	if strings.Contains(all, "expunge -u ann") || !strings.Contains(all, "expunge -u bob") {
		t.Fatal(all)
	}
}

func TestFoldersThatCouldTakeMoreThanSpamAndTrashAreRefused(t *testing.T) {
	for _, folder := range []string{"", "INBOX", "inbox", "*", "Ju%", "a/b"} {
		a, d := &api{mailboxes: []string{"ann@one.test"}}, folders()
		r := retention(a, d, true)
		r.Folders = []string{folder}
		if _, err := r.Run(context.Background()); err == nil || len(d.asked) != 0 {
			t.Error(folder, err)
		}
	}
	r := retention(&api{}, folders(), true)
	r.Folders = nil
	if _, err := r.Run(context.Background()); err == nil {
		t.Error("no folders were accepted")
	}
	r = retention(&api{}, folders(), true)
	r.Days = 0
	if _, err := r.Run(context.Background()); err == nil {
		t.Error("0 days were accepted")
	}
}
