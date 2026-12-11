package run

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

type boxes struct{ confirmed int }

func (*boxes) Mailboxes(context.Context) ([]string, error) { return []string{"ann@one.test"}, nil }

func (*boxes) ReportUsage(context.Context, time.Time, []dymmer.Usage) error { return nil }

func (*boxes) Storages(context.Context) (time.Time, []dymmer.Storage, error) {
	now := time.Now()
	return now, []dymmer.Storage{{ID: "x", Domain: "one.test", Key: "old", PurgeAfter: now.Add(-time.Hour)}}, nil
}

func (b *boxes) Purged(context.Context, []string) error { b.confirmed++; return nil }

func tasks(t *testing.T, yaml string) (Tasks, *boxes, *[]string) {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "mail", "one.test", "old", "storage"), 0o755)
	os.WriteFile(filepath.Join(root, "mail", "one.test", "old", "storage", "dovecot.map.index"), nil, 0o600)
	os.WriteFile(filepath.Join(root, "users"), nil, 0o600)
	file := filepath.Join(root, "c.yaml")
	os.WriteFile(file, []byte("variant: jails\nusers_file: "+root+"/users\nmail_root: "+root+"/mail\nstate_dir: "+root+
		"/state\npause_file: "+root+"/paused\n"+yaml), 0o600)
	config, err := Load(file, "")
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	b := &boxes{}
	return Tasks{Config: config, API: b, Log: func(string) {}, Output: func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		commands = append(commands, line)
		switch {
		case strings.Contains(line, "user -f home"):
			return []byte("/mail/one.test/old"), nil
		case strings.Contains(line, "mailbox status"):
			return []byte(`[{"mailbox":"INBOX","messages":"0","vsize":"0"}]`), nil
		}
		return nil, nil
	}}, b, &commands
}

func TestPurgeOnlySimulatesUntilTheConfigurationSaysSo(t *testing.T) {
	for yaml, deletes := range map[string]bool{"": false, "purge: {apply: false}\n": false, "purge: {apply: true}\n": true} {
		task, api, _ := tasks(t, yaml)
		dir := filepath.Join(task.Config.MailRoot, "one.test", "old")
		if _, err := task.PurgeStorages(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(dir)
		if (err != nil) != deletes || (api.confirmed == 1) != deletes {
			t.Fatal(yaml, err, api.confirmed)
		}
		status, err := ReadStatus(task.Config.StateDir, "purge-storages")
		if err != nil || (status.LastSuccess != "") != deletes {
			t.Fatal("a simulation is not a success", yaml, status, err)
		}
	}
}

func TestADryRunDeletesNothingEvenWhenItWouldApply(t *testing.T) {
	task, api, _ := tasks(t, "purge: {apply: true}\n")
	task.DryRun = true
	if _, err := task.PurgeStorages(context.Background()); err != nil || api.confirmed != 0 {
		t.Fatal(err, api.confirmed)
	}
	if _, err := ReadStatus(task.Config.StateDir, "purge-storages"); err == nil {
		t.Fatal("a dry run was recorded")
	}
}

func TestUsageRunsDoveadmInTheJail(t *testing.T) {
	task, _, commands := tasks(t, "")
	message, err := task.Usage(context.Background())
	if err != nil || !strings.Contains(message, "1 mailboxes") {
		t.Fatal(message, err)
	}
	if !strings.HasPrefix((*commands)[0], "/usr/sbin/jexec dovecot doveadm user -f home ann@one.test") {
		t.Fatal(*commands)
	}
	status, err := ReadStatus(task.Config.StateDir, "usage")
	if err != nil || !status.OK || status.LastSuccess == "" {
		t.Fatal(status, err)
	}
}

func TestRetentionNeedsItsSectionAndDefaultsTo60Days(t *testing.T) {
	task, _, _ := tasks(t, "")
	if _, err := task.Retention(context.Background()); err == nil {
		t.Fatal("no folders were accepted")
	}
	task, _, _ = tasks(t, "retention: {folders: [Junk, Trash]}\n")
	if task.Config.Retention.Days != 60 || task.Config.Retention.Apply {
		t.Fatalf("%+v", task.Config.Retention)
	}
	if message, err := task.Retention(context.Background()); err != nil || !strings.Contains(message, "would expire") {
		t.Fatal(message, err)
	}
}

func TestPausedOrWithoutDoveadmNothingIsDone(t *testing.T) {
	task, api, commands := tasks(t, "purge: {apply: true}\n")
	os.WriteFile(task.Config.PauseFile, nil, 0o600)
	message, err := task.PurgeStorages(context.Background())
	if err != nil || !strings.Contains(message, "paused") || api.confirmed != 0 || len(*commands) != 0 {
		t.Fatal(message, err)
	}
	docker, err := Defaults("docker")
	if err != nil {
		t.Fatal(err)
	}
	docker.StateDir, docker.PauseFile = t.TempDir(), "/nonexistent"
	task.Config = docker
	if _, err := task.Usage(context.Background()); err == nil || !strings.Contains(err.Error(), "doveadm") {
		t.Fatal(err)
	}
}

func (*boxes) DepositDMARC(_ context.Context, reports []dymmer.Report) ([]dymmer.DepositResult, error) {
	return make([]dymmer.DepositResult, len(reports)), nil
}

func TestDMARCNeedsItsSectionAndHasDefaults(t *testing.T) {
	task, _, _ := tasks(t, "")
	if _, err := task.DMARC(context.Background()); err == nil {
		t.Fatal("it ran without a mailbox")
	}
	task, _, commands := tasks(t, "dmarc: {mailbox: reports@x.test, reporters: {Reports@Other.test: [other.test], dmarcreport@microsoft.com: []}}\n")
	section := task.Config.DMARC
	if section.Max != 100 || section.SinceDays != 14 {
		t.Fatalf("%+v", section)
	}
	// the ones that come with it are kept, the given ones are added and an empty list takes one out
	if len(section.Reporters) != 2 || section.Reporters["reports@other.test"][0] != "other.test" || section.Reporters["noreply-dmarc-support@google.com"] == nil {
		t.Fatalf("%+v", section.Reporters)
	}
	message, err := task.DMARC(context.Background())
	if err != nil || message != "0 messages read, 0 reports deposited (0 verified)" {
		t.Fatal(message, err)
	}
	if !strings.HasPrefix((*commands)[0], "/usr/sbin/jexec dovecot doveadm search -u reports@x.test mailbox INBOX SINCE ") {
		t.Fatal(*commands)
	}
	if status, err := ReadStatus(task.Config.StateDir, "dmarc"); err != nil || status.LastSuccess == "" {
		t.Fatal(status, err)
	}
	task.DryRun = true
	if message, err := task.DMARC(context.Background()); err != nil || !strings.HasPrefix(message, "dry run:") {
		t.Fatal(message, err)
	}
}

func TestDMARCWithoutAMailboxIsRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(file, []byte("variant: jails\ndmarc: {}\n"), 0o600)
	if _, err := Load(file, ""); err == nil {
		t.Fatal("no mailbox was accepted")
	}
}
