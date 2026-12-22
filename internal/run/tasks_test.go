package run

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

type boxes struct {
	confirmed int
	events    []dymmer.NewsletterEvent
	notices   []byte
	noticeErr error
}

func (*boxes) DraftAddresses(context.Context) ([]dymmer.DraftAddress, error) {
	return []dymmer.DraftAddress{}, nil
}

func (*boxes) DepositDraft(context.Context, dymmer.Draft) (string, error) { return "created", nil }

func (b *boxes) Communications(context.Context) ([]byte, error) { return b.notices, b.noticeErr }

func (*boxes) Mailboxes(context.Context) ([]string, error) { return []string{"ann@one.test"}, nil }

func (*boxes) ReportUsage(context.Context, time.Time, []dymmer.Usage) error { return nil }

func (*boxes) Storages(context.Context) (time.Time, []dymmer.Storage, error) {
	now := time.Now()
	return now, []dymmer.Storage{{ID: "x", Domain: "one.test", Key: "old", PurgeAfter: now.Add(-time.Hour)}}, nil
}

func (b *boxes) DepositNewsletterEvents(_ context.Context, events []dymmer.NewsletterEvent) error {
	b.events = append(b.events, events...)
	return nil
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

func TestNewslettersNeedTheirSectionAndHaveDefaults(t *testing.T) {
	task, _, _ := tasks(t, "")
	if _, err := task.Newsletters(context.Background()); err == nil {
		t.Fatal("no section was accepted")
	}
	task, _, _ = tasks(t, "newsletters: {}\n")
	section := task.Config.Newsletters
	if section.Max != 200 || section.SinceDays != 14 || strings.Join(section.CDR, " ") != "/usr/local/sbin/mail-cdr" || section.Mailbox != "" {
		t.Fatalf("%+v", section)
	}
	file := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(file, []byte("variant: jails\nnewsletters: {mailbox: nobody}\n"), 0o600)
	if _, err := Load(file, ""); err == nil {
		t.Fatal("a mailbox without @ was accepted")
	}
}

func TestNewslettersReadTheRecordThroughItsProgramAndDeposit(t *testing.T) {
	task, api, commands := tasks(t, "newsletters: {cdr: [/opt/cdr, --db, x]}\n")
	task.Output = func(name string, args ...string) ([]byte, error) {
		*commands = append(*commands, name+" "+strings.Join(args, " "))
		switch args[len(args)-1] {
		case "status":
			return []byte(`{"last_seq":1}`), nil
		}
		if len(args) > 4 && args[4] == "0" {
			return []byte(`[{"seq":1,"sender":"bounce+0123456789abcdef0123456789abcdef@shop.test","recipient":"ann@example.com","original_recipient":null,"outcome":"failed","dsn":"5.1.1","response":"no","queue_id":"Q","happened_at":"2026-12-11T10:00:00Z"}]`), nil
		}
		return []byte("[]"), nil
	}
	message, err := task.Newsletters(context.Background())
	if err != nil || !strings.Contains(message, "1 attempts") || len(api.events) != 1 {
		t.Fatal(message, err, api.events)
	}
	if (*commands)[0] != "/opt/cdr --db x status" || (*commands)[1] != "/opt/cdr --db x export --after 0 --limit 1000" {
		t.Fatal(*commands)
	}
	status, err := ReadStatus(task.Config.StateDir, "newsletters")
	if err != nil || !status.OK || status.LastSuccess == "" {
		t.Fatal(status, err)
	}
}

func TestOnlyACompleteRunLeavesTheMarkerThatTheMonitorReads(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "usage.last-success")
	record(dir, "usage", "ok", nil, false)
	record(dir, "usage", "failed", errors.New("x"), true)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a run that was not complete or failed left the marker")
	}
	record(dir, "usage", "ok", nil, true)
	old := time.Now().Add(-time.Hour)
	os.Chtimes(marker, old, old)
	record(dir, "usage", "failed", errors.New("x"), true)
	if info, err := os.Stat(marker); err != nil || info.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("a failure moved the marker", err)
	}
	record(dir, "usage", "ok", nil, true)
	if info, _ := os.Stat(marker); time.Since(info.ModTime()) > time.Minute {
		t.Fatal("a complete run did not move the marker")
	}
}

func communicationsTask(t *testing.T, extra string) (Tasks, *boxes, string, *[]string) {
	t.Helper()
	task, api, _ := tasks(t, "")
	dir := t.TempDir()
	file := filepath.Join(dir, "notices.json")
	yaml := "communications:\n  file: " + file + "\n  check: [checker, --check-notices, \"{file}\"]\n" + extra
	config, err := Load(writeConfig(t, task.Config, yaml), "")
	if err != nil {
		t.Fatal(err)
	}
	task.Config = config
	api.notices = []byte(`{"status":"ok","templates":{"bounce":"hello"}}` + "\n")
	var checked []string
	task.Output = func(name string, args ...string) ([]byte, error) {
		checked = append(checked, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	return task, api, file, &checked
}

// writeConfig writes the configuration of the host of the test with more sections and gives its path.
func writeConfig(t *testing.T, config Config, more string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.yaml")
	content := "variant: jails\nusers_file: " + config.UsersFile + "\nmail_root: " + config.MailRoot + "\nstate_dir: " + config.StateDir +
		"\npause_file: " + config.PauseFile + "\n" + more
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestTheTemplatesAreCheckedBeforeTheyReplaceTheOnesInUse(t *testing.T) {
	task, api, file, checked := communicationsTask(t, "")
	if _, err := task.Communications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); string(got) != string(api.notices) {
		t.Fatalf("the templates were not installed as they came: %q", got)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o644 {
		t.Fatal("the services that read them are other users:", info.Mode())
	}
	if len(*checked) != 1 || !strings.HasPrefix((*checked)[0], "checker --check-notices "+filepath.Dir(file)) {
		t.Fatal("they were not checked first:", *checked)
	}
	entries, _ := os.ReadDir(filepath.Dir(file))
	if len(entries) != 1 {
		t.Fatal("a temporary file was left:", entries)
	}
	status, err := ReadStatus(task.Config.StateDir, "communications")
	if err != nil || status.LastSuccess == "" {
		t.Fatal(status, err)
	}
}

func TestTemplatesThatAreNotValidKeepTheOnesInUse(t *testing.T) {
	task, _, file, _ := communicationsTask(t, "")
	os.WriteFile(file, []byte("old"), 0o644)
	task.Output = func(string, ...string) ([]byte, error) { return nil, errors.New("exit status 1: bad template") }
	if _, err := task.Communications(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if got, _ := os.ReadFile(file); string(got) != "old" {
		t.Fatalf("the templates in use were replaced: %q", got)
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Fatal("a temporary file was left:", entries)
	}
	if status, _ := ReadStatus(task.Config.StateDir, "communications"); status.LastSuccess != "" {
		t.Fatal("a failed run counted as complete")
	}
}

func TestAnAnswerThatIsNotOkOrADownDymmerChangesNothing(t *testing.T) {
	for name, set := range map[string]func(*boxes){
		"not ok":      func(b *boxes) { b.notices = []byte(`{"status":"error"}`) },
		"not json":    func(b *boxes) { b.notices = []byte("<html>") },
		"unreachable": func(b *boxes) { b.noticeErr = errors.New("Dymmer could not be reached") },
	} {
		task, api, file, checked := communicationsTask(t, "")
		os.WriteFile(file, []byte("old"), 0o644)
		set(api)
		if _, err := task.Communications(context.Background()); err == nil {
			t.Fatal(name, "no error")
		}
		if got, _ := os.ReadFile(file); string(got) != "old" || len(*checked) != 0 {
			t.Fatal(name, "something changed:", string(got), *checked)
		}
	}
}

func TestMaintenanceAndPauseLeaveTheTemplatesAlone(t *testing.T) {
	task, api, file, _ := communicationsTask(t, "")
	os.WriteFile(file, []byte("old"), 0o644)
	api.noticeErr = dymmer.ErrMaintenance
	if message, err := task.Communications(context.Background()); err != nil || !strings.Contains(message, "maintenance") {
		t.Fatal(message, err)
	}
	api.noticeErr = nil
	os.WriteFile(task.Config.PauseFile, nil, 0o600)
	if message, err := task.Communications(context.Background()); err != nil || !strings.Contains(message, "paused") {
		t.Fatal(message, err)
	}
	if got, _ := os.ReadFile(file); string(got) != "old" {
		t.Fatal("the templates changed:", string(got))
	}
}

func TestAnUnchangedAnswerDoesNotTouchTheFileNorCheckItAgain(t *testing.T) {
	task, api, file, checked := communicationsTask(t, "")
	os.WriteFile(file, api.notices, 0o644)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(file, past, past)
	if _, err := task.Communications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(file); info.ModTime().After(past.Add(time.Minute)) || len(*checked) != 0 {
		t.Fatal("an unchanged file was rewritten or checked:", *checked)
	}
	if status, _ := ReadStatus(task.Config.StateDir, "communications"); status.LastSuccess == "" {
		t.Fatal("a run with nothing to do is a complete one")
	}
}

func TestTheCheckSeesTheFileWhereItsOwnJailDoes(t *testing.T) {
	task, _, _, checked := communicationsTask(t, "  inside_dir: /usr/local/etc/postfix\n")
	if _, err := task.Communications(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*checked) != 1 || !strings.HasPrefix((*checked)[0], "checker --check-notices /usr/local/etc/postfix/.notices.json.") {
		t.Fatal(*checked)
	}
}

func learningTask(t *testing.T, answer string, pipeErr error) (Tasks, string, *[]string) {
	t.Helper()
	task, _, _ := tasks(t, "")
	queue := t.TempDir()
	config, err := Load(writeConfig(t, task.Config, "learning:\n  queue: "+queue+"\n  owner: "+strconv.Itoa(os.Getuid())+
		"\n  command: [feed, -j, \"learn_{kind}\"]\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	task.Config = config
	var piped []string
	task.Pipe = func(input []byte, name string, args ...string) ([]byte, error) {
		piped = append(piped, name+" "+strings.Join(args, " ")+" <"+string(input))
		return []byte(answer), pipeErr
	}
	return task, queue, &piped
}

func TestTheCorrectionsOfTheUsersAreGivenToTheFilter(t *testing.T) {
	task, queue, piped := learningTask(t, `{"success":true}`, nil)
	os.WriteFile(filepath.Join(queue, "spam.aaaaaaaaaa"), []byte("a message"), 0o600)
	message, err := task.Learning(context.Background())
	if err != nil || !strings.Contains(message, "1 ") {
		t.Fatal(message, err)
	}
	if len(*piped) != 1 || (*piped)[0] != "feed -j learn_spam <a message" {
		t.Fatal(*piped)
	}
	if entries, _ := os.ReadDir(queue); len(entries) != 0 {
		t.Fatal("it was not removed:", entries)
	}
	if status, _ := ReadStatus(task.Config.StateDir, "learning"); status.LastSuccess == "" {
		t.Fatal("not recorded as complete")
	}
}

func TestAFilterThatCannotLearnKeepsTheQueueAndTheRunFails(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		err    error
	}{"down": {"", errors.New("exit status 1")}, "refused": {`{"success":false,"error":"backend down"}`, nil}} {
		task, queue, _ := learningTask(t, c.answer, c.err)
		os.WriteFile(filepath.Join(queue, "ham.aaaaaaaaaa"), []byte("m"), 0o600)
		if _, err := task.Learning(context.Background()); err == nil {
			t.Fatal(name, "no error")
		}
		if entries, _ := os.ReadDir(queue); len(entries) != 1 {
			t.Fatal(name, "the queue was not kept")
		}
		if status, _ := ReadStatus(task.Config.StateDir, "learning"); status.LastSuccess != "" {
			t.Fatal(name, "a failure counted as complete")
		}
	}
}

func TestLearningNeedsItsOwnerAndTheKindInTheCommand(t *testing.T) {
	task, _, _ := tasks(t, "")
	for _, section := range []string{
		"learning: {queue: /q, command: [feed, \"{kind}\"]}\n",
		"learning: {queue: /q, owner: 68, command: [feed]}\n",
		"learning: {owner: 68, command: [feed, \"{kind}\"]}\n",
	} {
		if _, err := Load(writeConfig(t, task.Config, section), ""); err == nil {
			t.Fatal("accepted:", section)
		}
	}
}

func TestTheRecordOfDeliveriesIsKeptByTheDaemon(t *testing.T) {
	task, _, _ := tasks(t, "")
	dir := t.TempDir()
	log := filepath.Join(dir, "maillog")
	os.WriteFile(log, []byte("Oct  3 04:00:00 postfix postfix/qmgr[1]: AB1: from=<s@x.test>, size=1, nrcpt=1 (queue active)\n"), 0o600)
	config, err := Load(writeConfig(t, task.Config, "cdr:\n  db: "+filepath.Join(dir, "cdr.sqlite")+"\n  log: "+log+"\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	task.Config = config
	message, err := task.CDR(context.Background())
	if err != nil || !strings.Contains(message, "1 lines") {
		t.Fatal(message, err)
	}
	if status, _ := ReadStatus(task.Config.StateDir, "cdr"); status.LastSuccess == "" {
		t.Fatal("not recorded as complete")
	}
	if message, err := task.CDR(context.Background()); err != nil || !strings.Contains(message, "0 lines") {
		t.Fatal(message, err)
	}
	// no log: the collection fails, it is not a success
	os.Remove(log)
	if _, err := task.CDR(context.Background()); err == nil {
		t.Fatal("a missing log is not a success")
	}
}
