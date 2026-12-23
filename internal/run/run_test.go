package run

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dymmer-code/dym-mailserver/internal/certs"
	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/maps"
)

type source struct {
	domains []string
	ids     map[string][]dymmer.Identity
	fail    map[string]error
	records map[string][]dymmer.Record
	noDNS   map[string]error
}

func (s *source) Records(_ context.Context, zone, _, _ string) ([]dymmer.Record, error) {
	return s.records[zone], s.noDNS[zone]
}

func (s *source) CreateTXT(_ context.Context, zone, _, value string, _ int) (string, error) {
	var record dymmer.Record
	record.Content.Value = value
	s.records[zone] = append(s.records[zone], record)
	return "id", nil
}

func (s *source) DeleteRecord(context.Context, string, string) error { return nil }

func (s *source) Domains(context.Context) ([]string, error) { return s.domains, s.fail[""] }

func (s *source) Identities(_ context.Context, d string) ([]dymmer.Identity, error) {
	return s.ids[d], s.fail[d]
}

type host struct {
	t        *testing.T
	source   *source
	config   Config
	commands []string
	failing  string
	issuer   certs.Issuer
}

func newHost(t *testing.T, variant string) *host {
	t.Helper()
	root := t.TempDir()
	config, err := Defaults(variant)
	if err != nil {
		t.Fatal(err)
	}
	config.UsersFile = filepath.Join(root, "dovecot", "users")
	config.MapsDir = filepath.Join(root, "postfix")
	config.StateDir = filepath.Join(root, "state")
	config.PauseFile = filepath.Join(root, "paused")
	config.DKIMDir = filepath.Join(root, "dkim")
	config.DKIMUID, config.DKIMGID = -1, -1
	for _, dir := range []string{filepath.Dir(config.UsersFile), config.MapsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &host{t: t, config: config, source: &source{
		domains: []string{"one.test"},
		ids:     map[string][]dymmer.Identity{"one.test": {{Username: "ann", Enabled: true, PasswordHash: "h1"}}},
		fail:    map[string]error{},
		records: map[string][]dymmer.Record{},
		noDNS:   map[string]error{},
	}}
}

func (h *host) run(dry bool) (Result, error) {
	syncer := Syncer{Config: h.config, Source: h.source, DryRun: dry, Issuer: h.issuer, Exec: func(name string, args ...string) error {
		command := strings.Join(append([]string{name}, args...), " ")
		h.commands = append(h.commands, command)
		if h.failing != "" && strings.Contains(command, h.failing) {
			return errors.New("it failed")
		}
		// postmap leaves the compiled file.
		if i := strings.Index(command, "hash:"); i >= 0 {
			compiled := filepath.Join(h.config.MapsDir, filepath.Base(command[i+5:])+".db")
			return os.WriteFile(compiled, nil, 0o644)
		}
		return nil
	}}
	return syncer.Run(context.Background())
}

func (h *host) read(path string) string {
	content, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	return string(content)
}

func (h *host) users() string { return h.read(h.config.UsersFile) }

func (h *host) mapFile(name string) string { return h.read(filepath.Join(h.config.MapsDir, name)) }

func TestDockerPublishesAndTouchesTheMarker(t *testing.T) {
	h := newHost(t, "docker")
	result, err := h.run(false)
	if err != nil || result.Domains != 1 || result.Users != 1 || len(result.Changed) != 5 {
		t.Fatalf("%+v %v", result, err)
	}
	if !strings.Contains(h.users(), "ann@one.test:h1::::/nonexistent::") || h.mapFile(maps.MailboxDomains) != "one.test\tOK\n" {
		t.Fatal("files not written")
	}
	marker := filepath.Join(h.config.MapsDir, ".generation")
	before, err := os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	result, err = h.run(false)
	after, _ := os.Stat(marker)
	if err != nil || len(result.Changed) != 0 || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("a run with nothing new changed something: %+v %v", result, err)
	}
}

func TestOneDomainThatFailsPublishesNothing(t *testing.T) {
	h := newHost(t, "docker")
	h.source.domains = []string{"one.test", "two.test"}
	h.source.fail["two.test"] = errors.New("down")
	if _, err := h.run(false); err == nil {
		t.Fatal("no error")
	}
	if h.users() != "" || h.mapFile(maps.MailboxDomains) != "" {
		t.Fatal("something was published")
	}
}

func TestNoDomainsAndMaintenanceLeaveEverything(t *testing.T) {
	h := newHost(t, "docker")
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	before := h.users()
	for _, change := range []func(){
		func() { h.source.domains = nil },
		func() { h.source.fail[""] = dymmer.ErrMaintenance },
	} {
		change()
		result, err := h.run(false)
		if err != nil || result.Skipped == "" || h.users() != before {
			t.Fatalf("%+v %v", result, err)
		}
	}
}

func TestAUsersFileWithUsersIsNeverEmptied(t *testing.T) {
	h := newHost(t, "docker")
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	before := h.users()
	h.source.ids["one.test"] = nil
	if _, err := h.run(false); err == nil || h.users() != before {
		t.Fatalf("emptied: %v", err)
	}
}

func TestANewServerWithNoIdentitiesPublishesItsDomains(t *testing.T) {
	h := newHost(t, "docker")
	h.source.ids["one.test"] = nil
	if _, err := h.run(false); err != nil || h.mapFile(maps.MailboxDomains) != "one.test\tOK\n" {
		t.Fatal(err)
	}
}

func TestKeepsThePermissionsOfWhatItReplaces(t *testing.T) {
	h := newHost(t, "docker")
	if err := os.WriteFile(h.config.UsersFile, []byte(maps.UsersHeader), 0o640); err != nil {
		t.Fatal(err)
	}
	os.Chmod(h.config.UsersFile, 0o640)
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(h.config.UsersFile)
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode())
	}
	info, _ = os.Stat(filepath.Join(h.config.MapsDir, maps.AliasMaps))
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("new file mode %v", info.Mode())
	}
}

func TestPauseAndDryRunWriteNothing(t *testing.T) {
	h := newHost(t, "jails")
	os.WriteFile(h.config.PauseFile, nil, 0o600)
	result, err := h.run(false)
	if err != nil || result.Skipped == "" || h.users() != "" {
		t.Fatalf("%+v %v", result, err)
	}
	os.Remove(h.config.PauseFile)
	result, err = h.run(true)
	if err != nil || len(result.Changed) != 5 || h.users() != "" || len(h.commands) != 0 {
		t.Fatalf("%+v %v %v", result, err, h.commands)
	}
	if _, err := ReadStatus(h.config.StateDir, "sync"); err == nil {
		t.Fatal("a dry run was recorded")
	}
}

func TestJailsCompilesAndReloads(t *testing.T) {
	h := newHost(t, "jails")
	h.config.After = [][]string{{"/usr/local/sbin/after.sh", "x"}}
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(h.commands, "\n")
	for _, want := range []string{
		"bastille cmd postfix postmap hash:/usr/local/etc/postfix/virtual_alias_maps",
		"bastille service postfix postfix reload",
		"/usr/local/sbin/after.sh x",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	h.commands = nil
	if _, err := h.run(false); err != nil || strings.Contains(strings.Join(h.commands, "\n"), "postfix") {
		t.Fatalf("with nothing new Postfix is left alone: %v %v", h.commands, err)
	}
}

func TestWhatFailedToApplyIsTriedAgain(t *testing.T) {
	h := newHost(t, "jails")
	h.failing = "reload"
	if _, err := h.run(false); err == nil {
		t.Fatal("no error")
	}
	status, err := ReadStatus(h.config.StateDir, "sync")
	if err != nil || status.OK || status.LastSuccess != "" {
		t.Fatalf("%+v %v", status, err)
	}
	h.failing, h.commands = "", nil
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(h.commands, "\n"), "postfix reload") {
		t.Fatalf("not retried: %v", h.commands)
	}
	status, err = ReadStatus(h.config.StateDir, "sync")
	if err != nil || !status.OK || status.LastSuccess == "" {
		t.Fatalf("%+v %v", status, err)
	}
}

func TestOnlyOneRunsAtATime(t *testing.T) {
	h := newHost(t, "docker")
	unlock, ok, err := lock(h.config.StateDir, syncLock)
	if err != nil || !ok {
		t.Fatal(err)
	}
	defer unlock()
	result, err := h.run(false)
	if err != nil || result.Skipped == "" || h.users() != "" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mailserver.yaml")
	os.WriteFile(path, []byte("variant: jails\nusers_file: /x/users\nafter: [[/bin/true]]\n"), 0o600)
	config, err := Load(path, "")
	if err != nil || config.UsersFile != "/x/users" || config.Jail != "postfix" || len(config.After) != 1 {
		t.Fatalf("%+v %v", config, err)
	}
	os.WriteFile(path, []byte("variant: jails\nuser_file: /x\n"), 0o600)
	if _, err := Load(path, ""); err == nil {
		t.Fatal("a misspelled key was accepted")
	}
	if config, err = Load(filepath.Join(t.TempDir(), "none"), "docker"); err != nil || config.MapsDir != "/var/lib/docker/volumes/dymmer-mail_postfix-dynamic/_data" {
		t.Fatalf("%+v %v", config, err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none"), ""); err == nil {
		t.Fatal("no variant was accepted")
	}
}

func TestEveryDomainGetsItsKeyAndRecord(t *testing.T) {
	h := newHost(t, "docker")
	result, err := h.run(false)
	if err != nil || len(result.DKIM) != 1 || !strings.HasPrefix(result.DKIM[0], "one.test: ") {
		t.Fatalf("%+v %v", result, err)
	}
	if h.read(filepath.Join(h.config.DKIMDir, "one.test.mail.key")) == "" || len(h.source.records["one.test"]) != 1 {
		t.Fatal("no key or no record")
	}
	if result, err = h.run(false); err != nil || len(result.DKIM) != 0 {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestAKeyThatFailsDoesNotStopTheRest(t *testing.T) {
	h := newHost(t, "docker")
	h.source.domains = []string{"one.test", "two.test"}
	h.source.noDNS["one.test"] = errors.New("down")
	_, err := h.run(false)
	if err == nil || !strings.Contains(err.Error(), "one.test") {
		t.Fatal(err)
	}
	if h.users() == "" || len(h.source.records["two.test"]) != 1 {
		t.Fatal("the other work was not done")
	}
	status, _ := ReadStatus(h.config.StateDir, "sync")
	if status.OK || status.LastSuccess != "" {
		t.Fatalf("%+v", status)
	}
}

func TestMaintenanceWhileReadingRecordsStopsEverything(t *testing.T) {
	h := newHost(t, "docker")
	h.source.noDNS["one.test"] = dymmer.ErrMaintenance
	result, err := h.run(false)
	if err != nil || result.Skipped == "" || h.users() != "" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestJailsGivesTheKeyToTheSigner(t *testing.T) {
	h := newHost(t, "jails")
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	want := "bastille cmd rspamd chown rspamd:rspamd /var/lib/rspamd/dkim/one.test.mail.key"
	if !strings.Contains(strings.Join(h.commands, "\n"), want) {
		t.Fatal(h.commands)
	}
}

func TestImportOnlyForADomainOfThisServer(t *testing.T) {
	h := newHost(t, "docker")
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(h.config.DKIMDir, "one.test.mail.key")
	original := filepath.Join(t.TempDir(), "original")
	os.WriteFile(original, []byte(h.read(key)), 0o600)
	os.Rename(key, key+".away")

	syncer := Syncer{Config: h.config, Source: h.source}
	if err := syncer.ImportKey(context.Background(), "other.test", original); err == nil {
		t.Fatal("a domain that is not of this server was accepted")
	}
	if err := syncer.ImportKey(context.Background(), "one.test", original); err != nil {
		t.Fatal(err)
	}
	if h.read(key) != h.read(original) {
		t.Fatal("not installed")
	}
}

func TestTheServerHasItsOwnMailboxForTheDrafts(t *testing.T) {
	h := newHost(t, "docker")
	h.config.Drafts = &Drafts{Mailbox: maps.Collector}
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	// No password hash can match "!": nobody signs in as it.
	if !strings.Contains(h.users(), "\ndrafts@collector.internal:!::::/mail/collector.internal/drafts::\n") {
		t.Fatalf("users: %q", h.users())
	}
	if h.mapFile(maps.MailboxDomains) != "one.test\tOK\ncollector.internal\tOK\n" ||
		!strings.Contains(h.mapFile(maps.MailboxMaps), "drafts@collector.internal\tOK\n") {
		t.Fatalf("maps: %q %q", h.mapFile(maps.MailboxDomains), h.mapFile(maps.MailboxMaps))
	}

	// The collector alone does not stop, nor allow, the emptying of the real users.
	before := h.users()
	h.source.ids["one.test"] = nil
	if _, err := h.run(false); err == nil || h.users() != before {
		t.Fatalf("emptied: %v", err)
	}
}

func TestAServerWithOnlyTheCollectorCanBeSyncedAgain(t *testing.T) {
	h := newHost(t, "docker")
	h.config.Drafts = &Drafts{Mailbox: maps.Collector}
	h.source.ids["one.test"] = nil
	for range 2 {
		if _, err := h.run(false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAMailboxOfDymmerForTheDraftsAddsNothing(t *testing.T) {
	h := newHost(t, "docker")
	h.config.Drafts = &Drafts{Mailbox: "drafts@one.test"}
	if _, err := h.run(false); err != nil || strings.Contains(h.users(), "collector.internal") {
		t.Fatal(err)
	}
}

func TestTheDraftsNeedNoMailbox(t *testing.T) {
	config, err := Defaults("docker")
	if err != nil {
		t.Fatal(err)
	}
	d := &Drafts{}
	if err := d.complete(config); err != nil || d.Mailbox != maps.Collector {
		t.Fatalf("%q %v", d.Mailbox, err)
	}
	if (&Drafts{Mailbox: "nobody"}).complete(config) == nil {
		t.Fatal("a mailbox that is not an address")
	}
}
