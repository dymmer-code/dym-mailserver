package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/cdr"
	"github.com/dymmer-code/dym-mailserver/internal/dmarc"
	"github.com/dymmer-code/dym-mailserver/internal/drafts"
	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/learning"
	"github.com/dymmer-code/dym-mailserver/internal/mailbox"
	"github.com/dymmer-code/dym-mailserver/internal/maps"
	"github.com/dymmer-code/dym-mailserver/internal/newsletters"
)

// Retention is what expires: only with Apply.
type Retention struct {
	Apply bool `yaml:"apply"`
	Days  int  `yaml:"days"`
	// Folders are the exact names of the Spam and Trash folders.
	Folders         []string `yaml:"folders"`
	SnapshotDataset string   `yaml:"snapshot_dataset"`
}

// Purge is how the mail of the mailboxes that are gone is deleted: only with Apply.
type Purge struct {
	Apply           bool   `yaml:"apply"`
	Max             int    `yaml:"max"`
	SnapshotDataset string `yaml:"snapshot_dataset"`
}

// DMARC is the mailbox of the aggregate reports and whom to believe.
type DMARC struct {
	Mailbox string `yaml:"mailbox"`
	// Reporters adds senders to the ones that come with the plugin: the address, and the domains that may sign for it.
	// An empty list takes one out.
	Reporters map[string][]string `yaml:"reporters"`
	Max       int                 `yaml:"max"`
	SinceDays int                 `yaml:"since_days"`
}

func (d *DMARC) complete() error {
	if !strings.Contains(d.Mailbox, "@") {
		return errors.New("the dmarc section needs the mailbox that collects the reports")
	}
	if d.Max <= 0 {
		d.Max = 100
	}
	if d.SinceDays <= 0 {
		d.SinceDays = 14
	}
	reporters := dmarc.DefaultReporters()
	for address, domains := range d.Reporters {
		address = strings.ToLower(address)
		if len(domains) == 0 {
			delete(reporters, address)
			continue
		}
		reporters[address] = domains
	}
	d.Reporters = reporters
	return nil
}

// Newsletters is how to tell Dymmer what happened to its newsletters.
type Newsletters struct {
	// Mailbox receives the bounces that come back later to `bounce+<token>@domain`; empty: none are read.
	Mailbox string `yaml:"mailbox"`
	// CDR is the program that gives the SMTP record: it answers `export --after N --limit M` and `status`.
	CDR       []string `yaml:"cdr"`
	Max       int      `yaml:"max"`
	SinceDays int      `yaml:"since_days"`
}

// Drafts is the server that takes campaigns written as emails.
type Drafts struct {
	// Mailbox receives what Rspamd accepted.
	Mailbox string `yaml:"mailbox"`
	// RspamdDir is the configuration of Rspamd, as the host sees it.
	RspamdDir string `yaml:"rspamd_dir"`
}

func (d *Drafts) complete(config Config) error {
	if d.Mailbox == "" {
		d.Mailbox = maps.Collector
	}
	if !strings.Contains(d.Mailbox, "@") {
		return errors.New("the mailbox of the drafts has to be an address")
	}
	if d.RspamdDir == "" {
		// The container of Rspamd reads the maps of Postfix: the rule goes beside them.
		if config.Variant == "docker" {
			d.RspamdDir = config.MapsDir
		} else {
			d.RspamdDir = jails + "/" + config.RspamdJail + "/root/usr/local/etc/rspamd"
		}
	}
	return nil
}

func (n *Newsletters) complete() error {
	if n.Mailbox != "" && !strings.Contains(n.Mailbox, "@") {
		return errors.New("the mailbox of the newsletters has to be an address")
	}
	if len(n.CDR) == 0 {
		n.CDR = []string{"/usr/local/sbin/mail-cdr"}
	}
	if n.Max <= 0 {
		n.Max = 200
	}
	if n.SinceDays <= 0 {
		n.SinceDays = 14
	}
	return nil
}

// Communications is where the templates of the notices that Postfix sends are kept, and how they are checked.
type Communications struct {
	// File is the one that is replaced, as a whole, once the new templates were accepted by Check.
	File string `yaml:"file"`
	// Check is a command that exits with an error if the file it is given is not valid; `{file}` is where the
	// file goes, with the name that this command sees (see InsideDir).
	Check []string `yaml:"check"`
	// InsideDir is where the directory of File is for Check, when it runs in another place (a jail).
	InsideDir string `yaml:"inside_dir"`
}

func (c *Communications) complete() error {
	if c.File == "" || !filepath.IsAbs(c.File) {
		return errors.New("the communications section needs the file of the templates, with its whole path")
	}
	if len(c.Check) == 0 || !slices.Contains(c.Check, "{file}") {
		return errors.New("the communications section needs the command that checks them, with {file} in it")
	}
	return nil
}

// Learning is where the corrections of the users wait, and how to give them to the spam filter.
type Learning struct {
	// Queue is the directory of the corrections.
	Queue string `yaml:"queue"`
	// Owner is the only user whose files are believed there. It has to be given: root would be a poor default.
	Owner *int `yaml:"owner"`
	// Command feeds the filter a message that it is given on its standard input; `{kind}` is spam or ham.
	Command []string `yaml:"command"`
}

func (l *Learning) complete() error {
	if l.Queue == "" || !filepath.IsAbs(l.Queue) {
		return errors.New("the learning section needs the directory of the corrections, with its whole path")
	}
	if l.Owner == nil {
		return errors.New("the learning section needs the owner: the user whose files in the queue are believed")
	}
	if len(l.Command) == 0 || !slices.ContainsFunc(l.Command, func(a string) bool { return strings.Contains(a, "{kind}") }) {
		return errors.New("the learning section needs the command that feeds the filter, with {kind} in it")
	}
	return nil
}

// CDR is the record of what the server sent, which the newsletters read.
type CDR struct {
	// DB and Log are the places of the record and of the log of Postfix; the defaults are the ones of the jails.
	DB  string `yaml:"db"`
	Log string `yaml:"log"`
	// Journal reads the journal of this container instead of the log.
	Journal string `yaml:"journal"`
	// Days is how long it is kept, 90 by default.
	Days int `yaml:"retention_days"`
}

// Names are the runs whose status is kept.
var Names = []string{syncName, "usage", "retention", "purge-storages", "dmarc", "newsletters", "drafts", "communications", "learning", "cdr"}

// Statuses are Names and the parts of a run that keep a status of their own.
var Statuses = append(slices.Clone(Names), certificatesName)

// MailboxAPI is what these runs need of Dymmer.
type MailboxAPI interface {
	mailbox.UsageAPI
	mailbox.StorageAPI
	dmarc.API
	newsletters.API
	drafts.API
	// Communications gives the templates of the notices as Dymmer sent them.
	Communications(context.Context) ([]byte, error)
}

// Tasks are the runs on the mailboxes, each one with its own lock and status: they have their own pace.
type Tasks struct {
	Config Config
	API    MailboxAPI
	DryRun bool
	Output mailbox.Command
	// Pipe runs a command with this on its standard input, and gives what it printed.
	Pipe func(input []byte, program string, args ...string) ([]byte, error)
	Log  func(string)
}

// Usage measures the mailboxes and reports it.
func (t Tasks) Usage(ctx context.Context) (string, error) {
	return t.do(ctx, "usage", func(ctx context.Context) (string, bool, error) {
		doveadm, err := t.doveadm()
		if err != nil {
			return "", false, err
		}
		count, bytes, err := mailbox.Usage{API: t.API, Doveadm: doveadm, MailRoot: t.Config.MailRoot, DryRun: t.DryRun}.Run(ctx)
		return fmt.Sprintf("%d mailboxes, %d bytes", count, bytes), true, err
	})
}

// Retention expires what is old in the configured folders, or says what it would.
func (t Tasks) Retention(ctx context.Context) (string, error) {
	return t.do(ctx, "retention", func(ctx context.Context) (string, bool, error) {
		section := t.Config.Retention
		if section == nil {
			return "", false, errors.New("retention needs the retention section of the configuration, with its folders")
		}
		doveadm, err := t.doveadm()
		if err != nil {
			return "", false, err
		}
		apply := section.Apply && !t.DryRun
		result, err := mailbox.Retention{API: t.API, Doveadm: doveadm, Folders: section.Folders, Days: section.Days,
			Apply:    apply,
			Snapshot: mailbox.Snapshot(t.Output, section.SnapshotDataset, "mail-retention-", 7, time.Now),
		}.Run(ctx)
		for _, left := range result.Failed {
			t.Log("mailbox left alone: " + left)
		}
		verb := "would expire"
		if apply {
			verb = "expired"
		}
		return fmt.Sprintf("%s %d messages (%d bytes) of %d mailboxes", verb, result.Messages, result.Bytes, result.Mailboxes), apply, err
	})
}

// PurgeStorages deletes the mail of the mailboxes that are gone, or says what it would.
func (t Tasks) PurgeStorages(ctx context.Context) (string, error) {
	return t.do(ctx, "purge-storages", func(ctx context.Context) (string, bool, error) {
		section := t.Config.Purge
		if section == nil {
			section = &Purge{Max: 3}
		}
		apply := section.Apply && !t.DryRun
		count, err := mailbox.Purge{API: t.API, MailRoot: t.Config.MailRoot, UsersFile: t.Config.UsersFile,
			Max: section.Max, Apply: apply, Log: t.Log,
			Snapshot: mailbox.Snapshot(t.Output, section.SnapshotDataset, "mail-storage-purge-", 10, time.Now),
		}.Run(ctx)
		if !apply {
			return "simulation: nothing is deleted", false, err
		}
		return fmt.Sprintf("%d storages deleted", count), true, err
	})
}

// DMARC deposits the new aggregate reports of the mailbox, or says which ones it would.
func (t Tasks) DMARC(ctx context.Context) (string, error) {
	return t.do(ctx, "dmarc", func(ctx context.Context) (string, bool, error) {
		section := t.Config.DMARC
		if section == nil {
			return "", false, errors.New("dmarc needs the dmarc section of the configuration, with its mailbox")
		}
		doveadm, err := t.doveadm()
		if err != nil {
			return "", false, err
		}
		result, err := dmarc.Depositor{API: t.API, Doveadm: doveadm, Mailbox: section.Mailbox, Reporters: section.Reporters,
			Max: section.Max, SinceDays: section.SinceDays, StateFile: filepath.Join(t.Config.StateDir, "dmarc-reports.json"),
			DryRun: t.DryRun, Log: t.Log, Signers: dmarc.Signers(nil), Now: time.Now,
		}.Run(ctx)
		if t.DryRun {
			return fmt.Sprintf("dry run: %d messages, %d reports to deposit, %d verified", result.Messages, result.Reports, result.Verified), false, err
		}
		return fmt.Sprintf("%d messages read, %d reports deposited (%d verified)", result.Messages, result.Reports, result.Verified), true, err
	})
}

// Newsletters deposits what happened to the messages of the newsletters, or says how many it would.
func (t Tasks) Newsletters(ctx context.Context) (string, error) {
	return t.do(ctx, "newsletters", func(ctx context.Context) (string, bool, error) {
		section := t.Config.Newsletters
		if section == nil {
			return "", false, errors.New("newsletters needs the newsletters section of the configuration")
		}
		var doveadm mailbox.Doveadm
		if section.Mailbox != "" {
			var err error
			if doveadm, err = t.doveadm(); err != nil {
				return "", false, err
			}
		}
		cdr := newsletters.CommandCDR{Run: func(args ...string) ([]byte, error) {
			return t.Output(section.CDR[0], append(section.CDR[1:len(section.CDR):len(section.CDR)], args...)...)
		}}
		result, err := newsletters.Depositor{API: t.API, CDR: cdr, Doveadm: doveadm, Mailbox: section.Mailbox,
			Max: section.Max, SinceDays: section.SinceDays, StateFile: filepath.Join(t.Config.StateDir, "newsletter-events.json"),
			DryRun: t.DryRun, Log: t.Log, Now: time.Now,
		}.Run(ctx)
		if t.DryRun {
			return fmt.Sprintf("dry run: %d attempts and %d bounces to deposit", result.Attempts, result.Bounces), false, err
		}
		return fmt.Sprintf("%d attempts and %d bounces deposited", result.Attempts, result.Bounces), true, err
	})
}

// Drafts keeps what the server accepts to write campaigns by email, and hands over what arrived.
func (t Tasks) Drafts(ctx context.Context) (string, error) {
	return t.do(ctx, "drafts", func(ctx context.Context) (string, bool, error) {
		section := t.Config.Drafts
		if section == nil {
			return "", false, errors.New("drafts needs the drafts section of the configuration, with its mailbox")
		}
		var doveadm mailbox.Doveadm
		var err error
		if t.Config.Variant == "docker" && len(t.Config.Doveadm) == 0 {
			// Not in the configuration, where it would turn `usage` on too.
			command := append(t.Config.In("dovecot"), "doveadm")
			doveadm = func(args ...string) ([]byte, error) {
				return t.Output(command[0], append(command[1:len(command):len(command)], args...)...)
			}
		} else if doveadm, err = t.doveadm(); err != nil {
			return "", false, err
		}
		server := t.draftsServer(section)
		result, err := drafts.Collector{API: t.API, Doveadm: doveadm, Mailbox: section.Mailbox,
			RspamdDir: section.RspamdDir, RspamdInside: server.RulesInside, PostfixMap: filepath.Join(t.Config.MapsDir, drafts.AliasMap),
			SealFile: filepath.Join(t.Config.StateDir, "drafts.seal"), DryRun: t.DryRun, Log: t.Log,
			Load: server.Load, ReloadRules: server.ReloadRules, Alias: server.Alias,
		}.Run(ctx)
		if t.DryRun {
			return fmt.Sprintf("dry run: %d addresses to accept", result.Addresses), false, err
		}
		return fmt.Sprintf("%d addresses, %d drafts deposited, %d messages thrown away", result.Addresses, result.Deposited, result.Discarded), true, err
	})
}

// draftsServer is how the rule and the map of the drafts reach the services of this variant.
func (t Tasks) draftsServer(section *Drafts) drafts.Server {
	rspamd := t.Config.In("rspamd")
	server := drafts.Server{Run: t.Output, Postfix: t.Config.In("postfix"), Rspamd: rspamd,
		MapsDir: t.Config.MapsDir, RulesDir: section.RspamdDir}
	if t.Config.Variant == "docker" {
		server.MapsInside, server.RulesInside = "/etc/postfix/dynamic", "/etc/postfix/dynamic"
		server.LocalInside = "/etc/rspamd/rspamd.local.lua"
		// Rspamd is the only process of its container.
		server.Reload = []string{"/usr/bin/docker", "kill", "--signal", "HUP", t.Config.Container("rspamd")}
		return server
	}
	server.MapsInside, server.RulesInside = t.Config.JailMapsDir, "/usr/local/etc/rspamd"
	server.Reload = append(rspamd[:len(rspamd):len(rspamd)], "service", "rspamd", "reload")
	return server
}

// Communications installs the templates of the notices that Postfix sends. Only what Dymmer says is ok and the
// checker accepts replaces the ones in use; whatever else, they stay.
func (t Tasks) Communications(ctx context.Context) (string, error) {
	return t.do(ctx, "communications", func(ctx context.Context) (string, bool, error) {
		section := t.Config.Communications
		if section == nil {
			return "", false, errors.New("communications needs the communications section of the configuration")
		}
		body, err := t.API.Communications(ctx)
		if err != nil {
			return "", false, err
		}
		var answer struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(body, &answer) != nil {
			return "", false, errors.New("Dymmer did not answer the templates as expected; the previous ones are kept")
		}
		switch answer.Status {
		case "maintenance":
			return "", false, dymmer.ErrMaintenance
		case "ok":
		default:
			return "", false, errors.New("Dymmer did not answer the templates as expected; the previous ones are kept")
		}
		if current, err := os.ReadFile(section.File); err == nil && bytes.Equal(current, body) {
			return "templates unchanged", !t.DryRun, nil
		}
		dir := filepath.Dir(section.File)
		temporary, err := os.CreateTemp(dir, "."+filepath.Base(section.File)+".")
		if err != nil {
			return "", false, err
		}
		defer os.Remove(temporary.Name())
		if _, err := temporary.Write(body); err != nil {
			temporary.Close()
			return "", false, err
		}
		if err := temporary.Close(); err != nil {
			return "", false, err
		}
		if err := os.Chmod(temporary.Name(), 0o644); err != nil {
			return "", false, err
		}
		seen := temporary.Name()
		if section.InsideDir != "" {
			seen = filepath.Join(section.InsideDir, filepath.Base(seen))
		}
		command := slices.Clone(section.Check)
		for i := range command {
			command[i] = strings.ReplaceAll(command[i], "{file}", seen)
		}
		if _, err := t.Output(command[0], command[1:]...); err != nil {
			return "", false, fmt.Errorf("the templates are not valid, the previous ones are kept: %w", err)
		}
		if t.DryRun {
			return "dry run: the templates changed and are valid", false, nil
		}
		if err := os.Rename(temporary.Name(), section.File); err != nil {
			return "", false, err
		}
		return "templates installed", true, nil
	})
}

// Learning gives the spam filter the corrections of the users, oldest first, as long as it can learn.
func (t Tasks) Learning(ctx context.Context) (string, error) {
	return t.do(ctx, "learning", func(context.Context) (string, bool, error) {
		section := t.Config.Learning
		if section == nil {
			return "", false, errors.New("learning needs the learning section of the configuration")
		}
		if t.DryRun {
			entries, err := os.ReadDir(section.Queue)
			return fmt.Sprintf("dry run: %d entries wait in the queue", len(entries)), false, err
		}
		queue := learning.Queue{Dir: section.Queue, Owner: *section.Owner, Log: t.Log, Now: time.Now,
			Learn: func(kind string, data []byte) (bool, error) {
				command := slices.Clone(section.Command)
				for i := range command {
					command[i] = strings.ReplaceAll(command[i], "{kind}", kind)
				}
				answer, err := t.Pipe(data, command[0], command[1:]...)
				if err != nil {
					return false, err
				}
				return learning.Understood(kind, answer)
			}}
		result, err := queue.Drain()
		return fmt.Sprintf("%d corrections learned, %d discarded", result.Learned, result.Discarded), err == nil, err
	})
}

// CDR takes into the record what the log of Postfix says about its deliveries.
func (t Tasks) CDR(ctx context.Context) (string, error) {
	return t.do(ctx, "cdr", func(context.Context) (string, bool, error) {
		section := t.Config.CDR
		if section == nil {
			return "", false, errors.New("cdr needs the cdr section of the configuration")
		}
		if t.DryRun {
			return "dry run: nothing is collected", false, nil
		}
		taken, err := cdr.Collect(cdr.Options{DB: section.DB, Log: section.Log, Journal: section.Journal, Days: section.Days})
		if errors.Is(err, cdr.ErrBusy) {
			return "nothing done: another run has the record", false, nil
		}
		return fmt.Sprintf("%d lines taken", taken), err == nil, err
	})
}

func (t Tasks) doveadm() (mailbox.Doveadm, error) {
	command := t.Config.Doveadm
	if len(command) == 0 {
		return nil, errors.New("there is no doveadm to run here: give it in the configuration as `doveadm`")
	}
	return func(args ...string) ([]byte, error) {
		return t.Output(command[0], append(command[1:len(command):len(command)], args...)...)
	}, nil
}

// do runs one of them under its pause and lock; `complete` says whether it counts as done and not only simulated.
func (t Tasks) do(ctx context.Context, name string, pass func(context.Context) (string, bool, error)) (string, error) {
	if exists(t.Config.PauseFile) {
		return fmt.Sprintf("nothing done: paused (%s exists)", t.Config.PauseFile), nil
	}
	if !t.DryRun {
		unlock, ok, err := lock(t.Config.StateDir, "lock-"+name)
		if err != nil {
			return "", err
		}
		if !ok {
			return "nothing done: another run is in progress", nil
		}
		defer unlock()
	}
	message, complete, err := pass(ctx)
	if errors.Is(err, dymmer.ErrMaintenance) {
		message, complete, err = "nothing done: "+err.Error(), false, nil
	}
	if !t.DryRun {
		record(t.Config.StateDir, name, message, err, complete)
	}
	return message, err
}
