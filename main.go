// dym-mailserver is the plugin of `dym` for the mail server of a host: `dym mailserver ...`.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/cdr"
	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/run"
)

var version = "dev"

const usage = `usage: dym mailserver <command>

  sync [--dry-run]   bring DKIM, users, maps and certificates up to date with Dymmer
  import-dkim-key <domain> <file>
                     install the original key of a domain whose DKIM record already exists
  usage [--dry-run]  tell Dymmer how much each mailbox takes
  retention [--dry-run]
                     expire what is old in the Spam and Trash folders
  purge-storages [--dry-run]
                     delete the mail of the mailboxes that are gone, once their time is up
  dmarc [--dry-run]  deposit in Dymmer the DMARC reports that arrived in their mailbox
  newsletters [--dry-run]
                     tell Dymmer what happened to the messages of its newsletters
  drafts [--dry-run] accept campaigns written by email and hand them to Dymmer
  bootstrap          write what the containers of the Compose stack need to start
  communications [--dry-run]
                     install the templates of the notices that Postfix sends, once they are checked
  learning [--dry-run]
                     give the spam filter the corrections of the users (the messages they moved to or out of spam)
  cdr collect|export|status
                     the record of what the server sent (see the README); run collects it itself
  run [--syslog]     stay running and do each of the above on its own calendar (see schedule in the configuration)
  status             how the last runs went
  version

The configuration is /usr/local/etc/dym/mailserver.yaml, or --config, or DYM_MAILSERVER_CONFIG. Without a file,
DYM_MAILSERVER_VARIANT (docker or jails) is enough.
`

func main() {
	os.Exit(command(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func command(args []string, env func(string) string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	name := args[0]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(errOut)
	path := env("DYM_MAILSERVER_CONFIG")
	if path == "" {
		path = "/usr/local/etc/dym/mailserver.yaml"
	}
	flags.StringVar(&path, "config", path, "configuration file")
	dry, toSyslog := false, false
	if name == "cdr" {
		if err := cdr.Main(args[1:], out); err != nil {
			fmt.Fprintln(errOut, "dym mailserver:", err)
			return 1
		}
		return 0
	}
	switch name {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(out, usage)
		return 0
	case "sync", "usage", "retention", "purge-storages", "dmarc", "newsletters", "drafts", "communications", "learning":
		flags.BoolVar(&dry, "dry-run", false, "only say what would change")
	case "run":
		flags.BoolVar(&toSyslog, "syslog", false, "log to syslog instead of the standard error")
	case "status", "import-dkim-key", "bootstrap":
	default:
		fmt.Fprint(errOut, usage)
		return 2
	}
	arguments := 0
	if name == "import-dkim-key" {
		arguments = 2
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != arguments {
		fmt.Fprint(errOut, usage)
		return 2
	}

	config, err := run.Load(path, env("DYM_MAILSERVER_VARIANT"))
	if err == nil {
		switch name {
		case "bootstrap":
			err = run.Bootstrap(config)
		case "status":
			err = status(config, out)
		case "usage", "retention", "purge-storages", "dmarc", "newsletters", "drafts", "communications", "learning":
			err = task(config, env("DYMMER_TOKEN"), name, dry, out, errOut)
		case "run":
			err = serve(path, env("DYM_MAILSERVER_VARIANT"), env("DYMMER_TOKEN"), toSyslog, errOut)
		case "import-dkim-key":
			err = importKey(config, env("DYMMER_TOKEN"), flags.Arg(0), flags.Arg(1), out, errOut)
		default:
			err = synchronize(config, env("DYMMER_TOKEN"), dry, out, errOut)
		}
	}
	if err != nil {
		fmt.Fprintln(errOut, "dym mailserver:", err)
		return 1
	}
	return 0
}

func syncer(config run.Config, secret string, errOut io.Writer) (run.Syncer, error) {
	client, err := dymmer.New(config.APIURL, secret, version)
	if err != nil {
		return run.Syncer{}, err
	}
	return run.Syncer{Config: config, Source: client, Exec: execute(errOut)}, nil
}

// execute runs a command and keeps what it printed only if it failed: `bastille cmd` writes a banner to the error
// output even when all goes well, and it would fill the log with it.
func execute(errOut io.Writer) func(name string, args ...string) error {
	return func(name string, args ...string) error {
		var printed bytes.Buffer
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = &printed, &printed
		err := cmd.Run()
		if err != nil {
			errOut.Write(printed.Bytes())
		}
		return err
	}
}

func importKey(config run.Config, secret, domain, file string, out, errOut io.Writer) error {
	s, err := syncer(config, secret, errOut)
	if err != nil {
		return err
	}
	if err := s.ImportKey(context.Background(), domain, file); err != nil {
		return err
	}
	fmt.Fprintln(out, "DKIM key installed for", domain)
	return nil
}

func synchronize(config run.Config, secret string, dry bool, out, errOut io.Writer) error {
	s, err := syncer(config, secret, errOut)
	if err != nil {
		return err
	}
	s.DryRun = dry
	result, err := s.Run(context.Background())
	for _, line := range result.DKIM {
		fmt.Fprintln(out, "DKIM", line)
	}
	for _, line := range result.Certificates {
		fmt.Fprintln(out, "certificate", line)
	}
	switch {
	case err != nil:
		return err
	case result.Skipped != "":
		fmt.Fprintln(out, "nothing done:", result.Skipped)
	case dry:
		changed := strings.Join(result.Changed, ", ")
		if changed == "" {
			changed = "nothing"
		}
		fmt.Fprintf(out, "%d domains, %d users; would change: %s\n", result.Domains, result.Users, changed)
	default:
		fmt.Fprintf(out, "%d domains, %d users, %d files changed\n", result.Domains, result.Users, len(result.Changed))
	}
	return nil
}

func task(config run.Config, secret, name string, dry bool, out, errOut io.Writer) error {
	client, err := dymmer.New(config.APIURL, secret, version)
	if err != nil {
		return err
	}
	tasks := run.Tasks{Config: config, API: client, DryRun: dry,
		Log: func(line string) { fmt.Fprintln(out, line) },
		Pipe: func(input []byte, program string, args ...string) ([]byte, error) {
			var complaint bytes.Buffer
			cmd := exec.Command(program, args...)
			cmd.Stdin, cmd.Stderr = bytes.NewReader(input), &complaint
			output, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("%w: %.200s", err, strings.TrimSpace(complaint.String()))
			}
			return output, nil
		},
		Output: func(program string, args ...string) ([]byte, error) {
			var complaint bytes.Buffer
			cmd := exec.Command(program, args...)
			cmd.Stderr = &complaint
			output, err := cmd.Output()
			if err != nil {
				lines := strings.Split(strings.TrimSpace(complaint.String()), "\n")
				return nil, fmt.Errorf("%w: %.200s", err, lines[len(lines)-1])
			}
			return output, nil
		}}
	do := map[string]func(context.Context) (string, error){
		"usage": tasks.Usage, "retention": tasks.Retention, "purge-storages": tasks.PurgeStorages, "dmarc": tasks.DMARC, "newsletters": tasks.Newsletters, "drafts": tasks.Drafts, "communications": tasks.Communications, "learning": tasks.Learning, "cdr": tasks.CDR,
	}[name]
	message, err := do(context.Background())
	if message != "" {
		fmt.Fprintln(out, message)
	}
	return err
}

func status(config run.Config, out io.Writer) error {
	found := false
	var failed []string
	for _, name := range run.Statuses {
		state, err := run.ReadStatus(config.StateDir, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		found = true
		last := state.LastSuccess
		if last == "" {
			last = "never"
		}
		fmt.Fprintf(out, "%s: last run: %s (%s)\n%s: last complete run: %s\n", name, state.At, state.Message, name, last)
		if !state.OK {
			failed = append(failed, name)
		}
	}
	if !found {
		return errors.New("it has never run")
	}
	if len(failed) > 0 {
		return fmt.Errorf("the last run failed: %s", strings.Join(failed, ", "))
	}
	return nil
}
