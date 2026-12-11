// dym-mailserver is the plugin of `dym` for the mail server of a host: `dym mailserver ...`.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/run"
)

var version = "dev"

const usage = `usage: dym mailserver <command>

  sync [--dry-run]   bring the users of Dovecot and the maps of Postfix up to date with Dymmer
  status             how the last run went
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
	dry := false
	switch name {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(out, usage)
		return 0
	case "sync":
		flags.BoolVar(&dry, "dry-run", false, "only say what would change")
	case "status":
	default:
		fmt.Fprint(errOut, usage)
		return 2
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		return 2
	}

	config, err := run.Load(path, env("DYM_MAILSERVER_VARIANT"))
	if err == nil {
		if name == "status" {
			err = status(config, out)
		} else {
			err = synchronize(config, env("DYMMER_TOKEN"), dry, out, errOut)
		}
	}
	if err != nil {
		fmt.Fprintln(errOut, "dym mailserver:", err)
		return 1
	}
	return 0
}

func synchronize(config run.Config, secret string, dry bool, out, errOut io.Writer) error {
	client, err := dymmer.New(config.APIURL, secret, version)
	if err != nil {
		return err
	}
	syncer := run.Syncer{Config: config, Source: client, DryRun: dry, Exec: func(name string, args ...string) error {
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = errOut, errOut
		return cmd.Run()
	}}
	result, err := syncer.Run(context.Background())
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

func status(config run.Config, out io.Writer) error {
	state, err := run.ReadStatus(config.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("it has never run")
	} else if err != nil {
		return err
	}
	last := state.LastSuccess
	if last == "" {
		last = "never"
	}
	fmt.Fprintf(out, "last run: %s (%s)\nlast complete run: %s\n", state.At, state.Message, last)
	if !state.OK {
		return errors.New("the last run failed")
	}
	return nil
}
