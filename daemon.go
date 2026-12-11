package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/run"
	"github.com/dymmer-code/dym-mailserver/internal/schedule"
)

// serve keeps the calendar of every function until it is told to stop (SIGTERM or SIGINT); SIGHUP reads the
// configuration again.
func serve(path, variant, secret string, toSyslog bool, errOut io.Writer) error {
	log := func(line string) { fmt.Fprintln(errOut, "dym mailserver:", line) }
	if toSyslog {
		writer, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, "dym-mailserver")
		if err != nil {
			return err
		}
		defer writer.Close()
		log = func(line string) {
			if strings.Contains(line, ": failed:") || strings.Contains(line, "not reloaded") {
				writer.Err(line)
			} else {
				writer.Info(line)
			}
		}
	}

	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	hangups := make(chan os.Signal, 1)
	signal.Notify(hangups, syscall.SIGHUP)
	reload := make(chan struct{})
	go func() {
		for {
			select {
			case <-hangups:
				select {
				case reload <- struct{}{}:
				case <-stop.Done():
					return
				}
			case <-stop.Done():
				return
			}
		}
	}()

	daemon := run.Daemon{
		Load: func() (run.Config, []schedule.Job, error) {
			config, err := run.Load(path, variant)
			if err != nil {
				return run.Config{}, nil, err
			}
			jobs, err := config.Jobs()
			return config, jobs, err
		},
		Runner:  func(config run.Config, name string) (string, error) { return runOnce(config, secret, name) },
		Log:     log,
		Clock:   schedule.RealClock{},
		Stagger: 5 * time.Second,
	}
	log("started")
	err := daemon.Run(stop, reload)
	if err == nil {
		log("stopped")
	}
	return err
}

// runOnce does one run of one function and gives what it said, on one line.
func runOnce(config run.Config, secret, name string) (string, error) {
	var said bytes.Buffer
	var err error
	if name == "sync" {
		err = synchronize(config, secret, false, &said, &said)
	} else {
		err = task(config, secret, name, false, &said, &said)
	}
	var lines []string
	for line := range strings.SplitSeq(strings.TrimSpace(said.String()), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "; "), err
}
