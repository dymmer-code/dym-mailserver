package run

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/schedule"
)

// Daemon keeps the calendar of every function: it runs until its context ends and takes a new configuration when asked.
type Daemon struct {
	// Load reads the configuration and plans what runs from it.
	Load func() (Config, []schedule.Job, error)
	// Runner does one run of one function, and says how it went.
	Runner  func(Config, string) (string, error)
	Log     func(string)
	Clock   schedule.Clock
	Stagger time.Duration
}

// Run starts only with a configuration that is valid, and only if no other daemon works on the same state. A reload
// with a configuration that is not valid is said and ignored: what runs goes on. Stopping waits for the runs in
// progress, which are never cut off.
func (d Daemon) Run(ctx context.Context, reload <-chan struct{}) error {
	config, jobs, err := d.Load()
	if err != nil {
		return err
	}
	unlock, ok, err := lock(config.StateDir, "lock-daemon")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("another daemon is already running with this state directory")
	}
	defer unlock()
	for {
		stopped, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			schedule.Scheduler{Jobs: d.bind(config, jobs), Clock: d.Clock, Log: d.Log, Stagger: d.Stagger}.Run(stopped)
			close(done)
		}()
		next, err := d.wait(ctx, reload)
		cancel()
		<-done
		if err != nil {
			return nil
		}
		config, jobs = next.config, next.jobs
	}
}

type generation struct {
	config Config
	jobs   []schedule.Job
}

// wait gives the new plan of the next valid reload, or an error when the daemon has to stop.
func (d Daemon) wait(ctx context.Context, reload <-chan struct{}) (generation, error) {
	for {
		select {
		case <-ctx.Done():
			return generation{}, ctx.Err()
		case <-reload:
			config, jobs, err := d.Load()
			if err != nil {
				d.Log(fmt.Sprintf("the configuration was not reloaded: %v", err))
				continue
			}
			d.Log("the configuration was reloaded")
			return generation{config, jobs}, nil
		}
	}
}

// bind gives each job its run, as the runner does it with this configuration.
func (d Daemon) bind(config Config, jobs []schedule.Job) []schedule.Job {
	bound := make([]schedule.Job, len(jobs))
	for i, job := range jobs {
		name := job.Name
		job.Run = func(context.Context) (string, error) { return d.Runner(config, name) }
		bound[i] = job
	}
	return bound
}
