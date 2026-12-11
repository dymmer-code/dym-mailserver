package run

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/schedule"
)

type counter struct {
	mu   sync.Mutex
	runs map[string]int
	logs []string
}

func (c *counter) count(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runs[name]
}

func (c *counter) log(line string) { c.mu.Lock(); c.logs = append(c.logs, line); c.mu.Unlock() }

func (c *counter) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.logs, "|")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("it did not happen:", what)
}

func daemonOf(t *testing.T, jobs func() []schedule.Job) (Daemon, *counter) {
	t.Helper()
	c := &counter{runs: map[string]int{}}
	dir := t.TempDir()
	return Daemon{
		Load: func() (Config, []schedule.Job, error) { return Config{StateDir: dir}, jobs(), nil },
		Runner: func(_ Config, name string) (string, error) {
			c.mu.Lock()
			c.runs[name]++
			c.mu.Unlock()
			return "done " + name, nil
		},
		Log: c.log, Clock: schedule.RealClock{},
	}, c
}

func start(d Daemon) (reload chan struct{}, stop func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	reload = make(chan struct{})
	result := make(chan error, 1)
	go func() { result <- d.Run(ctx, reload) }()
	return reload, func() error { cancel(); return <-result }
}

func TestTheDaemonRunsEachJobOfTheConfigurationUntilItIsStopped(t *testing.T) {
	d, c := daemonOf(t, func() []schedule.Job {
		return []schedule.Job{{Name: "sync", Every: 20 * time.Millisecond}, {Name: "usage", Every: 20 * time.Millisecond}}
	})
	_, stop := start(d)
	eventually(t, "both run twice", func() bool { return c.count("sync") >= 2 && c.count("usage") >= 2 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	n := c.count("sync")
	time.Sleep(60 * time.Millisecond)
	if c.count("sync") != n {
		t.Fatal("it kept running after it was stopped")
	}
}

func TestAReloadTakesTheNewConfigurationAndABadOneKeepsTheOld(t *testing.T) {
	var mu sync.Mutex
	name, bad := "sync", false
	d, c := daemonOf(t, func() []schedule.Job { return nil })
	dir := t.TempDir()
	d.Load = func() (Config, []schedule.Job, error) {
		mu.Lock()
		defer mu.Unlock()
		if bad {
			return Config{}, nil, errors.New("broken file")
		}
		return Config{StateDir: dir}, []schedule.Job{{Name: name, Every: 20 * time.Millisecond}}, nil
	}
	reload, stop := start(d)
	eventually(t, "sync runs", func() bool { return c.count("sync") >= 1 })

	mu.Lock()
	bad = true
	mu.Unlock()
	reload <- struct{}{}
	eventually(t, "the failure is said", func() bool { return strings.Contains(c.text(), "the configuration was not reloaded: broken file") })
	before := c.count("sync")
	eventually(t, "the old one goes on", func() bool { return c.count("sync") > before })

	mu.Lock()
	bad, name = false, "usage"
	mu.Unlock()
	reload <- struct{}{}
	eventually(t, "the new one runs", func() bool { return c.count("usage") >= 1 })
	n := c.count("sync")
	time.Sleep(80 * time.Millisecond)
	if c.count("sync") > n+1 {
		t.Fatal("the old job goes on after the reload")
	}
	stop()
}

func TestOnlyOneDaemonRunsPerStateDirectory(t *testing.T) {
	d, c := daemonOf(t, func() []schedule.Job { return []schedule.Job{{Name: "sync", Every: time.Hour}} })
	_, stop := start(d)
	eventually(t, "the first runs", func() bool { return c.count("sync") >= 1 })
	second := d
	if err := second.Run(context.Background(), make(chan struct{})); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatal(err)
	}
	stop()
}

func TestADaemonWithoutAValidConfigurationDoesNotStart(t *testing.T) {
	d, _ := daemonOf(t, func() []schedule.Job { return nil })
	d.Load = func() (Config, []schedule.Job, error) { return Config{}, nil, errors.New("no file") }
	if err := d.Run(context.Background(), make(chan struct{})); err == nil {
		t.Fatal("it started")
	}
}
