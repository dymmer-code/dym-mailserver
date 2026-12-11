package schedule

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is a clock that only moves when the test says so: a sleeping job wakes when time reaches its end.
type fakeClock struct {
	mu      sync.Mutex
	cond    *sync.Cond
	now     time.Time
	waiters []*waiter
}

type waiter struct {
	at   time.Time
	wake chan struct{}
}

func newClock(now time.Time) *fakeClock {
	c := &fakeClock{now: now}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	c.mu.Lock()
	w := &waiter{at: c.now.Add(d), wake: make(chan struct{})}
	c.waiters = append(c.waiters, w)
	c.cond.Broadcast()
	c.mu.Unlock()
	select {
	case <-w.wake:
		return true
	case <-ctx.Done():
		c.remove(w)
		return false
	}
}

func (c *fakeClock) remove(w *waiter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, x := range c.waiters {
		if x == w {
			c.waiters = append(c.waiters[:i], c.waiters[i+1:]...)
			break
		}
	}
	c.cond.Broadcast()
}

// settle waits until n jobs are asleep.
func (c *fakeClock) settle(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.waiters) != n {
		c.cond.Wait()
	}
}

// advance moves time to `end`, waking the sleepers one by one, in order, with n jobs asleep between wakes.
func (c *fakeClock) advance(end time.Time, n int) {
	for {
		c.settle(n)
		c.mu.Lock()
		var first *waiter
		for _, w := range c.waiters {
			if !w.at.After(end) && (first == nil || w.at.Before(first.at)) {
				first = w
			}
		}
		if first == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		if first.at.After(c.now) {
			c.now = first.at
		}
		for i, x := range c.waiters {
			if x == first {
				c.waiters = append(c.waiters[:i], c.waiters[i+1:]...)
				break
			}
		}
		c.mu.Unlock()
		close(first.wake)
	}
}

type recorder struct {
	mu   sync.Mutex
	runs []string
}

func (r *recorder) job(name string, every time.Duration, at string, clock *fakeClock, result func(n int) (string, error)) Job {
	count := 0
	return Job{Name: name, Every: every, At: at, Run: func(context.Context) (string, error) {
		r.mu.Lock()
		count++
		n := count
		r.runs = append(r.runs, fmt.Sprintf("%s@%s", name, clock.Now().Format("15:04:05")))
		r.mu.Unlock()
		if result == nil {
			return "", nil
		}
		return result(n)
	}}
}

func (r *recorder) seen() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.runs, " ")
}

var start = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func launch(t *testing.T, clock *fakeClock, log func(string), jobs ...Job) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Scheduler{Jobs: jobs, Clock: clock, Log: log, Stagger: 5 * time.Second}.Run(ctx)
		close(done)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the scheduler did not stop")
		}
	}
}

func TestAnIntervalJobRunsStaggeredAndThenEveryPeriodAfterItFinished(t *testing.T) {
	clock, r := newClock(start), &recorder{}
	stop := launch(t, clock, func(string) {}, r.job("sync", 5*time.Minute, "", clock, nil), r.job("news", 2*time.Minute, "", clock, nil))
	defer stop()
	clock.advance(start.Add(11*time.Minute), 2)
	want := "sync@12:00:00 news@12:00:05 news@12:02:05 sync@12:05:00 news@12:04:05 news@12:06:05 news@12:08:05 sync@12:10:00 news@12:10:05"
	if got := r.seen(); !sameSet(got, want) {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

func sameSet(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	if len(x) != len(y) {
		return false
	}
	seen := map[string]int{}
	for _, s := range x {
		seen[s]++
	}
	for _, s := range y {
		seen[s]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestAJobAtAGivenTimeWaitsForItAndThenRunsDaily(t *testing.T) {
	clock, r := newClock(start), &recorder{}
	stop := launch(t, clock, func(string) {}, r.job("retention", 0, "04:35", clock, nil))
	defer stop()
	clock.advance(start.Add(60*time.Hour), 1)
	if got := r.seen(); got != "retention@04:35:00 retention@04:35:00" {
		t.Fatal(got)
	}
}

func TestAFailureIsRetriedSoonerThanTheNextTurnButNeverLater(t *testing.T) {
	clock, r := newClock(start), &recorder{}
	fail := func(n int) (string, error) {
		if n < 3 {
			return "", errors.New("down")
		}
		return "ok", nil
	}
	job := r.job("retention", 0, "13:00", clock, fail)
	job.Retry = 15 * time.Minute
	stop := launch(t, clock, func(string) {}, job)
	defer stop()
	clock.advance(start.Add(2*time.Hour), 1)
	if got := r.seen(); got != "retention@13:00:00 retention@13:15:00 retention@13:30:00" {
		t.Fatal(got)
	}
	// an interval shorter than the retry is not stretched by it
	clock2, r2 := newClock(start), &recorder{}
	short := r2.job("news", time.Minute, "", clock2, func(int) (string, error) { return "", errors.New("x") })
	short.Retry = 15 * time.Minute
	stop2 := launch(t, clock2, func(string) {}, short)
	defer stop2()
	clock2.advance(start.Add(150*time.Second), 1)
	if got := r2.seen(); got != "news@12:00:00 news@12:01:00 news@12:02:00" {
		t.Fatal(got)
	}
}

func TestOnlyWhatChangedOrFailedIsLogged(t *testing.T) {
	clock, r := newClock(start), &recorder{}
	var mu sync.Mutex
	var logs []string
	log := func(line string) { mu.Lock(); logs = append(logs, line); mu.Unlock() }
	messages := []string{"39 domains", "39 domains", "40 domains"}
	stop := launch(t, clock, log, r.job("sync", time.Minute, "", clock, func(n int) (string, error) { return messages[n-1], nil }))
	defer stop()
	clock.advance(start.Add(150*time.Second), 1)
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(logs, "|"); got != "sync: 39 domains|sync: 40 domains" {
		t.Fatal(got)
	}
}

func TestAPanicIsAFailureOfThatJobAndNothingElse(t *testing.T) {
	clock, r := newClock(start), &recorder{}
	var mu sync.Mutex
	var logs []string
	boom := Job{Name: "boom", Every: time.Minute, Run: func(context.Context) (string, error) { panic("no") }}
	stop := launch(t, clock, func(l string) { mu.Lock(); logs = append(logs, l); mu.Unlock() }, boom, r.job("fine", time.Minute, "", clock, nil))
	defer stop()
	clock.advance(start.Add(90*time.Second), 2)
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(logs, "|"), "boom: failed: panic: no") || !strings.Contains(r.seen(), "fine@12:01:05") {
		t.Fatal(logs, r.seen())
	}
}

func TestASlowJobDoesNotHoldBackTheOthers(t *testing.T) {
	clock, r := newClock(start), &recorder{}
	release := make(chan struct{})
	started := make(chan struct{})
	slow := Job{Name: "slow", Every: time.Minute, Run: func(context.Context) (string, error) {
		close(started)
		<-release
		return "", nil
	}}
	stop := launch(t, clock, func(string) {}, slow, r.job("fast", time.Minute, "", clock, nil))
	defer stop()
	<-started
	clock.advance(start.Add(190*time.Second), 1)
	if got := r.seen(); !strings.Contains(got, "fast@12:03:05") {
		t.Fatal(got)
	}
	close(release)
}

func TestStoppingWaitsForARunningJobAndDoesNotCutItOff(t *testing.T) {
	clock := newClock(start)
	started, release := make(chan struct{}), make(chan struct{})
	var cut bool
	job := Job{Name: "slow", Every: time.Minute, Run: func(ctx context.Context) (string, error) {
		close(started)
		<-release
		cut = ctx.Err() != nil
		return "", nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Scheduler{Jobs: []Job{job}, Clock: clock, Log: func(string) {}}.Run(ctx); close(done) }()
	<-started
	cancel()
	select {
	case <-done:
		t.Fatal("it stopped with a job running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-done
	if cut {
		t.Fatal("the running job was cancelled")
	}
}

func TestParseAt(t *testing.T) {
	for _, bad := range []string{"", "4", "24:00", "04:60", "ab:cd", "04:35:10"} {
		if _, _, err := ParseAt(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if h, m, err := ParseAt("04:35"); err != nil || h != 4 || m != 35 {
		t.Fatal(h, m, err)
	}
}
