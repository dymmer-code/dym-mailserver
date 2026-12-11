// Package schedule runs jobs on their own calendar: each one by itself, never twice at once, and a slow one never holds
// back the others. A job that is running is not cut off when the scheduler stops: it is waited for.
package schedule

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Job is one function with its calendar: every period after it finished, or every day at a time of the day.
type Job struct {
	Name  string
	Every time.Duration
	// At is a time of the day, as 04:35, in the local time.
	At string
	// Retry is how long a failed job waits, if that is sooner than its next turn.
	Retry time.Duration
	Run   func(context.Context) (string, error)
}

// Clock is the time, which tests move by hand.
type Clock interface {
	Now() time.Time
	// Sleep waits and says false if the context ended first.
	Sleep(ctx context.Context, d time.Duration) bool
}

// RealClock is the clock of the machine.
type RealClock struct{}

// Now is the time now.
func (RealClock) Now() time.Time { return time.Now() }

// Sleep waits for d.
func (RealClock) Sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Scheduler runs the jobs until its context ends.
type Scheduler struct {
	Jobs  []Job
	Clock Clock
	// Log gets what failed and what changed, never the same message twice in a row.
	Log func(string)
	// Stagger separates the first runs of the interval jobs, so that they do not all start together.
	Stagger time.Duration
}

// ParseAt reads a time of the day as 04:35.
func ParseAt(at string) (hour, minute int, err error) {
	var rest string
	if n, scanErr := fmt.Sscanf(at, "%d:%d%s", &hour, &minute, &rest); n != 2 || (scanErr != nil && n < 2) || len(at) != 5 || at[2] != ':' ||
		hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, 0, fmt.Errorf("%q is not a time of the day as 04:35", at)
	}
	return hour, minute, nil
}

// untilNext is the time to the next occurrence of a time of the day.
func untilNext(now time.Time, at string) time.Duration {
	hour, minute, _ := ParseAt(at)
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
	if !next.After(now) {
		next = time.Date(now.Year(), now.Month(), now.Day()+1, hour, minute, 0, 0, now.Location())
	}
	return next.Sub(now)
}

// Run waits for the jobs to stop after the context ends.
func (s Scheduler) Run(ctx context.Context) {
	var group sync.WaitGroup
	for i, job := range s.Jobs {
		group.Add(1)
		go func() {
			defer group.Done()
			s.loop(ctx, job, time.Duration(i)*s.Stagger)
		}()
	}
	group.Wait()
}

func (s Scheduler) loop(ctx context.Context, job Job, first time.Duration) {
	if job.At != "" {
		first = untilNext(s.Clock.Now(), job.At)
	}
	if !s.Clock.Sleep(ctx, first) && ctx.Err() != nil {
		return
	}
	last := ""
	for {
		message, err := s.once(job)
		switch {
		case err != nil:
			s.Log(fmt.Sprintf("%s: failed: %v", job.Name, err))
			last = ""
		case message != "" && message != last:
			s.Log(fmt.Sprintf("%s: %s", job.Name, message))
			last = message
		}
		wait := job.Every
		if job.At != "" {
			wait = untilNext(s.Clock.Now(), job.At)
		}
		if err != nil && job.Retry > 0 && job.Retry < wait {
			wait = job.Retry
		}
		if !s.Clock.Sleep(ctx, wait) {
			return
		}
	}
}

// once runs the job; it is not cancelled when the scheduler stops, so that nothing is left half done.
func (s Scheduler) once(job Job) (message string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("panic: %v", recovered)
		}
	}()
	return job.Run(context.Background())
}
