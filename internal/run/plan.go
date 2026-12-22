package run

import (
	"fmt"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/schedule"
)

// Calendar changes when one function runs: every period or every day at a time, and how soon a failure is retried.
type Calendar struct {
	Every string `yaml:"every"`
	At    string `yaml:"at"`
	Retry string `yaml:"retry"`
	// Off keeps it from running in the daemon.
	Off bool `yaml:"off"`
}

const (
	minimumEvery = 10 * time.Second
	defaultRetry = 15 * time.Minute
)

// rhythm is when each function runs unless the configuration says otherwise.
var rhythm = map[string]struct {
	every time.Duration
	at    string
	retry time.Duration
}{
	syncName:         {every: 5 * time.Minute},
	"usage":          {every: time.Hour},
	"retention":      {at: "04:35"},
	"purge-storages": {every: time.Hour},
	"dmarc":          {every: time.Hour},
	"newsletters":    {every: 2 * time.Minute},
	"drafts":         {every: time.Minute},
	"communications": {every: 15 * time.Minute},
	// the corrections of the users are given to the filter as soon as they arrive, and again soon if it was not there
	"learning": {every: time.Minute, retry: time.Minute},
	"cdr":      {every: time.Minute, retry: time.Minute},
}

// Jobs are the functions that the daemon runs, with their calendar, in the order of Names: only those that can run
// here, that is, `sync`, `usage` if doveadm is known, and each of the others if its section is in the configuration.
// Their Run is for the caller to give.
func (c Config) Jobs() ([]schedule.Job, error) {
	available := map[string]bool{
		syncName: true, "usage": len(c.Doveadm) > 0, "retention": c.Retention != nil,
		"purge-storages": c.Purge != nil, "dmarc": c.DMARC != nil, "newsletters": c.Newsletters != nil, "drafts": c.Drafts != nil,
		"communications": c.Communications != nil, "learning": c.Learning != nil, "cdr": c.CDR != nil,
	}
	for name := range c.Schedule {
		if _, known := rhythm[name]; !known {
			return nil, fmt.Errorf("the schedule names %q, which is not one of %v", name, Names)
		}
		if !available[name] && !c.Schedule[name].Off {
			return nil, fmt.Errorf("the schedule names %s, which has no section in the configuration", name)
		}
	}
	var jobs []schedule.Job
	for _, name := range Names {
		calendar := c.Schedule[name]
		if calendar.Off || !available[name] {
			continue
		}
		job := schedule.Job{Name: name, Every: rhythm[name].every, At: rhythm[name].at, Retry: cmpOr(rhythm[name].retry, defaultRetry)}
		if calendar.Every != "" && calendar.At != "" {
			return nil, fmt.Errorf("the schedule of %s gives both every and at", name)
		}
		if calendar.Every != "" {
			every, err := time.ParseDuration(calendar.Every)
			if err != nil || every < minimumEvery {
				return nil, fmt.Errorf("the schedule of %s: every has to be a duration of at least %s", name, minimumEvery)
			}
			job.Every, job.At = every, ""
		}
		if calendar.At != "" {
			if _, _, err := schedule.ParseAt(calendar.At); err != nil {
				return nil, fmt.Errorf("the schedule of %s: %w", name, err)
			}
			job.Every, job.At = 0, calendar.At
		}
		if calendar.Retry != "" {
			retry, err := time.ParseDuration(calendar.Retry)
			if err != nil || retry <= 0 {
				return nil, fmt.Errorf("the schedule of %s: retry has to be a duration above zero", name)
			}
			job.Retry = retry
		}
		jobs = append(jobs, job)
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("nothing is scheduled")
	}
	return jobs, nil
}

func cmpOr(value, fallback time.Duration) time.Duration {
	if value != 0 {
		return value
	}
	return fallback
}
