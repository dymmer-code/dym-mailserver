package run

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadConfig(t *testing.T, yaml string) (Config, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(file, []byte(yaml), 0o600)
	return Load(file, "")
}

func plan(t *testing.T, yaml string) string {
	t.Helper()
	config, err := loadConfig(t, yaml)
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := config.Jobs()
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, job := range jobs {
		when := job.Every.String()
		if job.At != "" {
			when = "at " + job.At
		}
		parts = append(parts, fmt.Sprintf("%s %s retry %s", job.Name, when, job.Retry))
	}
	return strings.Join(parts, "; ")
}

func TestOnlyWhatIsConfiguredIsScheduledWithTheRhythmOfTheCronsOfToday(t *testing.T) {
	got := plan(t, "variant: jails\nretention: {folders: [Junk]}\npurge: {}\ndmarc: {mailbox: r@x.test}\nnewsletters: {}\n")
	want := "sync 5m0s retry 15m0s; usage 1h0m0s retry 15m0s; retention at 04:35 retry 15m0s; purge-storages 1h0m0s retry 15m0s; " +
		"dmarc 1h0m0s retry 15m0s; newsletters 2m0s retry 15m0s"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
	if got := plan(t, "variant: jails\ncommunications: {file: /tmp/n, check: [c, \"{file}\"]}\n"); !strings.Contains(got, "communications 15m0s retry 15m0s") {
		t.Fatal(got)
	}
	if got := plan(t, "variant: jails\nlearning: {queue: /q, owner: 68, command: [c, \"{kind}\"]}\n"); !strings.Contains(got, "learning 1m0s retry 1m0s") {
		t.Fatal(got)
	}
	if got := plan(t, "variant: jails\ncdr: {}\n"); !strings.Contains(got, "cdr 1m0s retry 1m0s") {
		t.Fatal(got)
	}
	// without doveadm nothing that reads mailboxes can run, and what has no section does not run
	if got := plan(t, "variant: docker\n"); got != "sync 5m0s retry 15m0s" {
		t.Fatal(got)
	}
	if got := plan(t, "variant: jails\n"); got != "sync 5m0s retry 15m0s; usage 1h0m0s retry 15m0s" {
		t.Fatal(got)
	}
}

func TestTheScheduleOfEachFunctionCanBeChangedOrTurnedOff(t *testing.T) {
	got := plan(t, "variant: jails\nretention: {folders: [Junk]}\ndmarc: {mailbox: r@x.test}\n"+
		"schedule:\n  sync: {every: 10m, retry: 1m}\n  retention: {at: '03:00'}\n  dmarc: {off: true}\n  usage: {off: true}\n")
	if got != "sync 10m0s retry 1m0s; retention at 03:00 retry 15m0s" {
		t.Fatal(got)
	}
}

func TestASchedulePointingAtNothingIsRefused(t *testing.T) {
	for name, yaml := range map[string]string{
		"unknown":           "schedule:\n  nothing: {every: 1h}\n",
		"no section":        "schedule:\n  retention: {at: '03:00'}\n",
		"bad time":          "schedule:\n  sync: {at: '25:00'}\n",
		"too often":         "schedule:\n  sync: {every: 1s}\n",
		"every and at":      "schedule:\n  sync: {every: 5m, at: '03:00'}\n",
		"not a duration":    "schedule:\n  sync: {every: soon}\n",
		"bad retry":         "schedule:\n  sync: {retry: soon}\n",
		"a retry that is 0": "schedule:\n  sync: {retry: 0s}\n",
	} {
		config, err := loadConfig(t, "variant: jails\n"+yaml)
		if err == nil {
			_, err = config.Jobs()
		}
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
