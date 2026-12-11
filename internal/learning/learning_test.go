package learning

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type recorder struct {
	kinds, bodies []string
	failAt        int // the call that is refused, from 1; 0 never
	err           error
}

func (r *recorder) learn(kind string, data []byte) (bool, error) {
	r.kinds = append(r.kinds, kind)
	r.bodies = append(r.bodies, string(data))
	if r.err != nil {
		return false, r.err
	}
	return r.failAt == 0 || len(r.kinds) != r.failAt, nil
}

func queue(t *testing.T) (Queue, *recorder, string) {
	t.Helper()
	dir := t.TempDir()
	r := &recorder{}
	return Queue{Dir: dir, Owner: os.Getuid(), Learn: r.learn, Log: func(string) {}, Now: time.Now, Budget: time.Minute}, r, dir
}

func put(t *testing.T, dir, name, body string, age time.Duration) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	os.Chtimes(path, when, when)
	return path
}

func left(t *testing.T, dir string) string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

func TestCorrectionsAreLearnedOldestFirstWithTheKindOfTheirNameAndRemoved(t *testing.T) {
	q, r, dir := queue(t)
	put(t, dir, "ham.bbbbbbbbbb", "second", time.Hour)
	put(t, dir, "spam.aaaaaaaaaa", "first", 2*time.Hour)
	result, err := q.Drain()
	if err != nil || result.Learned != 2 {
		t.Fatal(result, err)
	}
	if strings.Join(r.kinds, ",") != "spam,ham" || strings.Join(r.bodies, ",") != "first,second" {
		t.Fatal(r.kinds, r.bodies)
	}
	if got := left(t, dir); got != "" {
		t.Fatal("left:", got)
	}
}

func TestWhenTrainingIsUnavailableTheQueueIsKeptInOrderForTheNextRun(t *testing.T) {
	q, r, dir := queue(t)
	r.failAt = 2
	put(t, dir, "spam.aaaaaaaaaa", "1", 3*time.Hour)
	put(t, dir, "spam.bbbbbbbbbb", "2", 2*time.Hour)
	put(t, dir, "spam.cccccccccc", "3", time.Hour)
	if _, err := q.Drain(); err == nil {
		t.Fatal("an unavailable training is not a success")
	}
	if got := left(t, dir); got != "spam.bbbbbbbbbb spam.cccccccccc" || len(r.kinds) != 2 {
		t.Fatal("it went on past the one that was refused:", got, r.kinds)
	}
	r.failAt = 0
	if result, err := q.Drain(); err != nil || result.Learned != 2 || left(t, dir) != "" {
		t.Fatal(result, err, left(t, dir))
	}
}

func TestAnErrorOfTheLearnerKeepsTheQueueToo(t *testing.T) {
	q, r, dir := queue(t)
	r.err = errors.New("rspamd is not running")
	put(t, dir, "ham.aaaaaaaaaa", "1", time.Hour)
	if _, err := q.Drain(); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatal(err)
	}
	if left(t, dir) != "ham.aaaaaaaaaa" {
		t.Fatal(left(t, dir))
	}
}

func TestWhatIsTooOldOrTooBigIsDiscardedWithoutLearning(t *testing.T) {
	q, r, dir := queue(t)
	q.MaxBytes = 10
	put(t, dir, "spam.aaaaaaaaaa", "old", 3*24*time.Hour)
	put(t, dir, "spam.bbbbbbbbbb", "this is too big", time.Hour)
	put(t, dir, "ham.cccccccccc", "fine", time.Minute)
	result, err := q.Drain()
	if err != nil || result.Discarded != 2 || result.Learned != 1 || len(r.bodies) != 1 || r.bodies[0] != "fine" {
		t.Fatal(result, err, r.bodies)
	}
	if left(t, dir) != "" {
		t.Fatal(left(t, dir))
	}
}

func TestUnsafeEntriesAreNeverFollowedNorLearned(t *testing.T) {
	q, r, dir := queue(t)
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("secret"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "spam.aaaaaaaaaa"))
	linked := put(t, dir, "spam.bbbbbbbbbb", "two names", time.Hour)
	os.Link(linked, filepath.Join(t.TempDir(), "other"))
	put(t, dir, "notaname", "x", time.Hour)
	put(t, dir, "spam.short", "x", time.Hour)
	os.Mkdir(filepath.Join(dir, "spam.dddddddddd"), 0o700)
	q.Owner = os.Getuid() + 1
	put(t, dir, "ham.eeeeeeeeee", "somebody else's", time.Hour)
	if _, err := q.Drain(); err != nil {
		t.Fatal(err)
	}
	if len(r.bodies) != 0 {
		t.Fatal("it learned:", r.bodies)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedWritesAreCleanedOnlyWhenOld(t *testing.T) {
	q, _, dir := queue(t)
	os.Mkdir(filepath.Join(dir, ".tmp"), 0o700)
	put(t, filepath.Join(dir, ".tmp"), "spam.aaaaaaaaaa", "old", 3*24*time.Hour)
	put(t, filepath.Join(dir, ".tmp"), "spam.bbbbbbbbbb", "new", time.Minute)
	put(t, filepath.Join(dir, ".tmp"), "keep", "not a name of ours", 3*24*time.Hour)
	if _, err := q.Drain(); err != nil {
		t.Fatal(err)
	}
	if got := left(t, filepath.Join(dir, ".tmp")); got != "keep spam.bbbbbbbbbb" {
		t.Fatal(got)
	}
}

func TestItStopsWhenTheTimeIsUpAndTheRestWaitsForTheNextRun(t *testing.T) {
	q, r, dir := queue(t)
	put(t, dir, "spam.aaaaaaaaaa", "1", 3*time.Hour)
	put(t, dir, "spam.bbbbbbbbbb", "2", 2*time.Hour)
	now := time.Now()
	q.Now = func() time.Time { now = now.Add(40 * time.Second); return now }
	q.Budget = 45 * time.Second
	result, err := q.Drain()
	if err != nil || result.Learned != 1 || left(t, dir) != "spam.bbbbbbbbbb" || len(r.kinds) != 1 {
		t.Fatal(result, err, left(t, dir))
	}
}

func TestTheAnswerOfRspamdIsUnderstood(t *testing.T) {
	for _, c := range []struct {
		kind, answer string
		done, fails  bool
	}{
		{"spam", `{"success":true}`, true, false},
		{"spam", `{"success":false,"error":"message has been already learned as spam, ignore it"}`, true, false},
		{"ham", `{"success":false,"error":"message contains less tokens than required for bayes classifier: 3 < 11"}`, true, false},
		{"ham", `{"success":false,"error":"has been already learned as spam, ignore it"}`, false, false},
		{"spam", `{"success":false,"error":"backend down"}`, false, false},
		{"spam", `not json`, false, true},
	} {
		done, err := Understood(c.kind, []byte(c.answer))
		if done != c.done || (err != nil) != c.fails {
			t.Fatal(c, done, err)
		}
	}
}
