package mailbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

var (
	today = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	past  = today.Add(-24 * time.Hour)
)

type storages struct {
	list      [][]dymmer.Storage // one answer for each request, the last one repeats
	purged    []string
	confirmed int
}

func (s *storages) Storages(context.Context) (time.Time, []dymmer.Storage, error) {
	answer := s.list[0]
	if len(s.list) > 1 {
		s.list = s.list[1:]
	}
	return today, answer, nil
}

func (s *storages) Purged(_ context.Context, ids []string) error {
	s.confirmed++
	s.purged = append(s.purged, ids...)
	return nil
}

func abandoned(key string, after time.Time) dymmer.Storage {
	return dymmer.Storage{ID: "id-" + key, Domain: "one.test", Key: key, Name: key, PurgeAfter: after}
}

func purge(t *testing.T, root string, api *storages, apply bool) Purge {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(users, []byte("# x\nann@one.test:h:::: \nbob@one.test:h:1:1::/mail/one.test/used\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Purge{API: api, MailRoot: root, UsersFile: users, Max: 3, Apply: apply, Log: func(string) {}}
}

func here(root, key string) bool { return exists(filepath.Join(root, "one.test", key)) }

func TestOnlyWhatIsDueAndNobodyUsesIsDeleted(t *testing.T) {
	root := t.TempDir()
	for _, key := range []string{"old", "early", "used", "kept"} {
		store(t, root, "one.test", key)
	}
	api := &storages{list: [][]dymmer.Storage{{
		abandoned("old", past), abandoned("early", today.Add(time.Hour)), abandoned("used", past), abandoned("gone", past),
	}}}
	snapshots := 0
	p := purge(t, root, api, true)
	p.Snapshot = func() error { snapshots++; return nil }
	count, err := p.Run(context.Background())
	if err != nil || count != 2 || snapshots != 1 {
		t.Fatal(count, err, snapshots)
	}
	if here(root, "old") || !here(root, "early") || !here(root, "used") || !here(root, "kept") {
		t.Fatal("the wrong directories are gone")
	}
	if strings.Join(api.purged, ",") != "id-gone,id-old" || api.confirmed != 1 {
		t.Fatal(api.purged)
	}
}

func TestWithoutApplyNothingIsDeletedNorConfirmed(t *testing.T) {
	root := t.TempDir()
	store(t, root, "one.test", "old")
	api := &storages{list: [][]dymmer.Storage{{abandoned("old", past)}}}
	var said []string
	p := purge(t, root, api, false)
	p.Log = func(line string) { said = append(said, line) }
	if _, err := p.Run(context.Background()); err != nil || !here(root, "old") || api.confirmed != 0 {
		t.Fatal(err, api.confirmed)
	}
	if !strings.Contains(strings.Join(said, "\n"), "would delete") {
		t.Fatal(said)
	}
}

func TestAtMostSoManyEachRun(t *testing.T) {
	root := t.TempDir()
	var list []dymmer.Storage
	for i, key := range []string{"a", "b", "c", "d"} {
		store(t, root, "one.test", key)
		list = append(list, abandoned(key, past.Add(-time.Duration(i)*time.Hour)))
	}
	api := &storages{list: [][]dymmer.Storage{list}}
	if count, err := purge(t, root, api, true).Run(context.Background()); err != nil || count != 3 || !here(root, "a") {
		t.Fatal(count, err)
	}
}

func TestOneThatIsOwnedAgainWhenAskedAgainStays(t *testing.T) {
	root := t.TempDir()
	store(t, root, "one.test", "old")
	api := &storages{list: [][]dymmer.Storage{{abandoned("old", past)}, {}}}
	if count, err := purge(t, root, api, true).Run(context.Background()); err != nil || count != 0 || !here(root, "old") || api.confirmed != 0 {
		t.Fatal(count, err)
	}
}

func TestNothingIsDeletedWithoutTheSnapshotOrTheUsers(t *testing.T) {
	root := t.TempDir()
	store(t, root, "one.test", "old")
	list := [][]dymmer.Storage{{abandoned("old", past)}}
	p := purge(t, root, &storages{list: list}, true)
	p.Snapshot = func() error { return errors.New("no space") }
	if _, err := p.Run(context.Background()); err == nil || !here(root, "old") {
		t.Fatal(err)
	}
	p = purge(t, root, &storages{list: list}, true)
	p.UsersFile = filepath.Join(root, "missing")
	if _, err := p.Run(context.Background()); err == nil || !here(root, "old") {
		t.Fatal(err)
	}
}

func TestPathsThatLeadElsewhereAreRefused(t *testing.T) {
	for _, storage := range []dymmer.Storage{
		{ID: "1", Domain: "..", Key: "x", PurgeAfter: past},
		{ID: "2", Domain: "one.test", Key: "..", PurgeAfter: past},
		{ID: "3", Domain: "one.test", Key: "a/b", PurgeAfter: past},
		{ID: "4", Domain: "one.test", Key: "link", PurgeAfter: past},
		{ID: "5", Domain: "linked.test", Key: "old", PurgeAfter: past},
	} {
		root, elsewhere := t.TempDir(), t.TempDir()
		store(t, root, "one.test", "old")
		store(t, elsewhere, "x", "old")
		os.Symlink(filepath.Join(elsewhere, "x"), filepath.Join(root, "one.test", "link"))
		os.Symlink(filepath.Join(elsewhere, "x"), filepath.Join(root, "linked.test"))
		api := &storages{list: [][]dymmer.Storage{{storage}}}
		if _, err := purge(t, root, api, true).Run(context.Background()); err == nil || api.confirmed != 0 {
			t.Error(storage.Domain, storage.Key, err)
		}
		if !exists(filepath.Join(elsewhere, "x", "old")) || !here(root, "old") {
			t.Fatal(storage.Domain, storage.Key, "something was deleted")
		}
	}
}
