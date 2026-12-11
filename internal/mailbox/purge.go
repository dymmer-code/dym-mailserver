package mailbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

// StorageAPI is what the purge needs of Dymmer.
type StorageAPI interface {
	Storages(context.Context) (time.Time, []dymmer.Storage, error)
	Purged(context.Context, []string) error
}

// Purge deletes the mail of the mailboxes that are gone, once their time (by the clock of Dymmer) is up.
type Purge struct {
	API       StorageAPI
	MailRoot  string
	UsersFile string
	// Max is how many are deleted in one run.
	Max int
	// Apply deletes; without it nothing is changed.
	Apply    bool
	Snapshot func() error
	Log      func(string)
}

// Run gives how many storages were deleted and forgotten.
func (p Purge) Run(ctx context.Context) (int, error) {
	now, list, err := p.API.Storages(ctx)
	if err != nil {
		return 0, err
	}
	for _, s := range list {
		if !domainName.MatchString(s.Domain) || !storageKey.MatchString(s.Key) {
			return 0, errors.New("Dymmer sent a storage that is not valid: nothing is deleted")
		}
	}
	list = due(now, list)
	if len(list) == 0 {
		return 0, nil
	}
	homes, err := p.homes()
	if err != nil {
		return 0, err
	}
	var deleted []string
	snapshotted := false
	for _, s := range list {
		if len(deleted) >= p.Max {
			break
		}
		home := "/mail/" + s.Domain + "/" + s.Key
		if homes[home] {
			p.Log(fmt.Sprintf("not deleting %s (%s): a user has it as home", home, s.ID))
			continue
		}
		path, err := p.path(s)
		if err != nil {
			return len(deleted), fmt.Errorf("%s: %w", home, err)
		}
		// Asked again: it has to be still abandoned and due.
		freshNow, fresh, err := p.API.Storages(ctx)
		if err != nil {
			return len(deleted), err
		}
		if !slices.ContainsFunc(due(freshNow, fresh), func(f dymmer.Storage) bool { return f.ID == s.ID }) {
			p.Log(fmt.Sprintf("not deleting %s (%s): no longer abandoned and due", home, s.ID))
			continue
		}
		description := fmt.Sprintf("%s id=%s name=%q", home, s.ID, s.Name)
		if !p.Apply {
			p.Log("would delete " + description)
			continue
		}
		if exists(path) {
			if !snapshotted && p.Snapshot != nil {
				if err := p.Snapshot(); err != nil {
					return len(deleted), err
				}
				snapshotted = true
			}
			if err := os.RemoveAll(path); err != nil {
				return len(deleted), err
			}
			p.Log("deleted " + description)
		} else {
			p.Log("nothing was left, only forgetting " + description)
		}
		deleted = append(deleted, s.ID)
	}
	if len(deleted) == 0 {
		return 0, nil
	}
	return len(deleted), p.API.Purged(ctx, deleted)
}

// due are the ones whose time is up, the oldest first.
func due(now time.Time, list []dymmer.Storage) (result []dymmer.Storage) {
	for _, s := range list {
		if !now.Before(s.PurgeAfter) {
			result = append(result, s)
		}
	}
	slices.SortFunc(result, func(a, b dymmer.Storage) int {
		if order := a.PurgeAfter.Compare(b.PurgeAfter); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	return result
}

// homes are the directories the users of Dovecot have: the sixth field of each line.
func (p Purge) homes() (map[string]bool, error) {
	content, err := os.ReadFile(p.UsersFile)
	if err != nil {
		return nil, fmt.Errorf("the users cannot be read, nothing is deleted: %w", err)
	}
	homes := map[string]bool{}
	for line := range strings.Lines(string(content)) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if !strings.HasPrefix(line, "#") && len(fields) >= 6 && fields[5] != "" {
			homes[fields[5]] = true
		}
	}
	return homes, nil
}

// path is the directory of a storage, only if it is really there and not a link to somewhere else.
func (p Purge) path(s dymmer.Storage) (string, error) {
	root, err := filepath.EvalSymlinks(p.MailRoot)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, s.Domain, s.Key)
	for _, part := range []string{filepath.Dir(path), path} {
		info, err := os.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", errors.New("it is a link or not a directory: nothing is deleted")
		}
	}
	return path, nil
}
