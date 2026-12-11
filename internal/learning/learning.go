// Package learning gives the spam filter the corrections of the users: the messages they moved to or out of the
// spam folder, which wait in a directory, one file per message, named `spam.<10 letters>` or `ham.<10 letters>`.
package learning

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	defaultMaxBytes = 20 << 20
	defaultMaxAge   = 48 * time.Hour
	defaultBudget   = 45 * time.Second
)

var (
	name      = regexp.MustCompile(`^(spam|ham)\.[A-Za-z0-9]{10}$`)
	tooShort  = regexp.MustCompile(` contains less tokens than required for bayes classifier: \d+ < \d+$`)
	errStopAt = errors.New("training is not available: the queue is kept, in order, for the next run")
)

// Learner gives one message to the filter as `spam` or `ham`. True means it is done with (taken, or something no
// retry can change); false or an error means the filter cannot learn now and the queue has to wait.
type Learner func(kind string, data []byte) (bool, error)

// Queue is the directory of corrections and how to learn them.
type Queue struct {
	Dir string
	// Owner is the only user whose files are believed: whoever else can write there could feed the filter.
	Owner int
	Learn Learner
	Log   func(string)
	Now   func() time.Time
	// Budget is how long a run may take; MaxBytes and MaxAge limit what is kept. Zero is the default.
	Budget   time.Duration
	MaxBytes int64
	MaxAge   time.Duration
}

// Result says what a run did.
type Result struct {
	Learned, Discarded int
}

type entry struct {
	path  string
	name  string
	mtime int64
	inode uint64
}

func ids(info os.FileInfo) (uid int, links uint64, inode uint64) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, 0, 0
	}
	return int(stat.Uid), uint64(stat.Nlink), uint64(stat.Ino)
}

// Drain learns the corrections one by one, the oldest first, and stops at the first one that cannot be learned: a
// correction may reverse an earlier one, so none overtakes another. What is too old or too big is thrown away.
func (q Queue) Drain() (Result, error) {
	maxBytes, maxAge, budget := q.MaxBytes, q.MaxAge, q.Budget
	if maxBytes == 0 {
		maxBytes = defaultMaxBytes
	}
	if maxAge == 0 {
		maxAge = defaultMaxAge
	}
	if budget == 0 {
		budget = defaultBudget
	}
	var result Result
	started := q.Now()
	q.cleanTemporary(maxAge)

	files, err := os.ReadDir(q.Dir)
	if err != nil {
		return result, err
	}
	var items []entry
	for _, file := range files {
		if !name.MatchString(file.Name()) {
			continue
		}
		path := filepath.Join(q.Dir, file.Name())
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		uid, links, inode := ids(info)
		if !info.Mode().IsRegular() || uid != q.Owner || links != 1 {
			q.Log("ignoring an unsafe entry of the training queue")
			continue
		}
		items = append(items, entry{path, file.Name(), info.ModTime().UnixNano(), inode})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].mtime != items[j].mtime {
			return items[i].mtime < items[j].mtime
		}
		return items[i].name < items[j].name
	})

	for _, item := range items {
		if q.Now().Sub(started) >= budget {
			break
		}
		data, discarded, err := q.read(item, maxBytes, maxAge)
		if err != nil {
			return result, err
		}
		if discarded {
			result.Discarded++
			continue
		}
		done, err := q.Learn(strings.SplitN(item.name, ".", 2)[0], data)
		if err != nil {
			return result, fmt.Errorf("%w: %v", errStopAt, err)
		}
		if !done {
			return result, errStopAt
		}
		if info, err := os.Lstat(item.path); err != nil || func() bool { _, _, inode := ids(info); return inode != item.inode }() {
			return result, errors.New("a correction was replaced while it was learned: it is left for the next run")
		}
		if err := os.Remove(item.path); err != nil {
			return result, err
		}
		result.Learned++
	}
	return result, nil
}

// read opens an entry without following links and checks that it is still the file that was listed.
func (q Queue) read(item entry, maxBytes int64, maxAge time.Duration) (data []byte, discarded bool, err error) {
	file, err := os.OpenFile(item.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	uid, links, inode := ids(info)
	if !info.Mode().IsRegular() || inode != item.inode || uid != q.Owner || links != 1 {
		return nil, false, errors.New("a correction changed before it was learned: it is left for the next run")
	}
	if info.Size() > maxBytes || q.Now().Sub(info.ModTime()) > maxAge {
		if err := os.Remove(item.path); err != nil {
			return nil, false, err
		}
		q.Log("discarded a correction that is too big or too old")
		return nil, true, nil
	}
	data, err = io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, false, errors.New("a correction grew beyond the limit while it was read")
	}
	return data, false, nil
}

// cleanTemporary removes what an interrupted write left, once it is old; it never follows a link.
func (q Queue) cleanTemporary(maxAge time.Duration) {
	dir := filepath.Join(q.Dir, ".tmp")
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, file := range files {
		path := filepath.Join(dir, file.Name())
		info, err := os.Lstat(path)
		if err == nil && name.MatchString(file.Name()) && q.Now().Sub(info.ModTime()) > maxAge {
			os.Remove(path)
		}
	}
}

// Understood says whether the answer of rspamc (`-j`) to learning a message of that kind ends it: it was learned, it
// had been learned before, or it is too short to ever be, which no retry changes.
func Understood(kind string, answer []byte) (bool, error) {
	var reply struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(answer, &reply); err != nil {
		return false, errors.New("the answer of the filter is not what was expected")
	}
	switch {
	case reply.Success, strings.HasSuffix(reply.Error, " has been already learned as "+kind+", ignore it"), tooShort.MatchString(reply.Error):
		return true, nil
	}
	return false, nil
}
