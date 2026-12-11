package mailbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const (
	// maxBytes is the largest mailbox Dymmer accepts.
	maxBytes = 1 << 50
	// batch is how many mailboxes Dymmer takes at once.
	batch = 1000
)

// UsageAPI is what the measurement needs of Dymmer.
type UsageAPI interface {
	Mailboxes(context.Context) ([]string, error)
	ReportUsage(context.Context, time.Time, []dymmer.Usage) error
}

// Usage measures the logical size of every mailbox (as Dovecot counts it, not what it takes on disk) and reports it:
// all of them or none, as a missing one would look like an empty one.
type Usage struct {
	API     UsageAPI
	Doveadm Doveadm
	// MailRoot is where `/mail/<domain>/<key>` is from here.
	MailRoot string
	DryRun   bool
}

// Run gives how many mailboxes were measured and their bytes.
func (u Usage) Run(ctx context.Context) (count int, total int64, err error) {
	emails, err := u.API.Mailboxes(ctx)
	if err != nil || len(emails) == 0 {
		return 0, 0, err
	}
	if err := checkAddresses(emails); err != nil {
		return 0, 0, err
	}
	at := time.Now()
	rows := make([]dymmer.Usage, 0, len(emails))
	for _, email := range emails {
		size, err := u.measure(email)
		if err != nil {
			return 0, 0, fmt.Errorf("nothing is reported, %s could not be measured: %w", email, err)
		}
		rows = append(rows, dymmer.Usage{Email: email, Bytes: size})
		total += size
	}
	if u.DryRun {
		return len(rows), total, nil
	}
	for part := range slices.Chunk(rows, batch) {
		if err := u.API.ReportUsage(ctx, at, part); err != nil {
			return 0, 0, err
		}
	}
	return len(rows), total, nil
}

func (u Usage) measure(email string) (int64, error) {
	// Doveadm would make a missing store and answer a false zero.
	output, err := u.Doveadm("user", "-f", "home", email)
	if err != nil {
		return 0, err
	}
	parts := strings.Split(strings.TrimSpace(string(output)), "/")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "mail" || !domainName.MatchString(parts[2]) || !storageKey.MatchString(parts[3]) {
		return 0, errors.New("it has no home")
	}
	index := filepath.Join(u.MailRoot, parts[2], parts[3], "storage", "dovecot.map.index")
	if !exists(index) && !exists(index+".log") {
		return 0, errors.New("its mail store is missing")
	}
	output, err = u.Doveadm("-f", "json", "mailbox", "status", "-u", email, "messages vsize", "*")
	if err != nil {
		return 0, err
	}
	return totalBytes(output)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func totalBytes(output []byte) (total int64, err error) {
	var folders []struct {
		Mailbox  string `json:"mailbox"`
		Messages string `json:"messages"`
		VSize    string `json:"vsize"`
	}
	invalid := errors.New("doveadm did not give the sizes as expected")
	if json.Unmarshal(output, &folders) != nil {
		return 0, invalid
	}
	seen := map[string]bool{}
	for _, folder := range folders {
		messages, errMessages := strconv.ParseInt(folder.Messages, 10, 64)
		size, errSize := strconv.ParseInt(folder.VSize, 10, 64)
		if folder.Mailbox == "" || seen[folder.Mailbox] || errMessages != nil || errSize != nil ||
			messages < 0 || size < 0 || (messages == 0) != (size == 0) || size > maxBytes-total {
			return 0, invalid
		}
		seen[folder.Mailbox] = true
		total += size
	}
	if !seen["INBOX"] {
		return 0, invalid
	}
	return total, nil
}
