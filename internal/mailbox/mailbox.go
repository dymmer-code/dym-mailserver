// Package mailbox looks after the mail kept for each mailbox: how much it takes, what expires and what is left of
// the mailboxes that are gone.
package mailbox

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Doveadm runs one command of doveadm and gives its output.
type Doveadm func(args ...string) ([]byte, error)

// Command runs a program and gives its output.
type Command func(name string, args ...string) ([]byte, error)

var (
	domainName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)
	// Without `*` nor `?`, which doveadm reads as several users, nor a leading `-`, which it reads as an option.
	address    = regexp.MustCompile("^[A-Za-z0-9!#$%&'’+/=^_`{|}~.][A-Za-z0-9!#$%&'’+/=^_`{|}~.\\-]*@[A-Za-z0-9.\\-]+$")
	storageKey = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+\-]{0,127}$`)
)

func checkAddresses(emails []string) error {
	seen := map[string]bool{}
	for _, email := range emails {
		_, domain, _ := strings.Cut(email, "@")
		if len(email) > 320 || !address.MatchString(email) || !domainName.MatchString(domain) || seen[email] {
			return fmt.Errorf("Dymmer sent an address that is not valid or is repeated")
		}
		seen[email] = true
	}
	return nil
}

// Snapshot gives what takes a ZFS snapshot of the dataset of the mail before something is deleted, and keeps the
// last `keep` of its own. Without a dataset it gives nil.
func Snapshot(run Command, dataset, prefix string, keep int, now func() time.Time) func() error {
	if dataset == "" {
		return nil
	}
	const zfs = "/sbin/zfs"
	own := regexp.MustCompile(`^` + regexp.QuoteMeta(dataset+"@"+prefix) + `\d{8}T\d{6}Z$`)
	return func() error {
		name := dataset + "@" + prefix + now().UTC().Format("20060102T150405Z")
		if _, err := run(zfs, "snapshot", name); err != nil {
			return fmt.Errorf("the snapshot could not be made, nothing is deleted: %w", err)
		}
		list, err := run(zfs, "list", "-H", "-t", "snapshot", "-o", "name", "-s", "creation", "-r", dataset)
		if err != nil {
			return err
		}
		var ours []string
		for _, line := range strings.Fields(string(list)) {
			if own.MatchString(line) {
				ours = append(ours, line)
			}
		}
		for _, old := range ours[:max(len(ours)-keep, 0)] {
			if _, err := run(zfs, "destroy", old); err != nil {
				return err
			}
		}
		return nil
	}
}
