package mailbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MailboxList is where the mailboxes of this server are.
type MailboxList interface {
	Mailboxes(context.Context) ([]string, error)
}

// Retention expires what was saved long ago in some folders (Spam and Trash) of every mailbox.
type Retention struct {
	API     MailboxList
	Doveadm Doveadm
	// Folders are the exact names; none of them may be INBOX nor a pattern.
	Folders []string
	Days    int
	// Apply expires; without it nothing is changed.
	Apply    bool
	Snapshot func() error
	Now      func() time.Time
}

// Expired is what was found (and, when applying, expired).
type Expired struct {
	Mailboxes, Folders, Messages int
	Bytes                        int64
	// Failed are the mailboxes left alone, with why.
	Failed []string
}

type entry struct{ email, folder string }

// Run goes through every mailbox. One that fails is left whole and does not stop the others.
func (r Retention) Run(ctx context.Context) (Expired, error) {
	var result Expired
	if r.Days < 1 || len(r.Folders) == 0 {
		return result, errors.New("retention needs its folders and a number of days")
	}
	for _, folder := range r.Folders {
		if folder == "" || strings.EqualFold(folder, "INBOX") || strings.ContainsAny(folder, "*%?\\/\r\n\x00") {
			return result, fmt.Errorf("%q is not a folder that may expire", folder)
		}
	}
	emails, err := r.API.Mailboxes(ctx)
	if err != nil {
		return result, err
	}
	if err := checkAddresses(emails); err != nil {
		return result, err
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	cutoff := strconv.FormatInt(now().Unix()-int64(r.Days)*86400, 10)
	result.Mailboxes = len(emails)

	var entries []entry
	for _, email := range emails {
		found, err := r.candidates(email, cutoff, &result)
		if err != nil {
			result.Failed = append(result.Failed, email+": "+err.Error())
			continue
		}
		entries = append(entries, found...)
	}
	if r.Apply && len(entries) > 0 {
		if err := r.expire(entries, cutoff, &result); err != nil {
			return result, err
		}
	}
	if len(result.Failed) > 0 {
		return result, fmt.Errorf("%d mailboxes were left alone", len(result.Failed))
	}
	return result, nil
}

func (r Retention) candidates(email, cutoff string, result *Expired) ([]entry, error) {
	output, err := r.Doveadm("-f", "json", "mailbox", "status", "-u", email, "messages", "*")
	if err != nil {
		return nil, err
	}
	var folders []struct {
		Mailbox string `json:"mailbox"`
	}
	if err := json.Unmarshal(output, &folders); err != nil {
		return nil, errors.New("doveadm did not give the folders as expected")
	}
	existing := map[string]bool{}
	for _, folder := range folders {
		existing[folder.Mailbox] = true
	}
	var found []entry
	var messages int
	var size int64
	for _, folder := range r.Folders {
		if !existing[folder] {
			continue
		}
		output, err := r.Doveadm("-f", "json", "fetch", "-u", email, "uid size.virtual", "mailbox", folder, "savedbefore", cutoff)
		if err != nil {
			return nil, err
		}
		var matches []struct {
			UID  string `json:"uid"`
			Size string `json:"size.virtual"`
		}
		if len(strings.TrimSpace(string(output))) > 0 {
			if err := json.Unmarshal(output, &matches); err != nil {
				return nil, errors.New("doveadm did not give the messages as expected")
			}
		}
		for _, match := range matches {
			length, errSize := strconv.ParseInt(match.Size, 10, 64)
			if _, errUID := strconv.ParseUint(match.UID, 10, 64); errUID != nil || errSize != nil {
				return nil, errors.New("doveadm did not give the messages as expected")
			}
			size += length
		}
		if len(matches) > 0 {
			messages += len(matches)
			found = append(found, entry{email, folder})
		}
	}
	// Counted only once the whole mailbox could be read.
	result.Folders += len(found)
	result.Messages += messages
	result.Bytes += size
	return found, nil
}

func (r Retention) expire(entries []entry, cutoff string, result *Expired) error {
	if r.Snapshot != nil {
		if err := r.Snapshot(); err != nil {
			return err
		}
	}
	var expunged []string
	for _, e := range entries {
		if _, err := r.Doveadm("expunge", "-u", e.email, "mailbox", e.folder, "savedbefore", cutoff); err != nil {
			result.Failed = append(result.Failed, e.email+": "+err.Error())
			continue
		}
		if len(expunged) == 0 || expunged[len(expunged)-1] != e.email {
			expunged = append(expunged, e.email)
		}
	}
	// Expunge drops the references; purge frees the messages nobody references.
	for _, email := range expunged {
		if _, err := r.Doveadm("purge", "-u", email); err != nil {
			result.Failed = append(result.Failed, email+": "+err.Error())
		}
	}
	return nil
}
