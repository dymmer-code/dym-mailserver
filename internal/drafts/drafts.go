// Package drafts turns an email into the draft of a campaign (backlog dymmer #567). Dymmer says which secret address
// each audience has and who may write to it. All the configuration of the mail server for it is written from here: the
// rule of Rspamd, which refuses anything else while the mail is being sent, and the map of Postfix, which delivers what
// is accepted to one mailbox. From there it is handed to Dymmer and removed.
//
// Rspamd marks what it accepts with a seal only the two of us know: should it be down and Postfix take a message
// unchecked, it is thrown away here.
package drafts

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/files"
	"github.com/dymmer-code/dym-mailserver/internal/mailbox"
)

const (
	maxPerRun  = 20
	maxMessage = 1 << 20
)

var (
	draftAddress = regexp.MustCompile(`^draft\+[0-9a-f]{16}@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	writer       = regexp.MustCompile("^[a-z0-9!#$%&'*+/=?^_`{|}~.\\-]+@[a-z0-9.\\-]+$")
)

// API is what the collector needs of Dymmer.
type API interface {
	DraftAddresses(context.Context) ([]dymmer.DraftAddress, error)
	DepositDraft(context.Context, dymmer.Draft) (string, error)
}

// Collector keeps what the server accepts and hands over what arrived.
type Collector struct {
	API     API
	Doveadm mailbox.Doveadm
	// Mailbox receives what Rspamd accepted.
	Mailbox string
	// RspamdDir is the configuration of Rspamd, where the rule and its map go; PostfixMap is compiled by Postfix.
	RspamdDir, PostfixMap, SealFile string
	// RspamdInside is RspamdDir as Rspamd sees it.
	RspamdInside string
	// Load makes Rspamd load the rule, ReloadRules has it read its rules again, Alias has Postfix deliver what its map
	// says.
	Load        func(line string) (bool, error)
	ReloadRules func() error
	Alias       func(changed bool) error
	DryRun      bool
	Log         func(string)
}

// Result is what a run did.
type Result struct{ Addresses, Deposited, Discarded int }

// Run writes what has to be accepted and then takes what arrived.
func (c Collector) Run(ctx context.Context) (Result, error) {
	var result Result
	seal, err := c.seal()
	if err != nil {
		return result, err
	}
	if result.Addresses, err = c.configure(ctx, seal); err != nil {
		return result, err
	}
	if c.DryRun {
		return result, nil
	}
	err = c.collect(ctx, seal, &result)
	return result, err
}

func (c Collector) seal() (string, error) {
	content, err := os.ReadFile(c.SealFile)
	if err == nil {
		if seal := strings.TrimSpace(string(content)); len(seal) == 32 {
			return seal, nil
		}
		return "", fmt.Errorf("the seal (%s) is not what it should be", c.SealFile)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	seal := hex.EncodeToString(random)
	if c.DryRun {
		return seal, nil
	}
	return seal, files.Replace(c.SealFile, seal+"\n", 0o600)
}

// configure writes both maps, or nothing if a single value is not acceptable.
func (c Collector) configure(ctx context.Context, seal string) (int, error) {
	addresses, err := c.API.DraftAddresses(ctx)
	if err != nil {
		return 0, err
	}
	slices.SortFunc(addresses, func(a, b dymmer.DraftAddress) int { return strings.Compare(a.Address, b.Address) })

	var rules, aliases strings.Builder
	fmt.Fprintf(&rules, "seal %s\ncollector %s\n", seal, c.Mailbox)
	for _, a := range addresses {
		if !draftAddress.MatchString(a.Address) || len(a.Senders) == 0 {
			return 0, errors.New("Dymmer sent an address for drafts that is not valid")
		}
		// Each pair of address written from and login allowed to
		var pairs []string
		for _, sender := range a.Senders {
			if !writer.MatchString(sender.Address) || len(sender.Logins) == 0 {
				return 0, errors.New("Dymmer sent a writer of drafts that is not valid")
			}
			for _, login := range sender.Logins {
				if !writer.MatchString(login) {
					return 0, errors.New("Dymmer sent a login of a writer of drafts that is not an address")
				}
				pairs = append(pairs, sender.Address+":"+login)
			}
		}
		fmt.Fprintf(&rules, "%s %s\n", a.Address, strings.Join(pairs, ","))
		fmt.Fprintf(&aliases, "%s\t%s\n", a.Address, c.Mailbox)
	}
	if c.DryRun {
		return len(addresses), nil
	}

	// Rspamd judges before Postfix delivers.
	if err := c.installRule(rules.String()); err != nil {
		return 0, err
	}
	changed, err := files.Update(c.PostfixMap, aliases.String(), 0o644)
	if err != nil {
		return 0, err
	}
	if err := c.Alias(changed); err != nil {
		// Written again, and applied, the next time
		return 0, errors.Join(err, os.Remove(c.PostfixMap))
	}
	return len(addresses), nil
}

func (c Collector) collect(ctx context.Context, seal string, result *Result) error {
	output, err := c.Doveadm("search", "-u", c.Mailbox, "mailbox", "INBOX", "ALL")
	if err != nil {
		return fmt.Errorf("the mailbox of the drafts could not be searched: %w", err)
	}
	words := strings.Fields(string(output))
	for i := 0; i+1 < len(words) && i/2 < maxPerRun; i += 2 {
		if err := c.take(ctx, seal, words[i+1], result); err != nil {
			return err
		}
	}
	return nil
}

func (c Collector) take(ctx context.Context, seal, uid string, result *Result) error {
	raw, err := c.Doveadm("fetch", "-u", c.Mailbox, "text", "mailbox", "INBOX", "uid", uid)
	if err != nil {
		return fmt.Errorf("message %s could not be read: %w", uid, err)
	}
	message := strings.TrimLeft(strings.TrimPrefix(string(raw), "text:"), "\r\n")

	draft, mark, err := parse(message)
	switch {
	case len(message) > maxMessage:
		c.Log("a message for a draft is too big: thrown away")
		result.Discarded++
	case err != nil || subtle.ConstantTimeCompare([]byte(mark), []byte(seal)) != 1:
		c.Log("a message that Rspamd did not accept is in the mailbox of the drafts: thrown away")
		result.Discarded++
	default:
		_, err := c.API.DepositDraft(ctx, draft)
		var refused *dymmer.Refused
		switch {
		case errors.As(err, &refused):
			c.Log("Dymmer refused a draft for " + draft.Address + ": " + refused.Reason)
			result.Discarded++
		case err != nil:
			return err
		default:
			result.Deposited++
		}
	}
	if _, err := c.Doveadm("expunge", "-u", c.Mailbox, "mailbox", "INBOX", "uid", uid); err != nil {
		return fmt.Errorf("message %s could not be removed: %w", uid, err)
	}
	return nil
}
