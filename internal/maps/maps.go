// Package maps turns the identities of Dymmer into the files of Dovecot and Postfix. What comes from outside is
// checked before it is written: no value may add a line or a field to a file, or leave its directory.
package maps

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

// The names of the files.
const (
	Users          = "users"
	MailboxDomains = "virtual_mailbox_domains"
	MailboxMaps    = "virtual_mailbox_maps"
	AliasMaps      = "virtual_alias_maps"
	SenderMaps     = "sender_login_maps"
)

// Collector is the mailbox the plugin keeps for itself when none is given: the drafts of the campaigns written by
// email arrive there. `.internal` is nobody's domain, and no password matches its hash.
const Collector = "drafts@collector.internal"

const (
	collectorDomain = "collector.internal"
	collectorUser   = Collector + ":!::::/mail/" + collectorDomain + "/drafts::\n"
)

// AddCollector gives the server the mailbox of Collector.
func AddCollector(files map[string]string) {
	files[Users] += collectorUser
	files[MailboxDomains] += collectorDomain + "\tOK\n"
	files[MailboxMaps] += Collector + "\tOK\n"
}

// WithoutCollector is the users file without that mailbox, which is nobody's account.
func WithoutCollector(users string) string {
	return strings.Replace(users, collectorUser, "", 1)
}

// PostfixMaps are the files Postfix compiles.
var PostfixMaps = []string{MailboxDomains, MailboxMaps, AliasMaps, SenderMaps}

const (
	UsersHeader = "# user@domain:password:uid:gid:(gecos):home:(shell):extra_fields\n"
	noHome      = "/nonexistent"
)

var (
	domainName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)
	userName   = regexp.MustCompile(`^[A-Za-z0-9_.+\-]+$`)
	// A hash is printable ASCII without the separator of the passwd-file or blanks.
	hash = regexp.MustCompile(`^[!-9;-~]+$`)
	// The way the database of Dymmer accepts a key: no slash, no leading dot.
	storageKey = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+\-]{0,127}$`)
	// The same characters Dymmer accepts before the @: no blank, comma or line break among them.
	address = regexp.MustCompile("^[A-Za-z0-9!#$%&'’*+/=?^_`{|}~.\\-]+@[A-Za-z0-9.\\-]+$")
)

// Render gives the content of every file, or nothing if a single value is not acceptable.
func Render(domains []string, identities map[string][]dymmer.Identity) (map[string]string, error) {
	var users, mailboxDomains, mailboxes, aliases, senders strings.Builder
	users.WriteString(UsersHeader)
	seen, homes := map[string]bool{}, map[string]bool{}

	for _, domain := range domains {
		if !domainName.MatchString(domain) {
			return nil, fmt.Errorf("invalid domain %q", domain)
		}
		fmt.Fprintf(&mailboxDomains, "%s\tOK\n", domain)

		for _, id := range identities[domain] {
			if !id.Enabled {
				continue
			}
			// An empty name is the catch-all of the domain, written `@domain`: it can only forward and authorize.
			catchAll := id.Username == ""
			if !catchAll && !userName.MatchString(id.Username) {
				return nil, fmt.Errorf("invalid user name in %s: %q", domain, id.Username)
			}
			who := id.Username + "@" + domain
			if catchAll && (id.PasswordHash != "" || id.Mailbox != nil) {
				return nil, fmt.Errorf("the catch-all of %s has a password or a mailbox", domain)
			}
			if seen[strings.ToLower(who)] {
				return nil, fmt.Errorf("%s is repeated", who)
			}
			seen[strings.ToLower(who)] = true

			home := noHome
			if id.Mailbox != nil {
				key := id.Mailbox.StorageKey
				if key == "" {
					key = id.Username
				}
				if !storageKey.MatchString(key) {
					return nil, fmt.Errorf("invalid mailbox directory of %s", who)
				}
				home = "/mail/" + domain + "/" + key
				if homes[home] {
					return nil, fmt.Errorf("%s shares its mailbox directory", who)
				}
				homes[home] = true
				fmt.Fprintf(&mailboxes, "%s\tOK\n", who)
			}

			if id.PasswordHash != "" {
				if !hash.MatchString(id.PasswordHash) {
					return nil, fmt.Errorf("invalid password hash of %s", who)
				}
				fmt.Fprintf(&users, "%s:%s::::%s::\n", who, id.PasswordHash, home)
			}

			if id.Forwarding != nil {
				if err := list(&aliases, who, id.Forwarding.Destination); err != nil {
					return nil, err
				}
			}
			if len(id.Authorizations) > 0 {
				if err := list(&senders, who, id.Authorizations); err != nil {
					return nil, err
				}
			}
		}
	}

	return map[string]string{
		Users:          users.String(),
		MailboxDomains: mailboxDomains.String(),
		MailboxMaps:    mailboxes.String(),
		AliasMaps:      aliases.String(),
		SenderMaps:     senders.String(),
	}, nil
}

func list(into *strings.Builder, who string, addresses []string) error {
	if len(addresses) == 0 {
		return nil
	}
	for _, a := range addresses {
		if !address.MatchString(a) {
			return fmt.Errorf("invalid address listed by %s", who)
		}
	}
	fmt.Fprintf(into, "%s\t%s\n", who, strings.Join(addresses, ","))
	return nil
}
