package maps

import (
	"strings"
	"testing"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

func identity(name string, change ...func(*dymmer.Identity)) dymmer.Identity {
	id := dymmer.Identity{Username: name, Enabled: true}
	for _, f := range change {
		f(&id)
	}
	return id
}

func password(h string) func(*dymmer.Identity) {
	return func(i *dymmer.Identity) { i.PasswordHash = h }
}

func mailbox(key string) func(*dymmer.Identity) {
	return func(i *dymmer.Identity) {
		i.Mailbox = &struct {
			StorageKey string `json:"storage_key"`
		}{key}
	}
}

func forward(to ...string) func(*dymmer.Identity) {
	return func(i *dymmer.Identity) {
		i.Forwarding = &struct {
			Destination []string `json:"destination"`
		}{to}
	}
}

func sends(as ...string) func(*dymmer.Identity) {
	return func(i *dymmer.Identity) { i.Authorizations = as }
}

func TestRender(t *testing.T) {
	files, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": {
		identity("ann", password("$1$abc"), mailbox("k1"), sends("ann@one.test", "info@one.test")),
		identity("old", password("h2"), mailbox("")),
		identity("smtp", password("h3"), sends("smtp@one.test")),
		identity("fw", forward("a@x.test", "b+c@y.test")),
		identity("off", password("h4"), mailbox("k4"), func(i *dymmer.Identity) { i.Enabled = false }),
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		Users: UsersHeader +
			"ann@one.test:$1$abc::::/mail/one.test/k1::\n" +
			"old@one.test:h2::::/mail/one.test/old::\n" +
			"smtp@one.test:h3::::/nonexistent::\n",
		MailboxDomains: "one.test\tOK\n",
		MailboxMaps:    "ann@one.test\tOK\nold@one.test\tOK\n",
		AliasMaps:      "fw@one.test\ta@x.test,b+c@y.test\n",
		SenderMaps:     "ann@one.test\tann@one.test,info@one.test\nsmtp@one.test\tsmtp@one.test\n",
	}
	for name, content := range want {
		if files[name] != content {
			t.Errorf("%s:\n%q\nwant\n%q", name, files[name], content)
		}
	}
}

func TestNothingFromOutsideAddsLinesOrFields(t *testing.T) {
	for name, id := range map[string]dymmer.Identity{
		"user newline":    identity("a\nroot@x.test", password("h")),
		"user colon":      identity("a:b", password("h")),
		"hash colon":      identity("ann", password("h:0:0")),
		"hash newline":    identity("ann", password("h\nx@one.test:y::::/mail/one.test/z::")),
		"hash space":      identity("ann", password("h proxy=y")),
		"key traversal":   identity("ann", password("h"), mailbox("../two.test")),
		"key dot":         identity("ann", password("h"), mailbox(".hidden")),
		"key colon":       identity("ann", password("h"), mailbox("k:0")),
		"destination nl":  identity("fw", forward("a@x.test\nroot\tevil@x.test")),
		"destination two": identity("fw", forward("a@x.test,evil@x.test")),
		"sender space":    identity("ann", sends("a@x.test b@y.test")),
		"not an address":  identity("fw", forward("|/bin/sh")),
	} {
		if _, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": {id}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, domain := range []string{"", "one", "a b.test", "../x.test", "x.test\ny.test"} {
		if _, err := Render([]string{domain}, nil); err == nil {
			t.Errorf("domain %q accepted", domain)
		}
	}
}

func TestNoTwoShareAnAddressOrAMailbox(t *testing.T) {
	for _, ids := range [][]dymmer.Identity{
		{identity("ann", password("h")), identity("ann", password("h"))},
		{identity("ann", password("h"), mailbox("k")), identity("bob", password("h"), mailbox("k"))},
	} {
		_, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": ids})
		if err == nil {
			t.Errorf("accepted %+v", ids)
		} else if strings.Contains(err.Error(), "h::") {
			t.Error("the error repeats a row")
		}
	}
}

func TestAcceptsEveryAddressDymmerAccepts(t *testing.T) {
	odd := "a.!#$%&’*+/=?^_`{|}~-z@x-1.test"
	files, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": {identity("fw", forward(odd))}})
	if err != nil || files[AliasMaps] != "fw@one.test\t"+odd+"\n" {
		t.Fatalf("%q %v", files[AliasMaps], err)
	}
}

// A name that is empty is the catch-all of the domain: Postfix writes it as `@domain`.
func TestTheCatchAllOfADomainIsOnlyAnAlias(t *testing.T) {
	files, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": {
		identity("", forward("info@one.test"), sends("info@one.test")), identity("info", password("h"), mailbox("k")),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if files[AliasMaps] != "@one.test\tinfo@one.test\n" || files[SenderMaps] != "@one.test\tinfo@one.test\n" {
		t.Fatalf("%q %q", files[AliasMaps], files[SenderMaps])
	}
	if files[Users] != UsersHeader+"info@one.test:h::::/mail/one.test/k::\n" || files[MailboxMaps] != "info@one.test\tOK\n" {
		t.Fatalf("the catch-all is a user or a mailbox: %q %q", files[Users], files[MailboxMaps])
	}
	for name, id := range map[string]dymmer.Identity{
		"with a password": identity("", password("h")), "with a mailbox": identity("", mailbox("k")),
	} {
		if _, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": {id}}); err == nil {
			t.Errorf("a catch-all %s was accepted", name)
		}
	}
	if _, err := Render([]string{"one.test"}, map[string][]dymmer.Identity{"one.test": {identity("", forward("a@x.test")), identity("", forward("b@x.test"))}}); err == nil {
		t.Error("two catch-alls were accepted")
	}
}
