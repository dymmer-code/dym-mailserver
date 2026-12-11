package dkim

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

type dns struct {
	values  []string
	err     error
	created []string
	// ignore makes a creation that does not show up afterwards.
	ignore bool
}

func (d *dns) Records(context.Context, string, string, string) (records []dymmer.Record, err error) {
	for _, value := range d.values {
		var record dymmer.Record
		record.Content.Value = value
		records = append(records, record)
	}
	return records, d.err
}

func (d *dns) CreateTXT(_ context.Context, zone, host, value string, ttl int) (string, error) {
	d.created = append(d.created, zone+" "+host+" "+value)
	if !d.ignore {
		d.values = append(d.values, value)
	}
	return "id", nil
}

func keys(t *testing.T, d *dns) Keys {
	t.Helper()
	return Keys{DNS: d, Dir: t.TempDir()}
}

func path(k Keys) string { return filepath.Join(k.Dir, "one.test.mail.key") }

func existing(t *testing.T, file string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// The form of `rspamadm dkim_keygen` and old tools.
	content := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(file, content, 0o600); err != nil {
		t.Fatal(err)
	}
	public, err := Public(file)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func TestANewDomainGetsAKeyAndItsRecord(t *testing.T) {
	d := &dns{}
	k := keys(t, d)
	done, err := k.Reconcile(context.Background(), "one.test")
	if err != nil || done == "" {
		t.Fatal(done, err)
	}
	info, err := os.Stat(path(k))
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatal(info.Mode(), err)
	}
	public, err := Public(path(k))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.created) != 1 || d.created[0] != "one.test mail._domainkey v=DKIM1; k=rsa; p="+public {
		t.Fatal(d.created)
	}
	done, err = k.Reconcile(context.Background(), "one.test")
	if err != nil || done != "" || len(d.created) != 1 {
		t.Fatal("the second run did something", done, err)
	}
	if left, _ := os.ReadDir(k.Dir); len(left) != 1 {
		t.Fatal("temporary files left", left)
	}
}

func TestAnExistingKeyIsPublishedAndKeepsItsContent(t *testing.T) {
	d := &dns{}
	k := keys(t, d)
	public := existing(t, path(k))
	before, _ := os.ReadFile(path(k))
	if _, err := k.Reconcile(context.Background(), "one.test"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path(k))
	info, _ := os.Stat(path(k))
	if string(before) != string(after) || info.Mode().Perm() != 0o640 || !strings.HasSuffix(d.created[0], public) {
		t.Fatal(d.created, info.Mode())
	}
}

func TestNothingIsReplaced(t *testing.T) {
	for name, tc := range map[string]struct {
		values []string
		key    bool
	}{
		"record without key": {[]string{"v=DKIM1; k=rsa; p=AAAA"}, false},
		"another key":        {[]string{"v=DKIM1; k=rsa; p=AAAA"}, true},
		"revoked":            {[]string{"v=DKIM1; p="}, true},
		"two records":        {[]string{"v=DKIM1; p=A", "v=DKIM1; p=B"}, true},
		"repeated tag":       {[]string{"v=DKIM1; p=A; p=B"}, true},
		"another type":       {[]string{"v=DKIM1; k=ed25519; p=A"}, true},
	} {
		d := &dns{values: tc.values}
		k := keys(t, d)
		var before []byte
		if tc.key {
			existing(t, path(k))
			before, _ = os.ReadFile(path(k))
		}
		_, err := k.Reconcile(context.Background(), "one.test")
		after, _ := os.ReadFile(path(k))
		if err == nil || len(d.created) != 0 || string(before) != string(after) {
			t.Errorf("%s: %v %v", name, err, d.created)
		}
	}
}

func TestARecordWrittenWithSpacesMatches(t *testing.T) {
	d := &dns{}
	k := keys(t, d)
	public := existing(t, path(k))
	d.values = []string{"v=DKIM1;k=rsa; p=" + public[:100] + " " + public[100:] + ";"}
	if _, err := k.Reconcile(context.Background(), "one.test"); err != nil || len(d.created) != 0 {
		t.Fatal(err, d.created)
	}
}

func TestAFailedLookupCreatesNothing(t *testing.T) {
	d := &dns{err: errors.New("down")}
	k := keys(t, d)
	if _, err := k.Reconcile(context.Background(), "one.test"); err == nil || len(d.created) != 0 {
		t.Fatal(err)
	}
	if _, err := os.Stat(path(k)); err == nil {
		t.Fatal("a key was made without knowing the records")
	}
}

func TestARecordThatDoesNotShowUpIsAFailure(t *testing.T) {
	k := keys(t, &dns{ignore: true})
	if _, err := k.Reconcile(context.Background(), "one.test"); err == nil {
		t.Fatal("no error")
	}
}

func TestDryRunOnlyTells(t *testing.T) {
	d := &dns{}
	k := keys(t, d)
	k.DryRun = true
	done, err := k.Reconcile(context.Background(), "one.test")
	if err != nil || done == "" || len(d.created) != 0 {
		t.Fatal(done, err)
	}
	if left, _ := os.ReadDir(k.Dir); len(left) != 0 {
		t.Fatal("a dry run wrote", left)
	}
}

func TestImport(t *testing.T) {
	source := filepath.Join(t.TempDir(), "original.key")
	public := existing(t, source)

	d := &dns{}
	k := keys(t, d)
	if err := k.Import(context.Background(), "one.test", source); err == nil {
		t.Fatal("imported without a record to match")
	}
	d.values = []string{"v=DKIM1; p=" + public}
	if err := k.Import(context.Background(), "one.test", source); err != nil {
		t.Fatal(err)
	}
	if got, err := Public(path(k)); err != nil || got != public {
		t.Fatal(got, err)
	}
	// A different one already installed stays.
	other := existing(t, path(k))
	if err := k.Import(context.Background(), "one.test", source); err == nil {
		t.Fatal("replaced")
	}
	if got, _ := Public(path(k)); got != other || len(d.created) != 0 {
		t.Fatal("the installed key changed")
	}
}

func TestOnlyADomainNameReachesTheDirectory(t *testing.T) {
	k := keys(t, &dns{})
	for _, domain := range []string{"../x.test", "a/b.test", "", "one"} {
		if _, err := k.Reconcile(context.Background(), domain); err == nil {
			t.Errorf("%q accepted", domain)
		}
	}
}

func TestTheKeyBelongsToTheSignerBeforeItIsPublished(t *testing.T) {
	d := &dns{}
	k := keys(t, d)
	var owned []string
	k.Own = func(file string) error { owned = append(owned, file); return errors.New("no such user") }
	if _, err := k.Reconcile(context.Background(), "one.test"); err == nil || len(d.created) != 0 {
		t.Fatal(err, d.created)
	}
	if len(owned) != 1 || owned[0] != path(k) {
		t.Fatal(owned)
	}
	k.Own = nil
	if _, err := k.Reconcile(context.Background(), "one.test"); err != nil || len(d.created) != 1 {
		t.Fatal("not recovered", err)
	}
}
