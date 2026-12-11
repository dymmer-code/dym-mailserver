package certs

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/acmefake"
)

// zones is a fake of the records of Dymmer.
type zones struct {
	mu      sync.Mutex
	records map[string]string // id -> fqdn
	made    []string
	deleted int
	refuse  error
}

func newZones() *zones { return &zones{records: map[string]string{}} }

func (z *zones) CreateTXT(_ context.Context, zone, host, value string, _ int) (string, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.refuse != nil {
		return "", z.refuse
	}
	id := strconv.Itoa(len(z.made))
	z.records[id] = host + "." + zone
	z.made = append(z.made, host+" in "+zone)
	return id, nil
}

func (z *zones) DeleteRecord(_ context.Context, _, id string) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.records, id)
	z.deleted++
	return nil
}

func (z *zones) published(fqdn string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, name := range z.records {
		if name == fqdn {
			return true
		}
	}
	return false
}

func acmeFor(t *testing.T, z *zones, server *acmefake.Server) *ACME {
	t.Helper()
	return &ACME{
		Directory: server.Directory(), Email: "a@one.test", Dir: filepath.Join(t.TempDir(), "acme"), DNS: z,
		Visible: func(_ context.Context, fqdn, _ string) bool { return z.published(fqdn) },
	}
}

func TestIssuesACertificateAndCleansTheChallenges(t *testing.T) {
	z := newZones()
	server := acmefake.New(z.published)
	defer server.Close()
	a := acmeFor(t, z, server)

	cert, key, err := a.Issue(context.Background(), []string{"mail.one.test", "smtp.one.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Valid(cert, key, []string{"mail.one.test", "smtp.one.test"}, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if strings.Join(z.made, ",") != "_acme-challenge.mail in one.test,_acme-challenge.smtp in one.test" || z.deleted != 2 || len(z.records) != 0 {
		t.Fatal(z.made, z.deleted, z.records)
	}
	// The account is kept for the next time.
	if _, _, err := a.Issue(context.Background(), []string{"mail.one.test"}); err != nil {
		t.Fatal(err)
	}
}

func TestADelegatedZoneIsUsedForItsName(t *testing.T) {
	z := newZones()
	server := acmefake.New(func(string) bool { return true })
	defer server.Close()
	a := acmeFor(t, z, server)
	a.Zones = map[string]string{"mx.example.test": "dyn.test"}
	a.Visible = nil
	if _, _, err := a.Issue(context.Background(), []string{"mx.example.test"}); err != nil {
		t.Fatal(err)
	}
	if z.made[0] != "_acme-challenge.mx in dyn.test" {
		t.Fatal(z.made)
	}
}

func TestARecordThatNeverShowsUpFailsAndIsRemoved(t *testing.T) {
	z := newZones()
	server := acmefake.New(z.published)
	defer server.Close()
	a := acmeFor(t, z, server)
	a.Visible = func(context.Context, string, string) bool { return false }
	a.Wait = time.Millisecond
	if _, _, err := a.Issue(context.Background(), []string{"mail.one.test"}); err == nil {
		t.Fatal("no error")
	}
	if z.deleted != 1 || server.Issued != 0 {
		t.Fatal(z.deleted, server.Issued)
	}
}

func TestARefusedRecordFails(t *testing.T) {
	z := newZones()
	z.refuse = errors.New("forbidden")
	server := acmefake.New(z.published)
	defer server.Close()
	if _, _, err := acmeFor(t, z, server).Issue(context.Background(), []string{"mail.one.test"}); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatal(err)
	}
}
