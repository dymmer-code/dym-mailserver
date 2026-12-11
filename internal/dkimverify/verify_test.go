package dkimverify

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

// The fixture was signed by github.com/emersion/go-msgauth, with a signature that expired on 2026-01-10.
func fixture(t *testing.T) ([]byte, func(string) ([]string, error)) {
	t.Helper()
	message, err := os.ReadFile("testdata/report.eml")
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile("testdata/key.txt")
	if err != nil {
		t.Fatal(err)
	}
	return message, func(name string) ([]string, error) {
		if name != "sel._domainkey.google.com" {
			t.Fatal("asked for", name)
		}
		return []string{strings.TrimSpace(string(key))}, nil
	}
}

func check(t *testing.T, message []byte, options *VerifyOptions) *Verification {
	t.Helper()
	all, err := VerifyWithOptions(bytes.NewReader(message), options)
	if err != nil || len(all) != 1 {
		t.Fatal(len(all), err)
	}
	return all[0]
}

func TestASignatureIsJudgedAsOfTheGivenTime(t *testing.T) {
	message, dns := fixture(t)
	then := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	if v := check(t, message, &VerifyOptions{LookupTXT: dns, Time: then}); v.Err != nil || v.Domain != "google.com" {
		t.Fatal(v.Domain, v.Err)
	}
	for _, late := range []time.Time{time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), {}} {
		if v := check(t, message, &VerifyOptions{LookupTXT: dns, Time: late}); v.Err == nil || !strings.Contains(v.Err.Error(), "expired") {
			t.Fatal(late, v.Err)
		}
	}
}

func TestAChangedMessageIsNotVerified(t *testing.T) {
	message, dns := fixture(t)
	then := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	for old, changed := range map[string]string{"Report attached": "Report forged!!", "Subject: Report": "Subject: Forged"} {
		forged := bytes.Replace(message, []byte(old), []byte(changed), 1)
		if v := check(t, forged, &VerifyOptions{LookupTXT: dns, Time: then}); v.Err == nil {
			t.Fatal("verified with", changed)
		}
	}
}
