package dymmer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func server(t *testing.T, status int, body string) (*Client, *[]*http.Request) {
	t.Helper()
	var requests []*http.Request
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r)
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	c, err := New(s.URL, "s3cret", "test")
	if err != nil {
		t.Fatal(err)
	}
	return c, &requests
}

func TestDomainsSendsTheSecretAndReadsTheList(t *testing.T) {
	c, requests := server(t, 200, `{"status":"ok","domains":["one.test","two.test"]}`)
	domains, err := c.Domains(context.Background())
	if err != nil || strings.Join(domains, ",") != "one.test,two.test" {
		t.Fatalf("got %v, %v", domains, err)
	}
	r := (*requests)[0]
	if r.URL.Path != "/internal/v1/mail_servers/domains" || r.Header.Get("Authorization") != "Bearer s3cret" {
		t.Fatalf("unexpected request %s %q", r.URL.Path, r.Header.Get("Authorization"))
	}
	if r.Header.Get("User-Agent") != "dym-mailserver/test" {
		t.Fatalf("user agent %q", r.Header.Get("User-Agent"))
	}
}

func TestMaintenanceIsSaid(t *testing.T) {
	c, _ := server(t, 200, `{"status":"maintenance","domains":[]}`)
	if _, err := c.Domains(context.Background()); err != ErrMaintenance {
		t.Fatalf("got %v", err)
	}
	c, _ = server(t, 409, `{"status":"error","reason":"maintenance"}`)
	if _, err := c.Identities(context.Background(), "one.test"); err != ErrMaintenance {
		t.Fatalf("got %v", err)
	}
}

func TestAnythingElseIsAnErrorThatDoesNotRepeatTheAnswer(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{500, "boom-hash"}, {401, "boom-hash"}, {200, "boom-hash"}, {200, `{"status":"boom-hash"}`}, {200, `{"status":"ok"}`},
	} {
		c, _ := server(t, tc.status, tc.body)
		_, err := c.Domains(context.Background())
		if err == nil || strings.Contains(err.Error(), "boom-hash") {
			t.Errorf("%d %s: got %v", tc.status, tc.body, err)
		}
		_, err = c.Identities(context.Background(), "one.test")
		if err == nil || strings.Contains(err.Error(), "boom-hash") {
			t.Errorf("identities %d %s: got %v", tc.status, tc.body, err)
		}
	}
}

func TestIdentities(t *testing.T) {
	c, requests := server(t, 200, `{"status":"ok","identities":[{"username":"ann","enabled":true,"password_hash":"h",
		"mailbox":{"storage_key":"k1"},"forwarding":{"destination":["a@b.test"]},"authorizations":["ann@one.test"]}]}`)
	ids, err := c.Identities(context.Background(), "one.test")
	if err != nil || len(ids) != 1 {
		t.Fatalf("got %v, %v", ids, err)
	}
	id := ids[0]
	if id.Username != "ann" || !id.Enabled || id.PasswordHash != "h" || id.Mailbox.StorageKey != "k1" ||
		id.Forwarding.Destination[0] != "a@b.test" || id.Authorizations[0] != "ann@one.test" {
		t.Fatalf("got %+v", id)
	}
	if (*requests)[0].URL.Path != "/internal/v1/mail_servers/domains/one.test/identities" {
		t.Fatal((*requests)[0].URL.Path)
	}
}

func TestTheSecretOnlyTravelsOverHTTPSAndIsNotRedirected(t *testing.T) {
	if _, err := New("http://example.com", "s", "test"); err == nil {
		t.Fatal("plain http accepted")
	}
	if _, err := New("https://example.com", "", "test"); err == nil {
		t.Fatal("empty secret accepted")
	}
	c, requests := server(t, 302, "")
	if _, err := c.Domains(context.Background()); err == nil || len(*requests) != 1 {
		t.Fatalf("redirect followed: %v %d", err, len(*requests))
	}
}
