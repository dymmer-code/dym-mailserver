package dymmer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMailboxesAreTheListOfTheServer(t *testing.T) {
	c, requests := server(t, 200, `{"status":"ok","mailboxes":["ann@one.test"]}`)
	boxes, err := c.Mailboxes(context.Background())
	if err != nil || len(boxes) != 1 || (*requests)[0].URL.Path != "/internal/v1/mail_servers/usage" {
		t.Fatal(boxes, err)
	}
	for _, body := range []string{`{"status":"ok"}`, `{"status":"maintenance","mailboxes":[]}`} {
		c, _ := server(t, 200, body)
		if _, err := c.Mailboxes(context.Background()); err == nil {
			t.Error(body, "gave no error")
		}
	}
}

func TestReportUsageSendsOneMeasurement(t *testing.T) {
	var got map[string]any
	var method string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &got)
		w.Write([]byte(`{"status":"ok","updated":1,"unchanged":0}`))
	}))
	defer s.Close()
	c, _ := New(s.URL, "s", "test")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := c.ReportUsage(context.Background(), at, []Usage{{Email: "ann@one.test", Bytes: 0}}); err != nil {
		t.Fatal(err)
	}
	row := got["mailboxes"].([]any)[0].(map[string]any)
	if method != http.MethodPut || got["measured_at"] != "2026-01-02T03:04:05Z" || row["used_bytes"] != float64(0) {
		t.Fatal(method, got)
	}
	short, _ := server(t, 200, `{"status":"ok","updated":0,"unchanged":0}`)
	if err := short.ReportUsage(context.Background(), at, []Usage{{Email: "ann@one.test"}}); err == nil {
		t.Fatal("an acknowledgement of fewer mailboxes was accepted")
	}
}

const id = "0b2f6c1e-7a44-4b7e-9a39-0d7a4f5a1c11"

func TestStoragesComeWithTheClockOfDymmer(t *testing.T) {
	c, _ := server(t, 200, `{"status":"ok","server_time":"2026-03-01T00:00:00Z","storages":[{"id":"`+id+`",`+
		`"domain":"one.test","storage_key":"ann","name":"ann","purge_after":"2026-02-01T00:00:00.5Z"}]}`)
	now, storages, err := c.Storages(context.Background())
	if err != nil || len(storages) != 1 || !storages[0].PurgeAfter.Before(now) || storages[0].Key != "ann" {
		t.Fatal(now, storages, err)
	}
	for _, body := range []string{
		`{"status":"ok","storages":[]}`,
		`{"status":"ok","server_time":"2026-03-01T00:00:00Z"}`,
		`{"status":"ok","server_time":"2026-03-01T00:00:00Z","storages":[{"id":"x","domain":"one.test","storage_key":"a"}]}`,
	} {
		c, _ := server(t, 200, body)
		if _, _, err := c.Storages(context.Background()); err == nil {
			t.Error(body, "gave no error")
		}
	}
}

func TestPurgedFailsIfDymmerStillOwnsOne(t *testing.T) {
	c, requests := server(t, 200, `{"status":"ok","purged":["`+id+`"],"stale":[],"unknown":[]}`)
	if err := c.Purged(context.Background(), []string{id}); err != nil {
		t.Fatal(err)
	}
	if r := (*requests)[0]; r.Method != http.MethodPut || r.URL.Path != "/internal/v1/mail_servers/storages/purged" {
		t.Fatal(r.Method, r.URL.Path)
	}
	c, _ = server(t, 200, `{"status":"ok","stale":["`+id+`"]}`)
	if err := c.Purged(context.Background(), []string{id}); err == nil {
		t.Fatal("a stale one was ignored")
	}
}
