package dymmer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecordsAsksForAHostAndAType(t *testing.T) {
	c, requests := server(t, 200, `{"status":"ok","records":[{"id":"r1","content":{"value":"v=DKIM1"}}]}`)
	records, err := c.Records(context.Background(), "one.test", "mail._domainkey", "TXT")
	if err != nil || len(records) != 1 || records[0].Content.Value != "v=DKIM1" {
		t.Fatalf("%+v %v", records, err)
	}
	r := (*requests)[0]
	if r.URL.Path != "/internal/v1/mail_servers/zones/one.test/records" || r.URL.RawQuery != "host=mail._domainkey&type=TXT" {
		t.Fatal(r.URL.String())
	}
}

func TestNoAnswerIsNeverNoRecord(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{{404, ""}, {500, ""}, {200, `{"status":"ok"}`}, {200, `{"records":[]}`}} {
		c, _ := server(t, tc.status, tc.body)
		if _, err := c.Records(context.Background(), "one.test", "h", "TXT"); err == nil {
			t.Errorf("%d %s gave no error", tc.status, tc.body)
		}
	}
}

func TestCreateTXT(t *testing.T) {
	var got map[string]map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &got)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(201)
		w.Write([]byte(`{"status":"ok","id":"r9"}`))
	}))
	defer s.Close()
	c, _ := New(s.URL, "s", "test")
	if id, err := c.CreateTXT(context.Background(), "one.test", "mail._domainkey", "v=DKIM1; p=x", 3600); err != nil || id != "r9" {
		t.Fatal(id, err)
	}
	record := got["record"]
	if record["type"] != "TXT" || record["host"] != "mail._domainkey" || record["time_to_live"] != float64(3600) ||
		record["content"].(map[string]any)["value"] != "v=DKIM1; p=x" {
		t.Fatalf("%v", got)
	}
}

func TestARefusedCreationSaysWhy(t *testing.T) {
	c, _ := server(t, 409, `{"status":"error","reason":"maintenance"}`)
	if _, err := c.CreateTXT(context.Background(), "one.test", "h", "v", 60); err != ErrMaintenance {
		t.Fatal(err)
	}
	c, _ = server(t, 409, `{"status":"error","reason":"conflict"}`)
	if _, err := c.CreateTXT(context.Background(), "one.test", "h", "v", 60); err == nil || err == ErrMaintenance || !strings.Contains(err.Error(), "conflict") {
		t.Fatal(err)
	}
}

func TestDeleteRecord(t *testing.T) {
	c, requests := server(t, 200, `{"status":"ok"}`)
	if err := c.DeleteRecord(context.Background(), "one.test", "r9"); err != nil {
		t.Fatal(err)
	}
	r := (*requests)[0]
	if r.Method != http.MethodDelete || r.URL.Path != "/internal/v1/mail_servers/zones/one.test/records/r9" {
		t.Fatal(r.Method, r.URL.Path)
	}
}
