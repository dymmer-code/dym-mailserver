package dymmer

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDepositDMARC(t *testing.T) {
	var sent, answer string
	var status int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = r.Method + " " + r.URL.Path + " " + string(body)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer server.Close()
	client, err := New(server.URL, "secret", "test")
	if err != nil {
		t.Fatal(err)
	}
	report := Report{Domain: "one.test", ReportID: "7", Rows: []Row{{SourceIP: "192.0.2.1", Count: 2, AuthDKIM: []AuthResult{}, AuthSPF: []AuthResult{}}}}

	status, answer = 200, `{"status":"ok","results":[{"result":"accepted"}]}`
	results, err := client.DepositDMARC(context.Background(), []Report{report})
	if err != nil || len(results) != 1 || results[0].Result != "accepted" {
		t.Fatal(results, err)
	}
	for _, part := range []string{`PUT /internal/v1/mail_servers/dmarc_reports {"reports":[{`, `"reporter_email":null`, `"signer":null`,
		`"verified":false`, `"auth_dkim":[]`, `"header_from":null`} {
		if !strings.Contains(sent, part) {
			t.Fatal("missing", part, "in", sent)
		}
	}

	// an answer that does not speak of every report is not believed
	answer = `{"status":"ok","results":[]}`
	if _, err := client.DepositDMARC(context.Background(), []Report{report}); err == nil {
		t.Fatal("a short answer was accepted")
	}
	status, answer = 409, `{"status":"error","reason":"maintenance"}`
	if _, err := client.DepositDMARC(context.Background(), []Report{report}); !errors.Is(err, ErrMaintenance) {
		t.Fatal(err)
	}
}
