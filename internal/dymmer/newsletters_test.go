package dymmer

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDepositNewsletterEvents(t *testing.T) {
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
	event := NewsletterEvent{Token: "t", Recipient: "ann@example.com", Outcome: "failed", DSN: "5.1.1", Response: "no", QueueID: "Q", At: "2026-12-11T10:00:00Z"}

	status, answer = 200, `{"status":"ok","applied":1,"ignored":0}`
	if err := client.DepositNewsletterEvents(context.Background(), []NewsletterEvent{event}); err != nil {
		t.Fatal(err)
	}
	want := `PUT /internal/v1/mail_servers/newsletter_events {"events":[{"token":"t","recipient":"ann@example.com","outcome":"failed","dsn":"5.1.1","response":"no","queue_id":"Q","at":"2026-12-11T10:00:00Z"}]}`
	if sent != want {
		t.Fatal(sent)
	}
	// an answer that is not "ok" is not believed
	answer = `{"status":"error"}`
	if err := client.DepositNewsletterEvents(context.Background(), []NewsletterEvent{event}); err == nil {
		t.Fatal("an error answer was accepted")
	}
	status, answer = 409, `{"status":"error","reason":"maintenance"}`
	if err := client.DepositNewsletterEvents(context.Background(), []NewsletterEvent{event}); !errors.Is(err, ErrMaintenance) {
		t.Fatal(err)
	}
}
