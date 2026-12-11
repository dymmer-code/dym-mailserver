package dymmer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// NewsletterEvent is what happened to one message of a newsletter: the token names the message and the recipient is
// the one the list wrote to. Dymmer checks that the token, the recipient and the domain belong together.
type NewsletterEvent struct {
	Token     string `json:"token"`
	Recipient string `json:"recipient"`
	Outcome   string `json:"outcome"`
	DSN       string `json:"dsn"`
	Response  string `json:"response"`
	QueueID   string `json:"queue_id"`
	At        string `json:"at"`
}

// DepositNewsletterEvents gives Dymmer a batch of events. Only an answer that says "ok" counts as taken.
func (c *Client) DepositNewsletterEvents(ctx context.Context, events []NewsletterEvent) error {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	var answer struct {
		Status string `json:"status"`
	}
	if err := c.do(ctx, http.MethodPut, "/internal/v1/mail_servers/newsletter_events", body, &answer); err != nil {
		return err
	}
	if answer.Status != "ok" {
		return errors.New("Dymmer did not take the events")
	}
	return nil
}
