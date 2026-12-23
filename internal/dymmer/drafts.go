package dymmer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

const draftsPath = "/internal/v1/mail_servers/newsletter_drafts"

// DraftAddress is the secret address of an audience and the addresses it may be written from.
type DraftAddress struct {
	Address string        `json:"address"`
	Senders []DraftSender `json:"senders"`
}

// DraftSender is an address that may write, and who can sign in to send as it.
type DraftSender struct {
	Address string   `json:"address"`
	Logins  []string `json:"logins"`
}

// Draft is an email that becomes the draft of a campaign.
type Draft struct {
	Address string `json:"address"`
	Sender  string `json:"sender"`
	Subject string `json:"subject"`
	HTML    string `json:"html"`
	Text    string `json:"text"`
	ID      string `json:"id"`
}

// DraftAddresses gives what the server has to accept.
func (c *Client) DraftAddresses(ctx context.Context) ([]DraftAddress, error) {
	var answer struct {
		Status    string          `json:"status"`
		Addresses *[]DraftAddress `json:"addresses"`
	}
	if err := c.get(ctx, draftsPath, &answer); err != nil {
		return nil, err
	}
	// An answer without the list is not an empty list: it would take every address away.
	if answer.Status != "ok" || answer.Addresses == nil {
		return nil, errors.New("Dymmer did not give the addresses for drafts")
	}
	return *answer.Addresses, nil
}

// DepositDraft gives Dymmer an email and says whether it made a draft or already had it.
func (c *Client) DepositDraft(ctx context.Context, draft Draft) (string, error) {
	body, err := json.Marshal(draft)
	if err != nil {
		return "", err
	}
	var answer struct {
		Status string `json:"status"`
		Result string `json:"result"`
	}
	if err := c.do(ctx, http.MethodPost, draftsPath, body, &answer); err != nil {
		return "", err
	}
	if answer.Status != "ok" {
		return "", errors.New("Dymmer did not take the draft")
	}
	return answer.Result, nil
}
