package dymmer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"
)

// Usage is how much one mailbox takes.
type Usage struct {
	Email string `json:"email"`
	Bytes int64  `json:"used_bytes"`
}

// Storage is the mail of a mailbox nobody owns any more, which may be deleted from PurgeAfter on.
type Storage struct {
	ID         string    `json:"id"`
	Domain     string    `json:"domain"`
	Key        string    `json:"storage_key"`
	Name       string    `json:"name"`
	PurgeAfter time.Time `json:"purge_after"`
}

var storageID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Mailboxes are the addresses whose mail this server keeps.
func (c *Client) Mailboxes(ctx context.Context) ([]string, error) {
	var answer struct {
		Status    string    `json:"status"`
		Mailboxes *[]string `json:"mailboxes"`
	}
	if err := c.get(ctx, "/internal/v1/mail_servers/usage", &answer); err != nil {
		return nil, err
	}
	if answer.Status != "ok" || answer.Mailboxes == nil {
		return nil, errors.New("Dymmer did not answer the mailboxes as expected")
	}
	return *answer.Mailboxes, nil
}

// ReportUsage sends one measurement of some mailboxes.
func (c *Client) ReportUsage(ctx context.Context, at time.Time, mailboxes []Usage) error {
	body, err := json.Marshal(map[string]any{"measured_at": at.UTC().Format(time.RFC3339Nano), "mailboxes": mailboxes})
	if err != nil {
		return err
	}
	var answer struct {
		Status    string `json:"status"`
		Updated   int    `json:"updated"`
		Unchanged int    `json:"unchanged"`
	}
	if err := c.do(ctx, http.MethodPut, "/internal/v1/mail_servers/usage", body, &answer); err != nil {
		return err
	}
	if answer.Status != "ok" || answer.Updated+answer.Unchanged != len(mailboxes) {
		return errors.New("Dymmer did not confirm the whole measurement")
	}
	return nil
}

// Storages are the abandoned ones, with the clock of Dymmer: it says when each may go, never the one of this host.
func (c *Client) Storages(ctx context.Context) (now time.Time, storages []Storage, err error) {
	var answer struct {
		Status     string     `json:"status"`
		ServerTime time.Time  `json:"server_time"`
		Storages   *[]Storage `json:"storages"`
	}
	if err := c.get(ctx, "/internal/v1/mail_servers/storages", &answer); err != nil {
		return time.Time{}, nil, err
	}
	unexpected := errors.New("Dymmer did not answer the storages as expected")
	if answer.Status != "ok" || answer.Storages == nil || answer.ServerTime.IsZero() {
		return time.Time{}, nil, unexpected
	}
	for _, storage := range *answer.Storages {
		if !storageID.MatchString(storage.ID) || storage.PurgeAfter.IsZero() {
			return time.Time{}, nil, unexpected
		}
	}
	return answer.ServerTime, *answer.Storages, nil
}

// Purged tells Dymmer that the mail of these storages is gone.
func (c *Client) Purged(ctx context.Context, ids []string) error {
	body, err := json.Marshal(map[string]any{"purged": ids})
	if err != nil {
		return err
	}
	var answer struct {
		Status string   `json:"status"`
		Stale  []string `json:"stale"`
	}
	if err := c.do(ctx, http.MethodPut, "/internal/v1/mail_servers/storages/purged", body, &answer); err != nil {
		return err
	}
	if answer.Status != "ok" {
		return errors.New("Dymmer did not confirm the deletions")
	}
	if len(answer.Stale) > 0 {
		return errors.New("Dymmer says that some of these were not abandoned any more, and their mail is gone: restore it from the snapshot")
	}
	return nil
}

// Communications are the templates of the notices as Dymmer gave them, to be installed as they came.
func (c *Client) Communications(ctx context.Context) ([]byte, error) {
	var body json.RawMessage
	if err := c.get(ctx, "/internal/v1/mail_servers/communications", &body); err != nil {
		return nil, err
	}
	return body, nil
}
