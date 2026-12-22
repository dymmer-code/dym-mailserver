// Package dymmer reads what a mail server may know from Dymmer, with the secret of its profile.
package dymmer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ErrMaintenance means that Dymmer has this server in maintenance: nothing may be changed.
var ErrMaintenance = errors.New("this mail server is in maintenance in Dymmer")

const maxAnswer = 32 << 20

var reason = regexp.MustCompile(`^[a-z_]{1,40}$`)

type Client struct {
	base, secret, agent string
	http                *http.Client
}

type Identity struct {
	Username     string `json:"username"`
	Enabled      bool   `json:"enabled"`
	PasswordHash string `json:"password_hash"`
	Mailbox      *struct {
		StorageKey string `json:"storage_key"`
	} `json:"mailbox"`
	Forwarding *struct {
		Destination []string `json:"destination"`
	} `json:"forwarding"`
	Authorizations []string `json:"authorizations"`
}

// New refuses to send the secret in the clear: plain http is only accepted for this host itself.
func New(base, secret, version string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid address of Dymmer: %q", base)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname())) {
		return nil, fmt.Errorf("the address of Dymmer has to be https: %q", base)
	}
	if secret == "" {
		return nil, errors.New("no secret of the mail server profile: run this as `dym mailserver`, after `dym host mail register`")
	}
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{strings.TrimSuffix(base, "/"), secret, "dym-mailserver/" + version, client}, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// Domains are the ones assigned to this server.
func (c *Client) Domains(ctx context.Context) ([]string, error) {
	var answer struct {
		Status  string    `json:"status"`
		Domains *[]string `json:"domains"`
	}
	if err := c.get(ctx, "/internal/v1/mail_servers/domains", &answer); err != nil {
		return nil, err
	}
	if answer.Status == "maintenance" {
		return nil, ErrMaintenance
	}
	if answer.Status != "ok" || answer.Domains == nil {
		return nil, errors.New("Dymmer did not answer the domains as expected")
	}
	return *answer.Domains, nil
}

// Identities are the ones of a domain assigned to this server, password hashes included.
func (c *Client) Identities(ctx context.Context, domain string) ([]Identity, error) {
	var answer struct {
		Status     string      `json:"status"`
		Identities *[]Identity `json:"identities"`
	}
	if err := c.get(ctx, "/internal/v1/mail_servers/domains/"+url.PathEscape(domain)+"/identities", &answer); err != nil {
		return nil, err
	}
	if answer.Status != "ok" || answer.Identities == nil {
		return nil, fmt.Errorf("Dymmer did not answer the identities of %s as expected", domain)
	}
	return *answer.Identities, nil
}

// Record is a DNS record of a zone assigned to this server.
type Record struct {
	ID      string `json:"id"`
	Content struct {
		Value string `json:"value"`
	} `json:"content"`
}

// Records are the ones of a host and a type in a zone. No answer is an error, never "there is none".
func (c *Client) Records(ctx context.Context, zone, host, kind string) ([]Record, error) {
	var answer struct {
		Status  string    `json:"status"`
		Records *[]Record `json:"records"`
	}
	query := url.Values{"host": {host}, "type": {kind}}
	if err := c.get(ctx, "/internal/v1/mail_servers/zones/"+url.PathEscape(zone)+"/records?"+query.Encode(), &answer); err != nil {
		return nil, err
	}
	if answer.Status != "ok" || answer.Records == nil {
		return nil, fmt.Errorf("Dymmer did not answer the records of %s as expected", zone)
	}
	return *answer.Records, nil
}

// CreateTXT publishes a record. Dymmer decides what a mail server may write and never replaces a DKIM key.
func (c *Client) CreateTXT(ctx context.Context, zone, host, value string, ttl int) (string, error) {
	body, err := json.Marshal(map[string]any{"record": map[string]any{
		"type": "TXT", "host": host, "time_to_live": ttl, "content": map[string]string{"value": value},
	}})
	if err != nil {
		return "", err
	}
	var answer struct {
		Status string `json:"status"`
		ID     string `json:"id"`
	}
	if err := c.do(ctx, http.MethodPost, "/internal/v1/mail_servers/zones/"+url.PathEscape(zone)+"/records", body, &answer); err != nil {
		return "", err
	}
	if answer.Status != "ok" || answer.ID == "" {
		return "", fmt.Errorf("Dymmer did not confirm the record of %s", zone)
	}
	return answer.ID, nil
}

// DeleteRecord removes a record this server created.
func (c *Client) DeleteRecord(ctx context.Context, zone, id string) error {
	var answer struct {
		Status string `json:"status"`
	}
	path := "/internal/v1/mail_servers/zones/" + url.PathEscape(zone) + "/records/" + url.PathEscape(id)
	if err := c.do(ctx, http.MethodDelete, path, nil, &answer); err != nil {
		return err
	}
	if answer.Status != "ok" {
		return fmt.Errorf("Dymmer did not confirm the removal of a record of %s", zone)
	}
	return nil
}

// get never puts the body of an answer in an error: it may hold password hashes.
func (c *Client) get(ctx context.Context, path string, into any) error {
	return c.do(ctx, http.MethodGet, path, nil, into)
}

func (c *Client) do(ctx context.Context, method, path string, send []byte, into any) error {
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(send))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.secret)
	request.Header.Set("User-Agent", c.agent)
	request.Header.Set("Accept", "application/json")
	if send != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("Dymmer could not be reached: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated:
	case http.StatusConflict:
		return conflict(response.Body, path)
	case http.StatusUnprocessableEntity:
		return refused(response.Body, path)
	default:
		return fmt.Errorf("Dymmer answered %d to %s", response.StatusCode, path)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	if err != nil || len(body) > maxAnswer {
		return fmt.Errorf("the answer to %s could not be read", path)
	}
	if json.Unmarshal(body, into) != nil {
		return fmt.Errorf("the answer to %s is not what was expected", path)
	}
	return nil
}

// Refused is Dymmer not taking what was sent: sending it again would not help.
type Refused struct{ Path, Reason string }

func (r *Refused) Error() string {
	return fmt.Sprintf("Dymmer answered %d to %s", http.StatusUnprocessableEntity, r.Path)
}

func refused(body io.Reader, path string) error {
	var answer struct {
		Reason string `json:"reason"`
	}
	content, _ := io.ReadAll(io.LimitReader(body, 4096))
	if json.Unmarshal(content, &answer) != nil || !reason.MatchString(answer.Reason) {
		answer.Reason = ""
	}
	return &Refused{Path: path, Reason: answer.Reason}
}

// A conflict is maintenance unless Dymmer names another reason; only a word of its own is repeated.
func conflict(body io.Reader, path string) error {
	var answer struct {
		Reason string `json:"reason"`
	}
	content, _ := io.ReadAll(io.LimitReader(body, 4096))
	if json.Unmarshal(content, &answer) != nil || !reason.MatchString(answer.Reason) || answer.Reason == "maintenance" {
		return ErrMaintenance
	}
	return fmt.Errorf("Dymmer refused %s: %s", path, answer.Reason)
}
