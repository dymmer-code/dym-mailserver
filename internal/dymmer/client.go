// Package dymmer reads what a mail server may know from Dymmer, with the secret of its profile.
package dymmer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrMaintenance means that Dymmer has this server in maintenance: nothing may be changed.
var ErrMaintenance = errors.New("this mail server is in maintenance in Dymmer")

const maxAnswer = 32 << 20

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

// get never puts the body of an answer in an error: it may hold password hashes.
func (c *Client) get(ctx context.Context, path string, into any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.secret)
	request.Header.Set("User-Agent", c.agent)
	request.Header.Set("Accept", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("Dymmer could not be reached: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusConflict:
		return ErrMaintenance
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
