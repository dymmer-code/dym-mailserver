// Package certs obtains, renews and installs the certificates of a mail server.
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// LetsEncrypt is the directory used when none is configured.
const LetsEncrypt = acme.LetsEncryptURL

// DNS is where the validation records are written.
type DNS interface {
	CreateTXT(ctx context.Context, zone, host, value string, ttl int) (id string, err error)
	DeleteRecord(ctx context.Context, zone, id string) error
}

// ACME issues certificates validated by DNS-01.
type ACME struct {
	Directory string
	Email     string
	// Dir keeps the key of the account.
	Dir string
	DNS DNS
	// Zones gives the zone of the names whose record is not in their parent zone.
	Zones map[string]string
	// Visible says whether the record is already served; nil does not wait.
	Visible func(ctx context.Context, fqdn, value string) bool
	// Wait is between two looks for the record; there are 60.
	Wait time.Duration

	client *acme.Client
}

// Issue gets a certificate chain and its new key for the names.
func (a *ACME) Issue(ctx context.Context, names []string) (certPEM, keyPEM []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	client, err := a.account(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME account: %w", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, nil, fmt.Errorf("ACME order: %w", err)
	}
	for _, url := range order.AuthzURLs {
		if err := a.authorize(ctx, client, url); err != nil {
			return nil, nil, err
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, nil, fmt.Errorf("ACME order: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		return nil, nil, err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME certificate: %w", err)
	}
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyPEM, err = encodeKey(key)
	return certPEM, keyPEM, err
}

func (a *ACME) authorize(ctx context.Context, client *acme.Client, url string) error {
	authz, err := client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("ACME authorization: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}
	name := authz.Identifier.Value
	var challenge *acme.Challenge
	for _, offered := range authz.Challenges {
		if offered.Type == "dns-01" {
			challenge = offered
		}
	}
	if challenge == nil {
		return fmt.Errorf("%s: no DNS challenge is offered", name)
	}
	value, err := client.DNS01ChallengeRecord(challenge.Token)
	if err != nil {
		return err
	}
	// `_acme-challenge.<first label>` of the zone of the rest, unless the zone is given.
	label, zone, _ := strings.Cut(name, ".")
	if given := a.Zones[name]; given != "" {
		zone = given
	}
	host := "_acme-challenge." + label
	id, err := a.DNS.CreateTXT(ctx, zone, host, value, 60)
	if err != nil {
		return fmt.Errorf("%s: the validation record could not be written: %w", name, err)
	}
	defer func() {
		// Removed even if the context ran out. Dymmer only allows two at a time.
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = a.DNS.DeleteRecord(clean, zone, id)
	}()
	if err := a.propagated(ctx, host+"."+zone, value); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if _, err := client.Accept(ctx, challenge); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if _, err := client.WaitAuthorization(ctx, url); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (a *ACME) propagated(ctx context.Context, fqdn, value string) error {
	if a.Visible == nil {
		return nil
	}
	wait := a.Wait
	if wait == 0 {
		wait = 2 * time.Second
	}
	for range 60 {
		if a.Visible(ctx, fqdn, value) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return errors.New("the validation record did not reach every name server")
}

// Resolvers gives a Visible that asks every one of the servers for the record, at each of its addresses. An address
// that cannot be reached (an IPv6 one with no route, say) does not count while another one of that server answers.
func Resolvers(servers []string) func(context.Context, string, string) bool {
	if len(servers) == 0 {
		return nil
	}
	return visible(servers, net.DefaultResolver.LookupHost, lookupTXT)
}

func visible(servers []string, addresses func(context.Context, string) ([]string, error),
	ask func(context.Context, string, string) ([]string, error)) func(context.Context, string, string) bool {
	return func(ctx context.Context, fqdn, value string) bool {
		for _, server := range servers {
			found, err := addresses(ctx, server)
			if err != nil {
				return false
			}
			answered := false
			for _, address := range found {
				values, err := ask(ctx, address, fqdn)
				var dnsErr *net.DNSError
				if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
					continue
				}
				// Whoever answers has to have it, also when what it says is that there is nothing.
				if !slices.Contains(values, value) {
					return false
				}
				answered = true
			}
			if !answered {
				return false
			}
		}
		return true
	}
}

// lookupTXT asks the server at one address.
func lookupTXT(ctx context.Context, address, fqdn string) ([]string, error) {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, net.JoinHostPort(address, "53"))
	}}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	return resolver.LookupTXT(ctx, strings.TrimSuffix(fqdn, ".")+".")
}

// account loads the key of the account, or makes it and registers it.
func (a *ACME) account(ctx context.Context) (*acme.Client, error) {
	if a.client != nil {
		return a.client, nil
	}
	if err := os.MkdirAll(a.Dir, 0o700); err != nil {
		return nil, err
	}
	file := filepath.Join(a.Dir, "account.key")
	key, err := readKey(file)
	if errors.Is(err, fs.ErrNotExist) {
		fresh, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		content, err := encodeKey(fresh)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(file, content, 0o600); err != nil {
			return nil, err
		}
		key = fresh
	} else if err != nil {
		return nil, err
	}
	client := &acme.Client{Key: key, DirectoryURL: a.Directory, UserAgent: "dym-mailserver"}
	account := &acme.Account{}
	if a.Email != "" {
		account.Contact = []string{"mailto:" + a.Email}
	}
	if _, err := client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	a.client = client
	return client, nil
}

func encodeKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func readKey(file string) (crypto.Signer, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(content)
	if block == nil {
		return nil, fmt.Errorf("%s is not a key", file)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a key", file)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", file)
	}
	return key, nil
}

// Valid says whether a certificate has its key, covers the names and will still be good after `left`.
func Valid(certPEM, keyPEM []byte, names []string, left time.Duration) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return errors.New("the certificate and the key do not go together")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return errors.New("the certificate cannot be read")
	}
	for _, name := range names {
		if err := leaf.VerifyHostname(name); err != nil {
			return fmt.Errorf("the certificate does not cover %s", name)
		}
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Add(left).Before(leaf.NotAfter) {
		return errors.New("the certificate is not valid for long enough")
	}
	return nil
}
