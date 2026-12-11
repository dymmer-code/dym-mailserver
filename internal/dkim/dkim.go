// Package dkim keeps one DKIM key for each domain and its record in Dymmer. A published key is never replaced: a
// record without its key, or with another one, is left as it is and reported.
package dkim

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const (
	selector = "mail"
	host     = selector + "._domainkey"
	ttl      = 3600
	mode     = fs.FileMode(0o640)
)

var domainName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)

// DNS is where the records are.
type DNS interface {
	Records(ctx context.Context, zone, host, kind string) ([]dymmer.Record, error)
	CreateTXT(ctx context.Context, zone, host, value string, ttl int) (string, error)
}

type Keys struct {
	DNS DNS
	// Dir holds `<domain>.mail.key`, where the signer reads them.
	Dir string
	// Own gives a key file to whoever signs; nil leaves its owner.
	Own    func(file string) error
	DryRun bool
}

func (k Keys) file(domain string) string { return filepath.Join(k.Dir, domain+"."+selector+".key") }

// Reconcile makes the key and the record of a domain agree, making what is missing. It says what it did, or would
// do in a dry run; nothing if all was in place.
func (k Keys) Reconcile(ctx context.Context, domain string) (string, error) {
	if !domainName.MatchString(domain) {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	// A failed lookup must never be taken as a missing record.
	records, err := k.DNS.Records(ctx, domain, host, "TXT")
	if err != nil {
		return "", err
	}
	var done []string
	file := k.file(domain)
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		if len(records) > 0 {
			return "", errors.New("there is a DKIM record but no private key: import the original key")
		}
		if k.DryRun {
			return "would make a key and publish its record", nil
		}
		content, err := generate()
		if err != nil {
			return "", err
		}
		if err := k.install(file, content); err != nil {
			return "", err
		}
		done = append(done, "key made")
	} else if err != nil {
		return "", err
	}
	public, err := Public(file)
	if err != nil {
		return "", err
	}
	if len(records) > 0 {
		if err := matches(records, public); err != nil {
			return "", err
		}
	}
	if k.DryRun {
		if len(records) == 0 {
			done = append(done, "would publish its record")
		}
		return strings.Join(done, ", "), nil
	}
	// The signer has to be able to read the key before the world is told about it.
	if err := k.give(file); err != nil {
		return "", err
	}
	if len(records) == 0 {
		if err := k.publish(ctx, domain, public); err != nil {
			return "", err
		}
		done = append(done, "record published")
	}
	return strings.Join(done, ", "), nil
}

// Import installs the original key of a domain whose record already exists and matches it.
func (k Keys) Import(ctx context.Context, domain, source string) error {
	if !domainName.MatchString(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	public, err := Public(source)
	if err != nil {
		return err
	}
	records, err := k.DNS.Records(ctx, domain, host, "TXT")
	if err != nil {
		return err
	}
	if err := matches(records, public); err != nil {
		return err
	}
	file := k.file(domain)
	switch installed, err := Public(file); {
	case errors.Is(err, fs.ErrNotExist):
		content, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		if err := k.install(file, content); err != nil {
			return err
		}
	case err != nil:
		return err
	case installed != public:
		return errors.New("a different private key is installed: it is not replaced")
	}
	return k.give(file)
}

func (k Keys) publish(ctx context.Context, domain, public string) error {
	// Looked up again just before writing: nothing is ever updated or deleted.
	records, err := k.DNS.Records(ctx, domain, host, "TXT")
	if err != nil {
		return err
	}
	if len(records) == 0 {
		if _, err := k.DNS.CreateTXT(ctx, domain, host, "v=DKIM1; k=rsa; p="+public, ttl); err != nil {
			return err
		}
		if records, err = k.DNS.Records(ctx, domain, host, "TXT"); err != nil {
			return err
		}
	}
	return matches(records, public)
}

func (k Keys) give(file string) error {
	if err := os.Chmod(file, mode); err != nil {
		return err
	}
	if k.Own == nil {
		return nil
	}
	if err := k.Own(file); err != nil {
		return fmt.Errorf("the key could not be given to the signer: %w", err)
	}
	return nil
}

// install writes a key where there is none: it never overwrites.
func (k Keys) install(file string, content []byte) error {
	if err := os.MkdirAll(k.Dir, 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(k.Dir, ".key-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	defer temporary.Close()
	if _, err := temporary.Write(content); err != nil {
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	// A link fails if the name is taken, which a rename would not.
	return os.Link(temporary.Name(), file)
}

func generate() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Public gives the public key of a private RSA key file, as it goes in the `p=` of the record.
func Public(file string) (string, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	bad := fmt.Errorf("%s is not an unencrypted RSA private key", file)
	block, _ := pem.Decode(content)
	if block == nil {
		return "", bad
	}
	var key *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = parsed.(*rsa.PrivateKey)
	} else if parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = parsed
	}
	if key == nil || key.Validate() != nil {
		return "", bad
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// matches says whether the records are exactly one DKIM record with this key.
func matches(records []dymmer.Record, public string) error {
	if len(records) != 1 {
		return fmt.Errorf("expected one DKIM record, there are %d", len(records))
	}
	tags := map[string]string{}
	for _, field := range strings.Split(records[0].Content.Value, ";") {
		if field = strings.TrimSpace(field); field == "" {
			continue
		}
		name, value, ok := strings.Cut(field, "=")
		if _, repeated := tags[name]; !ok || repeated {
			return errors.New("the DKIM record has an invalid or repeated tag")
		}
		tags[name] = strings.TrimSpace(value)
	}
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		return errors.New("unsupported DKIM version in the record")
	}
	if kind, ok := tags["k"]; ok && kind != "rsa" {
		return errors.New("unsupported DKIM key type in the record")
	}
	if strings.Join(strings.Fields(tags["p"]), "") != public {
		return errors.New("the DKIM record has another public key, or it was revoked: the key and the record are left as they are")
	}
	return nil
}
