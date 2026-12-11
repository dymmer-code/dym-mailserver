package certs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/files"
)

const (
	// renew is how long before its end a certificate is asked for again.
	renew = 30 * 24 * time.Hour
	// backoff is how long a name waits after a failure: the CA limits them.
	backoff = 6 * time.Hour
	prefix  = "mail."
)

var domainName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)

// Issuer gets a certificate chain and its key for some names.
type Issuer interface {
	Issue(ctx context.Context, names []string) (certPEM, keyPEM []byte, err error)
}

// Pair is where a certificate and its key are.
type Pair struct {
	Dir  string `yaml:"dir"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Layout is where each service reads. The `Inside` paths are the same directories as the services see them.
type Layout struct {
	// Default are the copies of the certificate of the server itself.
	Default []Pair `yaml:"default"`
	// SNIDir holds `mail.<domain>/{fullchain,privkey}.pem`, and DovecotConf names them.
	SNIDir       string `yaml:"sni_dir"`
	SNIDirInside string `yaml:"sni_dir_inside"`
	DovecotConf  string `yaml:"dovecot_conf"`
	// BundleDir holds the key and chain of each name, which PostfixMap names for Postfix.
	BundleDir       string `yaml:"bundle_dir"`
	BundleDirInside string `yaml:"bundle_dir_inside"`
	PostfixMap      string `yaml:"postfix_map"`
}

// Manager keeps the certificates of a server: its own name and `mail.<domain>` of each of its domains. What is
// installed is the record of what there is: a certificate with its key and long enough to live is left alone.
type Manager struct {
	Issuer Issuer
	Layout
	Hostname string
	Aliases  []string
	// FailDir keeps when each name last failed.
	FailDir string
	DryRun  bool
	// CheckDovecot says whether the configuration of Dovecot is still right; if not, it is put back.
	CheckDovecot func() error
}

// Reconcile says what was done (or would be), and whether something changed that the services have to load.
// A name that fails keeps its certificate and does not stop the others.
func (m *Manager) Reconcile(ctx context.Context, domains []string) (done []string, changed bool, failed error) {
	if len(domains) == 0 {
		return nil, false, errors.New("no domains: nothing is changed")
	}
	domains = slices.Sorted(slices.Values(domains))
	for _, domain := range domains {
		if !domainName.MatchString(domain) {
			return nil, false, fmt.Errorf("invalid domain %q", domain)
		}
	}

	var failures []error
	// ensure asks for the certificate unless `current` already holds a good one.
	ensure := func(names []string, current []Pair) (stop error) {
		name := names[0]
		var good *Pair
		for i, pair := range current {
			if pair.check(names, renew) == nil {
				good = &current[i]
				break
			}
		}
		if good == nil && m.DryRun {
			done = append(done, name+": would ask for a certificate")
			return nil
		}
		var certPEM, keyPEM []byte
		var err error
		if good != nil {
			certPEM, keyPEM, err = good.read()
		} else {
			certPEM, keyPEM, err = m.issue(ctx, names)
			if errors.Is(err, dymmer.ErrMaintenance) {
				return dymmer.ErrMaintenance
			}
			if err == nil {
				done = append(done, name+": new certificate")
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("certificate of %s: %w", name, err))
			return nil
		}
		for _, pair := range current {
			if m.DryRun {
				break
			}
			wrote, err := pair.write(certPEM, keyPEM)
			if err != nil {
				return err
			}
			changed = changed || wrote
		}
		return nil
	}

	if m.Hostname != "" {
		if err := ensure(append([]string{m.Hostname}, m.Aliases...), m.Default); err != nil {
			return done, changed, err
		}
	}
	for _, domain := range domains {
		if err := ensure([]string{prefix + domain}, []Pair{m.sni(prefix + domain)}); err != nil {
			return done, changed, err
		}
	}
	if !m.DryRun {
		wrote, err := m.configure(domains)
		changed = changed || wrote
		if err != nil {
			failures = append(failures, err)
		}
	}
	return done, changed, errors.Join(failures...)
}

func (m *Manager) sni(name string) Pair {
	return Pair{Dir: filepath.Join(m.SNIDir, name), Cert: "fullchain.pem", Key: "privkey.pem"}
}

func (m *Manager) issue(ctx context.Context, names []string) ([]byte, []byte, error) {
	stamp := filepath.Join(m.FailDir, names[0])
	if info, err := os.Stat(stamp); err == nil && time.Since(info.ModTime()) < backoff {
		return nil, nil, fmt.Errorf("the last attempt failed less than %s ago", backoff)
	}
	certPEM, keyPEM, err := m.Issuer.Issue(ctx, names)
	if err == nil {
		err = Valid(certPEM, keyPEM, names, 0)
	}
	if errors.Is(err, dymmer.ErrMaintenance) {
		return nil, nil, err
	}
	if err != nil {
		if made := os.MkdirAll(m.FailDir, 0o700); made == nil {
			now := time.Now()
			if os.WriteFile(stamp, nil, 0o600) == nil {
				_ = os.Chtimes(stamp, now, now)
			}
		}
		return nil, nil, err
	}
	_ = os.Remove(stamp)
	return certPEM, keyPEM, nil
}

// configure names for Dovecot and Postfix the certificates that work, and removes those of the domains that left.
func (m *Manager) configure(domains []string) (changed bool, err error) {
	var dovecot, table strings.Builder
	var served []string
	if err := os.MkdirAll(m.BundleDir, 0o755); err != nil {
		return false, err
	}
	if err := os.MkdirAll(m.SNIDir, 0o755); err != nil {
		return false, err
	}
	for _, domain := range domains {
		name := prefix + domain
		pair := m.sni(name)
		if pair.check([]string{name}, 0) != nil {
			continue
		}
		certPEM, keyPEM, err := pair.read()
		if err != nil {
			return changed, err
		}
		served = append(served, name)
		inside := m.SNIDirInside + "/" + name
		fmt.Fprintf(&dovecot, "local_name %s {\n  ssl_cert = <%s/fullchain.pem\n  ssl_key = <%s/privkey.pem\n}\n", name, inside, inside)
		wrote, err := files.Update(filepath.Join(m.BundleDir, name+".pem"), string(keyPEM)+string(certPEM), 0o600)
		if err != nil {
			return changed, err
		}
		changed = changed || wrote
		fmt.Fprintf(&table, "%s %s/%s.pem\n", name, m.BundleDirInside, name)
	}

	previous, err := os.ReadFile(m.DovecotConf)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return changed, err
	}
	wrote, err := files.Update(m.DovecotConf, dovecot.String(), 0o644)
	if err != nil {
		return changed, err
	}
	if wrote && m.CheckDovecot != nil {
		if bad := m.CheckDovecot(); bad != nil {
			if err := files.Replace(m.DovecotConf, string(previous), 0o644); err != nil {
				return changed, err
			}
			return changed, fmt.Errorf("Dovecot does not accept the configuration of the certificates, the previous one stays: %w", bad)
		}
	}
	changed = changed || wrote
	// The source table has only paths, but what Postfix compiles from it has the keys, with the same mode.
	wrote, err = files.Update(m.PostfixMap, table.String(), 0o600)
	if err != nil {
		return changed, err
	}
	changed = changed || wrote
	removed, err := m.remove(domains)
	return changed || removed, err
}

// remove deletes what is left of the domains that are no longer of this server.
func (m *Manager) remove(domains []string) (removed bool, err error) {
	for _, dir := range []string{m.SNIDir, m.BundleDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return removed, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if dir == m.BundleDir {
				name = strings.TrimSuffix(name, ".pem")
			}
			domain, ours := strings.CutPrefix(name, prefix)
			if !ours || entry.IsDir() != (dir == m.SNIDir) || slices.Contains(domains, domain) {
				continue
			}
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return removed, err
			}
			removed = true
		}
	}
	return removed, nil
}

func (p Pair) read() (certPEM, keyPEM []byte, err error) {
	if certPEM, err = os.ReadFile(filepath.Join(p.Dir, p.Cert)); err != nil {
		return nil, nil, err
	}
	keyPEM, err = os.ReadFile(filepath.Join(p.Dir, p.Key))
	return certPEM, keyPEM, err
}

func (p Pair) check(names []string, left time.Duration) error {
	certPEM, keyPEM, err := p.read()
	if err != nil {
		return err
	}
	return Valid(certPEM, keyPEM, names, left)
}

// write puts the key first: a service that reads in between finds an old certificate, and fails, for an instant.
func (p Pair) write(certPEM, keyPEM []byte) (bool, error) {
	if err := os.MkdirAll(p.Dir, 0o755); err != nil {
		return false, err
	}
	key, err := files.Update(filepath.Join(p.Dir, p.Key), string(keyPEM), 0o600)
	if err != nil {
		return false, err
	}
	cert, err := files.Update(filepath.Join(p.Dir, p.Cert), string(certPEM), 0o644)
	return key || cert, err
}
