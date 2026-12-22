package run

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/certs"
)

// Certificates is what makes the plugin keep them: without this section in the configuration it does not.
type Certificates struct {
	// Hostname is the name of the server; Aliases are other names of its certificate.
	Hostname string   `yaml:"hostname"`
	Aliases  []string `yaml:"aliases"`
	// HostnameZone is the zone of Dymmer for those names when it is not their parent.
	HostnameZone string `yaml:"hostname_zone"`
	Email        string `yaml:"email"`
	// Directory is the ACME server.
	Directory string `yaml:"directory"`
	// Resolvers are asked for the validation record before the CA is; empty does not wait.
	Resolvers []string `yaml:"resolvers"`
	// Extra are more places where a copy of the certificate of the server is kept, for another service that reads it.
	Extra []certs.Pair `yaml:"extra"`
	// AfterChange are commands run when a certificate changed, after the services of the mail were told: for
	// whatever else uses it. If one fails the run fails and they all run again on the next one.
	AfterChange  [][]string `yaml:"after_change"`
	certs.Layout `yaml:",inline"`
}

const certificatesPending = "apply-certs-pending"

// complete checks what has to be given and fills the rest with the places of the variant.
func (c *Certificates) complete(config Config) error {
	if c.Hostname == "" {
		return errors.New("certificates needs the hostname of the server")
	}
	set := func(value *string, fallback string) {
		if *value == "" {
			*value = fallback
		}
	}
	set(&c.Directory, certs.LetsEncrypt)
	if c.Resolvers == nil {
		c.Resolvers = []string{"ns1.dymmer.com", "ns2.dymmer.com", "ns3.dymmer.com", "ns4.dymmer.com", "1.1.1.1"}
	}
	set(&c.PostfixMap, filepath.Join(config.MapsDir, sniMap))
	var defaults certs.Layout
	if config.Variant == "docker" {
		tls := config.volume("tls")
		defaults = certs.Layout{
			Default: []certs.Pair{{Dir: tls + "/default", Cert: "fullchain.pem", Key: "privkey.pem"}},
			SNIDir:  tls + "/sni", SNIDirInside: "/tls/sni", DovecotConf: tls + "/dovecot-sni.conf",
			BundleDir: tls + "/postfix-sni", BundleDirInside: "/tls/postfix-sni",
		}
	} else {
		dovecot := jails + "/dovecot/root/usr/local/etc/dovecot"
		postfix := jails + "/postfix/root/usr/local/etc/postfix"
		defaults = certs.Layout{
			Default: []certs.Pair{
				{Dir: postfix + "/ssl", Cert: "smtpd.pem", Key: "smtpd-key.pem"},
				{Dir: dovecot + "/ssl", Cert: "dovecot.pem", Key: "dovecot-key.pem"},
			},
			SNIDir: dovecot + "/sni", SNIDirInside: "/usr/local/etc/dovecot/sni",
			BundleDir: postfix + "/ssl/sni", BundleDirInside: "/usr/local/etc/postfix/ssl/sni",
		}
	}
	if len(c.Default) == 0 {
		c.Default = defaults.Default
	}
	c.Default = append(slices.Clone(c.Default), c.Extra...)
	set(&c.SNIDir, defaults.SNIDir)
	set(&c.SNIDirInside, defaults.SNIDirInside)
	set(&c.DovecotConf, defaults.DovecotConf)
	if c.DovecotConf == "" {
		c.DovecotConf = filepath.Join(c.SNIDir, "local.conf")
	}
	set(&c.BundleDir, defaults.BundleDir)
	set(&c.BundleDirInside, defaults.BundleDirInside)
	return nil
}

const sniMap = "sni_maps"

func (s Syncer) manager() *certs.Manager {
	c := s.Config.Certificates
	issuer := s.Issuer
	if issuer == nil {
		zones := map[string]string{}
		if c.HostnameZone != "" {
			for _, name := range append([]string{c.Hostname}, c.Aliases...) {
				zones[name] = c.HostnameZone
			}
		}
		issuer = &certs.ACME{Directory: c.Directory, Email: c.Email, Dir: filepath.Join(s.Config.StateDir, "acme"),
			DNS: s.Source, Zones: zones, Visible: certs.Resolvers(c.Resolvers)}
	}
	manager := &certs.Manager{Issuer: issuer, Layout: c.Layout, Hostname: c.Hostname, Aliases: c.Aliases,
		FailDir: filepath.Join(s.Config.StateDir, "failed"), DryRun: s.DryRun}
	if s.Config.Variant == "jails" {
		// Its output is thrown away: the configuration of Dovecot can hold passwords.
		manager.CheckDovecot = func() error {
			return s.Exec("bastille", "cmd", s.Config.DovecotJail, "sh", "-c", "doveconf -n >/dev/null")
		}
	}
	return manager
}

func (s Syncer) certificates(ctx context.Context, domains []string) ([]string, error) {
	if s.Config.Certificates == nil {
		return nil, nil
	}
	if s.DryRun {
		done, _, err := s.manager().Reconcile(ctx, domains)
		return done, err
	}
	// Noted before anything is written, so what a run that is cut short wrote is applied by the next one.
	pending := filepath.Join(s.Config.StateDir, certificatesPending)
	waiting := exists(pending)
	if err := os.WriteFile(pending, nil, 0o600); err != nil {
		return nil, err
	}
	done, changed, failed := s.manager().Reconcile(ctx, domains)
	compiled := s.Config.Variant != "jails" || exists(s.Config.Certificates.PostfixMap+".db") ||
		!exists(s.Config.Certificates.PostfixMap)
	if changed || waiting || !compiled {
		if err := s.applyCertificates(); err != nil {
			return done, errors.Join(failed, err)
		}
	}
	if err := os.Remove(pending); err != nil {
		return done, errors.Join(failed, err)
	}
	return done, failed
}

func (s Syncer) applyCertificates() error {
	if err := s.tellTheMailServices(); err != nil {
		return err
	}
	for _, command := range s.Config.Certificates.AfterChange {
		if len(command) == 0 {
			continue
		}
		if err := s.Exec(command[0], command[1:]...); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(command, " "), err)
		}
	}
	return nil
}

func (s Syncer) tellTheMailServices() error {
	if s.Config.Variant == "docker" {
		if err := touch(filepath.Join(filepath.Dir(s.Config.Certificates.DovecotConf), marker)); err != nil {
			return err
		}
		return touch(filepath.Join(s.Config.MapsDir, marker))
	}
	table := s.Config.JailMapsDir + "/" + filepath.Base(s.Config.Certificates.PostfixMap)
	for _, command := range [][]string{
		{"cmd", s.Config.Jail, "postmap", "-F", "hash:" + table},
		{"service", s.Config.DovecotJail, "dovecot", "reload"},
		{"service", s.Config.Jail, "postfix", "reload"},
	} {
		if err := s.Exec("bastille", command...); err != nil {
			return fmt.Errorf("bastille %s %s %s: %w", command[0], command[1], command[2], err)
		}
	}
	return nil
}
