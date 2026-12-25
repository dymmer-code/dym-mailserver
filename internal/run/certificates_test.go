package run

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type issuer struct {
	err   error
	asked int
}

func (i *issuer) Issue(_ context.Context, names []string) ([]byte, []byte, error) {
	i.asked++
	if i.err != nil {
		return nil, nil, i.err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(int64(i.asked)), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), nil
}

func withCertificates(t *testing.T, variant string) (*host, *issuer) {
	t.Helper()
	return withCertificatesAnd(t, variant, "")
}

// withCertificatesAnd adds lines to the certificates section of the configuration.
func withCertificatesAnd(t *testing.T, variant, more string) (*host, *issuer) {
	t.Helper()
	h := newHost(t, variant)
	root := filepath.Dir(h.config.StateDir)
	file := filepath.Join(root, "mailserver.yaml")
	content := "variant: " + variant + "\nmaps_dir: " + h.config.MapsDir + "\ncertificates:\n  hostname: mx.host.test\n" +
		"  default: [{dir: " + root + "/default, cert: fullchain.pem, key: privkey.pem}]\n" +
		"  sni_dir: " + root + "/sni\n  dovecot_conf: " + root + "/tls/dovecot-sni.conf\n  bundle_dir: " + root + "/bundles\n" +
		strings.ReplaceAll(more, "ROOT", root)
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(file, "")
	if err != nil {
		t.Fatal(err)
	}
	h.config.Certificates = loaded.Certificates
	os.MkdirAll(root+"/tls", 0o755)
	i := &issuer{}
	h.issuer = i
	return h, i
}

func TestCertificatesAreIssuedAndTheContainersTold(t *testing.T) {
	h, i := withCertificates(t, "docker")
	root := filepath.Dir(h.config.StateDir)
	result, err := h.run(false)
	if err != nil || len(result.Certificates) != 2 {
		t.Fatal(result, err)
	}
	for _, file := range []string{root + "/tls/.generation", h.config.MapsDir + "/sni_maps", root + "/default/privkey.pem"} {
		if _, err := os.Stat(file); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	os.Chtimes(root+"/tls/.generation", past, past)
	if _, err := h.run(false); err != nil || i.asked != 2 {
		t.Fatal(err, i.asked)
	}
	if info, _ := os.Stat(root + "/tls/.generation"); info.ModTime().After(past.Add(time.Minute)) {
		t.Fatal("nothing changed and the containers were told")
	}
}

func TestJailsCompileAndReloadAndTryAgainIfThatFails(t *testing.T) {
	h, _ := withCertificates(t, "jails")
	h.failing = "service dovecot"
	if _, err := h.run(false); err == nil {
		t.Fatal("no error")
	}
	h.failing, h.commands = "", nil
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	commands := strings.Join(h.commands, "\n")
	for _, want := range []string{
		"bastille cmd postfix postmap -F hash:/usr/local/etc/postfix/sni_maps",
		"bastille service dovecot dovecot reload",
		"bastille service postfix postfix reload",
	} {
		if !strings.Contains(commands, want) {
			t.Fatal(want, "is not in", commands)
		}
	}
	h.commands = nil
	if _, err := h.run(false); err != nil || strings.Contains(strings.Join(h.commands, "\n"), "reload") {
		t.Fatal(err, h.commands)
	}
}

func TestJailsAskDovecotAboutItsConfiguration(t *testing.T) {
	h, _ := withCertificates(t, "jails")
	h.failing = "doveconf"
	if _, err := h.run(false); err == nil || !strings.Contains(err.Error(), "Dovecot") {
		t.Fatal(err)
	}
}

func TestAFailedCertificateDoesNotStopTheUsers(t *testing.T) {
	h, i := withCertificates(t, "docker")
	i.err = errors.New("rate limited")
	result, err := h.run(false)
	if err == nil || result.Users != 1 {
		t.Fatal(result, err)
	}
	if _, err := os.Stat(h.config.UsersFile); err != nil {
		t.Fatal(err)
	}
}

func TestWithoutCertificatesInTheConfigurationNoneAreAsked(t *testing.T) {
	h := newHost(t, "docker")
	i := &issuer{}
	h.issuer = i
	if _, err := h.run(false); err != nil || i.asked != 0 {
		t.Fatal(err, i.asked)
	}
}

func TestCertificatesNeedAHostnameAndHaveDefaults(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(file, []byte("variant: jails\ncertificates:\n  email: a@one.test\n"), 0o600)
	if _, err := Load(file, ""); err == nil {
		t.Fatal("no hostname was accepted")
	}
	os.WriteFile(file, []byte("variant: jails\ncertificates:\n  hostname: mx.host.test\n"), 0o600)
	config, err := Load(file, "")
	if err != nil {
		t.Fatal(err)
	}
	c := config.Certificates
	if c.Directory == "" || len(c.Resolvers) == 0 || len(c.Default) != 2 || c.Default[0].Cert != "smtpd.pem" ||
		c.PostfixMap != config.MapsDir+"/sni_maps" || c.DovecotConf != c.SNIDir+"/local.conf" {
		t.Fatalf("%+v", c)
	}
}

func TestACopyOfTheCertificateOfTheServerIsKeptWhereAnotherServiceReadsIt(t *testing.T) {
	h, _ := withCertificatesAnd(t, "docker", "  extra: [{dir: ROOT/web, cert: fullchain.pem, key: privkey.pem}]\n")
	root := filepath.Dir(h.config.StateDir)
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		if _, err := os.Stat(filepath.Join(root, "web", name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "default", "privkey.pem")); err != nil {
		t.Fatal("the default copies are still written:", err)
	}
}

func TestACommandRunsAfterACertificateChangedAndNotWhenNothingDid(t *testing.T) {
	h, _ := withCertificatesAnd(t, "docker", "  after_change: [[web-reload, now], [web-check]]\n")
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.commands, "\n"); !strings.Contains(got, "web-reload now") || !strings.Contains(got, "web-check") {
		t.Fatal("the commands did not run:", got)
	}
	h.commands = nil
	if _, err := h.run(false); err != nil || strings.Contains(strings.Join(h.commands, "\n"), "web-") {
		t.Fatal("it ran with nothing changed:", err, h.commands)
	}
}

func TestACommandThatFailsIsReportedAndTriedAgainOnTheNextRun(t *testing.T) {
	h, _ := withCertificatesAnd(t, "docker", "  after_change: [[web-reload]]\n")
	h.failing = "web-reload"
	if _, err := h.run(false); err == nil || !strings.Contains(err.Error(), "web-reload") {
		t.Fatal("the failure is not reported:", err)
	}
	h.failing, h.commands = "", nil
	if _, err := h.run(false); err != nil || !strings.Contains(strings.Join(h.commands, "\n"), "web-reload") {
		t.Fatal("it was not tried again:", err, h.commands)
	}
}

func TestNothingRunsInADryRun(t *testing.T) {
	h, _ := withCertificatesAnd(t, "docker", "  after_change: [[web-reload]]\n")
	if _, err := h.run(true); err != nil || strings.Contains(strings.Join(h.commands, "\n"), "web-reload") {
		t.Fatal(err, h.commands)
	}
}

func TestAFailedCertificateHasItsOwnStatusAndDoesNotAgeTheSync(t *testing.T) {
	h, i := withCertificates(t, "docker")
	i.err = errors.New("rate limited")
	if _, err := h.run(false); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatal(err)
	}
	sync, err := ReadStatus(h.config.StateDir, "sync")
	if err != nil || !sync.OK || sync.LastSuccess == "" {
		t.Fatal(sync, err)
	}
	certificates, err := ReadStatus(h.config.StateDir, "certificates")
	if err != nil || certificates.OK || certificates.LastSuccess != "" || !strings.Contains(certificates.Message, "rate limited") {
		t.Fatal(certificates, err)
	}
	if _, err := os.Stat(filepath.Join(h.config.StateDir, "sync.last-success")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.config.StateDir, "certificates.last-success")); err == nil {
		t.Fatal("a failure left the marker of the certificates")
	}
}

func TestCertificatesThatAreFineLeaveTheirMarker(t *testing.T) {
	h, _ := withCertificates(t, "docker")
	if _, err := h.run(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.config.StateDir, "certificates.last-success")); err != nil {
		t.Fatal(err)
	}
}
