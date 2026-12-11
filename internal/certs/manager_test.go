package certs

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

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

// issuer signs its own certificates, as the CA would.
type issuer struct {
	t        *testing.T
	lifetime time.Duration
	fail     map[string]error
	asked    []string
}

func (i *issuer) Issue(_ context.Context, names []string) ([]byte, []byte, error) {
	i.asked = append(i.asked, strings.Join(names, " "))
	if err := i.fail[names[0]]; err != nil {
		return nil, nil, err
	}
	cert, key := selfSigned(i.t, names, i.lifetime)
	return cert, key, nil
}

func selfSigned(t *testing.T, names []string, lifetime time.Duration) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{SerialNumber: serial, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(lifetime)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM
}

func newManager(t *testing.T) (*Manager, *issuer, string) {
	t.Helper()
	root := t.TempDir()
	i := &issuer{t: t, lifetime: 90 * 24 * time.Hour, fail: map[string]error{}}
	return &Manager{
		Issuer: i, Hostname: "mx.host.test", Aliases: []string{"smtp.host.test"}, FailDir: filepath.Join(root, "failed"),
		Layout: Layout{
			Default: []Pair{
				{Dir: root + "/postfix", Cert: "smtpd.pem", Key: "smtpd-key.pem"},
				{Dir: root + "/dovecot", Cert: "dovecot.pem", Key: "dovecot-key.pem"},
			},
			SNIDir: root + "/sni", SNIDirInside: "/in/sni", DovecotConf: root + "/sni/local.conf",
			BundleDir: root + "/bundles", BundleDirInside: "/in/bundles", PostfixMap: root + "/sni_maps",
		},
	}, i, root
}

func read(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func valid(t *testing.T, cert, key string, names ...string) {
	t.Helper()
	if err := Valid([]byte(read(t, cert)), []byte(read(t, key)), names, 0); err != nil {
		t.Fatal(cert, err)
	}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestEverythingIsIssuedAndInstalledOnce(t *testing.T) {
	m, i, root := newManager(t)
	done, changed, err := m.Reconcile(context.Background(), []string{"two.test", "one.test"})
	if err != nil || !changed || len(done) != 3 {
		t.Fatal(done, changed, err)
	}
	if strings.Join(i.asked, ",") != "mx.host.test smtp.host.test,mail.one.test,mail.two.test" {
		t.Fatal(i.asked)
	}
	valid(t, root+"/postfix/smtpd.pem", root+"/postfix/smtpd-key.pem", "mx.host.test", "smtp.host.test")
	valid(t, root+"/dovecot/dovecot.pem", root+"/dovecot/dovecot-key.pem", "mx.host.test")
	valid(t, root+"/sni/mail.one.test/fullchain.pem", root+"/sni/mail.one.test/privkey.pem", "mail.one.test")
	if mode(t, root+"/postfix/smtpd-key.pem") != 0o600 || mode(t, root+"/sni/mail.one.test/privkey.pem") != 0o600 ||
		mode(t, root+"/bundles/mail.one.test.pem") != 0o600 || mode(t, root+"/sni_maps") != 0o600 {
		t.Fatal("a key can be read by others")
	}
	want := "local_name mail.one.test {\n  ssl_cert = </in/sni/mail.one.test/fullchain.pem\n  ssl_key = </in/sni/mail.one.test/privkey.pem\n}\n"
	if conf := read(t, root+"/sni/local.conf"); !strings.HasPrefix(conf, want) || !strings.Contains(conf, "mail.two.test") {
		t.Fatal(conf)
	}
	if table := read(t, root+"/sni_maps"); table != "mail.one.test /in/bundles/mail.one.test.pem\nmail.two.test /in/bundles/mail.two.test.pem\n" {
		t.Fatal(table)
	}
	if bundle := read(t, root+"/bundles/mail.one.test.pem"); bundle != read(t, root+"/sni/mail.one.test/privkey.pem")+read(t, root+"/sni/mail.one.test/fullchain.pem") {
		t.Fatal("the bundle is not the key and then the chain")
	}
	i.asked = nil
	if done, changed, err := m.Reconcile(context.Background(), []string{"one.test", "two.test"}); err != nil || changed || len(done) != 0 || len(i.asked) != 0 {
		t.Fatal(done, changed, err, i.asked)
	}
}

func TestACertificateCloseToItsEndIsRenewed(t *testing.T) {
	m, i, _ := newManager(t)
	i.lifetime = 20 * 24 * time.Hour
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil {
		t.Fatal(err)
	}
	i.asked, i.lifetime = nil, 90*24*time.Hour
	if _, changed, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil || !changed || len(i.asked) != 2 {
		t.Fatal(changed, err, i.asked)
	}
}

func TestAFailureKeepsTheCertificateAndWaitsBeforeTryingAgain(t *testing.T) {
	m, i, root := newManager(t)
	i.lifetime = 20 * 24 * time.Hour
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil {
		t.Fatal(err)
	}
	old := read(t, root+"/sni/mail.one.test/fullchain.pem")
	i.fail["mail.one.test"] = errors.New("rate limited")
	i.lifetime = 90 * 24 * time.Hour
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err == nil || !strings.Contains(err.Error(), "mail.one.test") {
		t.Fatal(err)
	}
	valid(t, root+"/postfix/smtpd.pem", root+"/postfix/smtpd-key.pem", "mx.host.test")
	if read(t, root+"/sni/mail.one.test/fullchain.pem") != old || !strings.Contains(read(t, root+"/sni_maps"), "mail.one.test") {
		t.Fatal("the certificate that was working is gone")
	}
	i.asked = nil
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err == nil || len(i.asked) != 0 {
		t.Fatal("it was asked for again at once", err, i.asked)
	}
	past := time.Now().Add(-7 * time.Hour)
	if err := os.Chtimes(root+"/failed/mail.one.test", past, past); err != nil {
		t.Fatal(err)
	}
	delete(i.fail, "mail.one.test")
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil || len(i.asked) != 1 {
		t.Fatal(err, i.asked)
	}
}

func TestAValidCertificateAlreadyThereIsKept(t *testing.T) {
	m, i, root := newManager(t)
	cert, key := selfSigned(t, []string{"mail.one.test"}, 60*24*time.Hour)
	os.MkdirAll(root+"/sni/mail.one.test", 0o755)
	os.WriteFile(root+"/sni/mail.one.test/fullchain.pem", cert, 0o644)
	os.WriteFile(root+"/sni/mail.one.test/privkey.pem", key, 0o600)
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil {
		t.Fatal(err)
	}
	if len(i.asked) != 1 || read(t, root+"/sni/mail.one.test/fullchain.pem") != string(cert) {
		t.Fatal(i.asked)
	}
}

func TestADomainThatLeavesIsRemoved(t *testing.T) {
	m, _, root := newManager(t)
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test", "two.test"}); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(root+"/sni/other", 0o755)
	if _, changed, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	for _, gone := range []string{root + "/sni/mail.two.test", root + "/bundles/mail.two.test.pem"} {
		if _, err := os.Stat(gone); err == nil {
			t.Fatal(gone, "is still there")
		}
	}
	if _, err := os.Stat(root + "/sni/other"); err != nil || strings.Contains(read(t, root+"/sni_maps")+read(t, root+"/sni/local.conf"), "two.test") {
		t.Fatal("more or less than the domain was removed", err)
	}
	// With no domains nothing is removed.
	if _, _, err := m.Reconcile(context.Background(), nil); err == nil {
		t.Fatal("no domains were accepted")
	}
	if _, err := os.Stat(root + "/sni/mail.one.test"); err != nil {
		t.Fatal(err)
	}
}

func TestAConfigurationDovecotRefusesIsUndone(t *testing.T) {
	m, _, root := newManager(t)
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); err != nil {
		t.Fatal(err)
	}
	before := read(t, root+"/sni/local.conf")
	m.CheckDovecot = func() error { return errors.New("bad") }
	if _, _, err := m.Reconcile(context.Background(), []string{"two.test"}); err == nil {
		t.Fatal("no error")
	}
	if read(t, root+"/sni/local.conf") != before {
		t.Fatal("the configuration was not put back")
	}
	if _, err := os.Stat(root + "/sni/mail.one.test"); err != nil {
		t.Fatal("a certificate the configuration still names was removed", err)
	}
}

func TestMaintenanceStopsWithoutCountingAsAFailure(t *testing.T) {
	m, i, root := newManager(t)
	i.fail["mx.host.test"] = errors.Join(errors.New("x"), dymmer.ErrMaintenance)
	if _, _, err := m.Reconcile(context.Background(), []string{"one.test"}); !errors.Is(err, dymmer.ErrMaintenance) {
		t.Fatal(err)
	}
	if _, err := os.Stat(root + "/failed/mx.host.test"); err == nil || len(i.asked) != 1 {
		t.Fatal(i.asked)
	}
}

func TestADryRunOnlySaysWhatItWouldAskFor(t *testing.T) {
	m, i, root := newManager(t)
	m.DryRun = true
	done, changed, err := m.Reconcile(context.Background(), []string{"one.test"})
	if err != nil || changed || len(done) != 2 || len(i.asked) != 0 {
		t.Fatal(done, changed, err, i.asked)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatal("something was written", entries)
	}
}

func TestAnInvalidDomainIsRefused(t *testing.T) {
	m, i, _ := newManager(t)
	if _, _, err := m.Reconcile(context.Background(), []string{"../x"}); err == nil || len(i.asked) != 0 {
		t.Fatal(err, i.asked)
	}
}
