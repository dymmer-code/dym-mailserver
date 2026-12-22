package run

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The plugin runs on the host of the Compose stack: it writes into its volumes and enters its containers.
func TestDockerKnowsTheVolumesAndContainersOfTheStack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(path, []byte("variant: docker\nproject: mail\nvolumes_dir: /v\ncertificates: {hostname: mx.test}\ndrafts: {mailbox: d@one.test}\n"), 0o600)
	config, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	for got, want := range map[string]string{
		config.UsersFile:                        "/v/mail_dovecot-users/_data/users",
		config.MapsDir:                          "/v/mail_postfix-dynamic/_data",
		config.MailRoot:                         "/v/mail_mail/_data",
		config.DKIMDir:                          "/v/mail_dkim/_data",
		config.Certificates.Default[0].Dir:      "/v/mail_tls/_data/default",
		config.Certificates.SNIDir:              "/v/mail_tls/_data/sni",
		config.Certificates.SNIDirInside:        "/tls/sni",
		config.Certificates.BundleDirInside:     "/tls/postfix-sni",
		config.Certificates.DovecotConf:         "/v/mail_tls/_data/dovecot-sni.conf",
		config.Drafts.RspamdDir:                 "/v/mail_postfix-dynamic/_data",
		strings.Join(config.In("dovecot"), " "): "/usr/bin/docker exec mail-dovecot-1",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	// Usage is not turned on by moving to the host
	if len(config.Doveadm) != 0 {
		t.Error("doveadm would turn usage on")
	}
	jailsConfig, _ := Defaults("jails")
	if !slices.Equal(jailsConfig.In("postfix"), []string{"/usr/sbin/jexec", "postfix"}) {
		t.Error(jailsConfig.In("postfix"))
	}
}

func TestBootstrapLeavesWhatTheContainersNeedToStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	root := t.TempDir()
	os.WriteFile(path, []byte("variant: docker\nvolumes_dir: "+root+"\nstate_dir: "+root+"/state\ncertificates: {hostname: mx.test}\n"), 0o600)
	config, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := Bootstrap(config); err != nil {
		t.Fatal(err)
	}
	pair := config.Certificates.Default[0]
	cert, key := filepath.Join(pair.Dir, pair.Cert), filepath.Join(pair.Dir, pair.Key)
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{
		config.MapsDir + "/virtual_mailbox_domains", config.MapsDir + "/sni_maps", config.MapsDir + "/.generation",
		config.Certificates.DovecotConf, config.UsersFile,
	} {
		if _, err := os.Stat(file); err != nil {
			t.Error(err)
		}
	}
	// What is there is not touched
	os.WriteFile(config.UsersFile, []byte("kept"), 0o644)
	before, _ := os.ReadFile(cert)
	if err := Bootstrap(config); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cert)
	users, _ := os.ReadFile(config.UsersFile)
	if string(before) != string(after) || string(users) != "kept" {
		t.Fatal("bootstrap wrote over what was there")
	}
}
