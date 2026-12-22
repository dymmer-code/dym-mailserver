package run

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/files"
	"github.com/dymmer-code/dym-mailserver/internal/maps"
)

// Bootstrap writes what the containers of the Compose stack need to start before Dymmer is ever asked: empty maps and
// users, and a certificate of its own until the real one is issued. It never writes over what is there.
func Bootstrap(config Config) error {
	if config.Variant != "docker" || config.Certificates == nil {
		return errors.New("bootstrap is of the docker variant, with certificates")
	}
	c := config.Certificates
	empty := map[string]string{
		filepath.Join(config.MapsDir, sniMap):              "",
		filepath.Join(config.MapsDir, marker):              "",
		filepath.Join(filepath.Dir(c.DovecotConf), marker): "",
		c.DovecotConf:    "",
		config.UsersFile: maps.UsersHeader,
	}
	for _, name := range maps.PostfixMaps {
		empty[filepath.Join(config.MapsDir, name)] = ""
	}
	for path, content := range empty {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if _, err := os.Stat(path); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := files.Replace(path, content, 0o644); err != nil {
			return err
		}
	}
	for _, dir := range []string{c.SNIDir, c.BundleDir, config.DKIMDir, config.StateDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	pair := c.Default[0]
	cert, key := filepath.Join(pair.Dir, pair.Cert), filepath.Join(pair.Dir, pair.Key)
	if exists(cert) && exists(key) {
		return nil
	}
	certPEM, keyPEM, err := selfSigned(c.Hostname)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(pair.Dir, 0o755); err != nil {
		return err
	}
	if err := files.Replace(key, keyPEM, 0o600); err != nil {
		return err
	}
	return files.Replace(cert, certPEM, 0o644)
}

func selfSigned(name string) (certPEM, keyPEM string, err error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		return "", "", err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), nil
}
