// Package acmefake is a small ACME server (RFC 8555, DNS-01 only) for tests. It checks no signature: it only
// follows the steps and asks its caller whether the challenge record is there.
package acmefake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server is the fake; its URL plus "/dir" is the directory.
type Server struct {
	*httptest.Server
	// Published says whether the TXT record of a name is there.
	Published func(fqdn string) bool
	// Lifetime of the certificates it signs.
	Lifetime time.Duration

	mu     sync.Mutex
	orders []*order
	Issued int
	key    *ecdsa.PrivateKey
	root   *x509.Certificate
}

type order struct {
	names []string
	valid []bool
	chain []byte
}

// New starts the server.
func New(published func(string) bool) *Server {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	root, _ := x509.ParseCertificate(der)
	s := &Server{Published: published, Lifetime: 90 * 24 * time.Hour, key: key, root: root}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Directory is the address an ACME client is given.
func (s *Server) Directory() string { return s.URL + "/dir" }

func payload(r *http.Request, into any) {
	var jws struct{ Payload string }
	body, _ := io.ReadAll(r.Body)
	json.Unmarshal(body, &jws)
	content, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	json.Unmarshal(content, into)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Replay-Nonce", strconv.FormatInt(time.Now().UnixNano(), 36))
	reply := func(code int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(body)
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	index := func(i int) int {
		n, _ := strconv.Atoi(parts[i])
		return n
	}
	switch parts[0] {
	case "dir":
		reply(200, map[string]any{"newNonce": s.URL + "/nonce", "newAccount": s.URL + "/account", "newOrder": s.URL + "/order"})
	case "nonce":
		w.WriteHeader(200)
	case "account":
		w.Header().Set("Location", s.URL+"/account/1")
		reply(201, map[string]any{"status": "valid"})
	case "order":
		if len(parts) == 1 {
			var request struct{ Identifiers []struct{ Value string } }
			payload(r, &request)
			o := &order{}
			for _, id := range request.Identifiers {
				o.names = append(o.names, id.Value)
				o.valid = append(o.valid, false)
			}
			s.orders = append(s.orders, o)
			s.order(w, reply, len(s.orders)-1, 201)
			return
		}
		s.order(w, reply, index(1), 200)
	case "authz", "challenge":
		o, i := s.orders[index(1)], index(2)
		if parts[0] == "challenge" && s.Published("_acme-challenge."+o.names[i]) {
			o.valid[i] = true
		}
		status := "pending"
		if o.valid[i] {
			status = "valid"
		}
		challenge := map[string]any{"type": "dns-01", "status": status, "token": fmt.Sprintf("token-%d-%d", index(1), i),
			"url": fmt.Sprintf("%s/challenge/%d/%d", s.URL, index(1), i)}
		if parts[0] == "challenge" {
			reply(200, challenge)
			return
		}
		reply(200, map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": o.names[i]},
			"challenges": []any{challenge}})
	case "finalize":
		o := s.orders[index(1)]
		var request struct{ CSR string }
		payload(r, &request)
		der, _ := base64.RawURLEncoding.DecodeString(request.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			reply(400, map[string]string{"type": "urn:ietf:params:acme:error:badCSR"})
			return
		}
		s.Issued++
		leaf, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(int64(s.Issued + 1)), DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(s.Lifetime),
		}, s.root, csr.PublicKey, s.key)
		o.chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.root.Raw})...)
		s.order(w, reply, index(1), 200)
	case "cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(s.orders[index(1)].chain)
	default:
		w.WriteHeader(404)
	}
}

func (s *Server) order(w http.ResponseWriter, reply func(int, any), n, code int) {
	o := s.orders[n]
	status := "ready"
	identifiers, authorizations := []any{}, []string{}
	for i, name := range o.names {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": name})
		authorizations = append(authorizations, fmt.Sprintf("%s/authz/%d/%d", s.URL, n, i))
		if !o.valid[i] {
			status = "pending"
		}
	}
	body := map[string]any{"identifiers": identifiers, "authorizations": authorizations,
		"finalize": fmt.Sprintf("%s/finalize/%d", s.URL, n)}
	if o.chain != nil {
		status = "valid"
		body["certificate"] = fmt.Sprintf("%s/cert/%d", s.URL, n)
	}
	body["status"] = status
	w.Header().Set("Location", fmt.Sprintf("%s/order/%d", s.URL, n))
	reply(code, body)
}
