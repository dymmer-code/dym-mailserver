package dmarc

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dkimverify"
)

const maxSignatures = 5

// DefaultReporters are the senders that are believed: the address, and the domains that may sign for it.
func DefaultReporters() map[string][]string {
	return map[string][]string{
		"noreply-dmarc-support@google.com": {"google.com"},
		"dmarcreport@microsoft.com":        {"microsoft.com"},
	}
}

// Signers gives what tells the domains of the signatures of a message that verify, with the keys that `lookup` finds
// (the DNS if nil).
//
// `at` is when the mail arrived: the signatures of Google and others expire a few days after they are made, and the
// reports are read later, so each one is judged as of the day it reached us, which is what a receiver does. It has to be
// a time of this server, never one the message says.
func Signers(lookup func(string) ([]string, error)) func([]byte, time.Time) []string {
	if lookup == nil {
		lookup = func(name string) ([]string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupTXT(ctx, name)
		}
	}
	return func(raw []byte, at time.Time) (signers []string) {
		crlf := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
		all, err := dkimverify.VerifyWithOptions(bytes.NewReader(crlf),
			&dkimverify.VerifyOptions{LookupTXT: lookup, MaxVerifications: maxSignatures, Time: at})
		if err != nil && !errors.Is(err, dkimverify.ErrTooManySignatures) {
			return nil
		}
		for _, signature := range all {
			if signature.Err == nil {
				signers = append(signers, strings.ToLower(signature.Domain))
			}
		}
		return signers
	}
}

func under(domain, parent string) bool {
	return domain == parent || strings.HasSuffix(domain, "."+parent)
}

// verifiedSigner is the domain that signed the message for its sender, or "". The sender has to be a known reporter,
// only one, and the signer one of its domains and aligned with the domain of its address.
func verifiedSigner(raw []byte, signers []string, reporters map[string][]string) string {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(message.Header["From"]) != 1 {
		return ""
	}
	senders, err := mail.ParseAddressList(message.Header["From"][0])
	if err != nil || len(senders) != 1 {
		return ""
	}
	address := strings.ToLower(senders[0].Address)
	from := address[strings.LastIndex(address, "@")+1:]
	for _, signer := range signers {
		for _, domain := range reporters[address] {
			if under(signer, strings.ToLower(domain)) && (under(signer, from) || under(from, signer)) {
				return signer
			}
		}
	}
	return ""
}
