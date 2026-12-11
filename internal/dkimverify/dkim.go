// Package dkimverify checks DKIM signatures (RFC 6376), judging them as of a given time.
//
// It is the verification half of github.com/emersion/go-msgauth v0.7.1 (MIT License, see LICENSE), copied here because
// that one only judges the expiry of a signature as of now, and never checks an expired one. The only change is
// VerifyOptions.Time.
package dkimverify

import "time"

var now = time.Now

const headerFieldName = "DKIM-Signature"
