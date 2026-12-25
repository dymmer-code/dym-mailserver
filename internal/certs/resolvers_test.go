package certs

import (
	"context"
	"errors"
	"net"
	"testing"
)

// answers maps an address to what it says: a value, nothing at all, or no answer.
func asking(answers map[string]string) func(context.Context, string, string) bool {
	addresses := func(_ context.Context, server string) ([]string, error) {
		if server == "unknown" {
			return nil, errors.New("no such server")
		}
		return []string{server + "-v6", server + "-v4"}, nil
	}
	ask := func(_ context.Context, address, _ string) ([]string, error) {
		switch said, ok := answers[address]; {
		case !ok:
			return nil, errors.New("i/o timeout")
		case said == "":
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		default:
			return []string{said}, nil
		}
	}
	see := visible([]string{"ns1", "ns2"}, addresses, ask)
	return func(ctx context.Context, fqdn, value string) bool { return see(ctx, fqdn, value) }
}

func TestTheRecordHasToBeAtEveryServerThatCanBeAsked(t *testing.T) {
	for name, c := range map[string]struct {
		answers map[string]string
		want    bool
	}{
		"everywhere":                  {map[string]string{"ns1-v6": "x", "ns1-v4": "x", "ns2-v6": "x", "ns2-v4": "x"}, true},
		"an address out of reach":     {map[string]string{"ns1-v4": "x", "ns2-v4": "x"}, true},
		"a server out of reach":       {map[string]string{"ns1-v4": "x", "ns1-v6": "x"}, false},
		"a server without it yet":     {map[string]string{"ns1-v4": "x", "ns2-v4": ""}, false},
		"one address with an old one": {map[string]string{"ns1-v4": "x", "ns2-v6": "x", "ns2-v4": "old"}, false},
	} {
		if got := asking(c.answers)(context.Background(), "a.test", "x"); got != c.want {
			t.Error(name, got)
		}
	}
	nobody := visible([]string{"unknown"}, func(context.Context, string) ([]string, error) {
		return nil, errors.New("no such server")
	}, nil)
	if nobody(context.Background(), "a.test", "x") {
		t.Error("a server with no address")
	}
}
