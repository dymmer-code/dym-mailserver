package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/mail_servers/domains" {
			w.Write([]byte(`{"status":"ok","domains":["one.test"]}`))
			return
		}
		w.Write([]byte(`{"status":"ok","identities":[{"username":"ann","enabled":true,"password_hash":"SECRETHASH"}]}`))
	}))
	defer server.Close()
	root := t.TempDir()
	config := filepath.Join(root, "mailserver.yaml")
	os.WriteFile(config, []byte("variant: docker\napi_url: "+server.URL+"\nusers_file: "+root+"/users\nmaps_dir: "+root+
		"\nstate_dir: "+root+"/state\npause_file: "+root+"/paused\n"), 0o600)
	env := map[string]string{"DYMMER_TOKEN": "s3cret", "DYM_MAILSERVER_CONFIG": config}

	do := func(args ...string) (int, string) {
		var out bytes.Buffer
		code := command(args, func(k string) string { return env[k] }, &out, &out)
		if strings.Contains(out.String(), "SECRETHASH") || strings.Contains(out.String(), "s3cret") {
			t.Fatalf("a secret was printed: %s", out.String())
		}
		return code, out.String()
	}

	if code, out := do("status"); code == 0 || !strings.Contains(out, "never") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := do("sync", "--dry-run"); code != 0 || !strings.Contains(out, "would change") {
		t.Fatalf("%d %s", code, out)
	}
	if _, err := os.Stat(root + "/users"); err == nil {
		t.Fatal("a dry run wrote")
	}
	if code, out := do("sync"); code != 0 || !strings.Contains(out, "1 domains, 1 users") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := do("status"); code != 0 || !strings.Contains(out, "last complete run") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ := do("bogus"); code != 2 {
		t.Fatal(code)
	}
	delete(env, "DYMMER_TOKEN")
	if code, out := do("sync"); code == 0 || !strings.Contains(out, "secret") {
		t.Fatalf("%d %s", code, out)
	}
}
