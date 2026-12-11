package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	published := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/mail_servers/domains" {
			w.Write([]byte(`{"status":"ok","domains":["one.test"]}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/records") {
			if r.Method == http.MethodPost {
				body, _ := io.ReadAll(r.Body)
				var sent struct {
					Record struct {
						Content struct{ Value string }
					}
				}
				json.Unmarshal(body, &sent)
				published = sent.Record.Content.Value
				w.WriteHeader(201)
				w.Write([]byte(`{"status":"ok","id":"r"}`))
				return
			}
			records := []map[string]any{}
			if published != "" {
				records = append(records, map[string]any{"id": "r", "content": map[string]string{"value": published}})
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "ok", "records": records})
			return
		}
		w.Write([]byte(`{"status":"ok","identities":[{"username":"ann","enabled":true,"password_hash":"SECRETHASH"}]}`))
	}))
	defer server.Close()
	root := t.TempDir()
	config := filepath.Join(root, "mailserver.yaml")
	os.WriteFile(config, []byte("variant: docker\napi_url: "+server.URL+"\nusers_file: "+root+"/users\nmaps_dir: "+root+
		"\ndkim_dir: "+root+"/dkim\ndkim_uid: -1\ndkim_gid: -1\nstate_dir: "+root+"/state\npause_file: "+root+"/paused\n"), 0o600)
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
	if published == "" {
		t.Fatal("no DKIM record was published")
	}
	if code, _ := do("import-dkim-key", "one.test"); code != 2 {
		t.Fatal("a missing argument was accepted")
	}
	if code, out := do("import-dkim-key", "one.test", root+"/dkim/one.test.mail.key"); code != 0 {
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

func TestWhatACommandPrintsIsOnlyKeptWhenItFails(t *testing.T) {
	var out bytes.Buffer
	run := execute(&out)
	// bastille prints «[jail]:» on the error output even when it works: that is not for the log
	if err := run("sh", "-c", "echo '[rspamd]:' >&2; echo output; exit 0"); err != nil || out.Len() != 0 {
		t.Fatalf("a command that worked left %q (%v)", out.String(), err)
	}
	if err := run("sh", "-c", "echo '[rspamd]:' >&2; echo 'doveconf: bad' >&2; exit 3"); err == nil {
		t.Fatal("a failure was hidden")
	}
	if !strings.Contains(out.String(), "doveconf: bad") {
		t.Fatalf("what a command that failed said is lost: %q", out.String())
	}
}
