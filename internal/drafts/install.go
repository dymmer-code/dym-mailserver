package drafts

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dymmer-code/dym-mailserver/internal/files"
	"github.com/dymmer-code/dym-mailserver/internal/mailbox"
)

// The names of the files, in the directory of the configuration of Rspamd but the last, of Postfix.
const (
	RulesMap  = "newsletter_drafts.map"
	ruleFile  = "newsletter-drafts.lua"
	localFile = "rspamd.local.lua"
	AliasMap  = "newsletter_drafts"
)

//go:embed rule.lua
var rule string

// loaderLine is the line of the local rules of Rspamd that loads ours, by the path Rspamd sees; nothing happens without
// the file.
func loaderLine(rulesInside string) string {
	path := rulesInside + "/" + ruleFile
	return "do local f = io.open('" + path + "'); if f then f:close(); dofile('" + path + "') end end"
}

// installRule puts the rule of Rspamd in place, with the addresses it judges, and reloads Rspamd if it changed.
func (c Collector) installRule(rules string) error {
	// The addresses first: the rule reads them as soon as it is loaded.
	if _, err := files.Update(filepath.Join(c.RspamdDir, RulesMap), rules, 0o644); err != nil {
		return err
	}
	path := filepath.Join(c.RspamdDir, ruleFile)
	changed, err := files.Update(path, strings.ReplaceAll(rule, "@MAP@", c.RspamdInside+"/"+RulesMap), 0o644)
	if err != nil {
		return err
	}
	added, err := c.Load(loaderLine(c.RspamdInside))
	if err != nil {
		return err
	}
	if !changed && !added {
		return nil
	}
	if err := c.ReloadRules(); err != nil {
		// Without the file nothing is loaded, and the next run tries again.
		return errors.Join(fmt.Errorf("the rule of Rspamd was not taken: %w", err), os.Remove(path))
	}
	return nil
}

// Server applies what was written to Postfix and Rspamd, in their jails or containers.
type Server struct {
	Run mailbox.Command
	// Postfix and Rspamd are how a command is run inside each one; Reload is the whole command that reloads Rspamd.
	Postfix, Rspamd, Reload []string
	// MapsDir is where the maps of Postfix are and RulesDir the rule, as seen from here; the Inside ones as seen
	// by the services.
	MapsDir, MapsInside, RulesDir, RulesInside string
	// LocalInside is the file of the local rules when it can only be reached from inside Rspamd; without it, it is in
	// RulesDir.
	LocalInside string
}

func (s Server) in(prefix []string, args ...string) ([]byte, error) {
	all := append(slices.Clone(prefix), args...)
	return s.Run(all[0], all[1:]...)
}

// Adds the line at the top of the file unless it is there: `$1` the line, `$2` the file.
const addLine = `grep -qxF -- "$1" "$2" 2>/dev/null && exit 0; touch "$2" && { printf '%s\n' "$1"; cat "$2"; } > "$2.new" && cat "$2.new" > "$2" && rm "$2.new" && echo added`

// Load makes the local rules of Rspamd load ours, and says whether they did not yet.
func (s Server) Load(line string) (bool, error) {
	if s.LocalInside != "" {
		output, err := s.in(s.Rspamd, "sh", "-c", addLine, "sh", line, s.LocalInside)
		if err != nil {
			return false, fmt.Errorf("the local rules of Rspamd could not be written: %w", err)
		}
		return strings.TrimSpace(string(output)) == "added", nil
	}
	local := filepath.Join(s.RulesDir, localFile)
	content, err := os.ReadFile(local)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if strings.Contains("\n"+string(content), "\n"+line+"\n") {
		return false, nil
	}
	return true, files.Replace(local, line+"\n"+string(content), 0o644)
}

// ReloadRules has Rspamd check its configuration and read it again.
func (s Server) ReloadRules() error {
	if _, err := s.in(s.Rspamd, "rspamadm", "configtest"); err != nil {
		return fmt.Errorf("configtest of Rspamd: %w", err)
	}
	if _, err := s.Run(s.Reload[0], s.Reload[1:]...); err != nil {
		return fmt.Errorf("reload of Rspamd: %w", err)
	}
	return nil
}

// Alias has Postfix deliver the addresses of the map, compiling it and adding it to its virtual aliases when it
// is missing there: whoever writes main.cf again gets it back.
func (s Server) Alias(mapChanged bool) error {
	entry := "hash:" + s.MapsInside + "/" + AliasMap
	output, err := s.in(s.Postfix, "postconf", "-h", "virtual_alias_maps")
	if err != nil {
		return fmt.Errorf("the virtual aliases of Postfix could not be read: %w", err)
	}
	current := strings.TrimSpace(string(output))
	listed := slices.Contains(strings.FieldsFunc(current, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }), entry)
	_, compiled := os.Stat(filepath.Join(s.MapsDir, AliasMap+".db"))
	if listed && !mapChanged && compiled == nil {
		return nil
	}
	if _, err := s.in(s.Postfix, "postmap", entry); err != nil {
		return fmt.Errorf("postmap of %s: %w", AliasMap, err)
	}
	if !listed {
		value := entry
		if current != "" {
			value = current + ", " + entry
		}
		if _, err := s.in(s.Postfix, "postconf", "-e", "virtual_alias_maps = "+value); err != nil {
			return fmt.Errorf("the virtual aliases of Postfix could not be written: %w", err)
		}
	}
	if _, err := s.in(s.Postfix, "postfix", "reload"); err != nil {
		return fmt.Errorf("reload of Postfix: %w", err)
	}
	return nil
}
