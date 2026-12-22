package drafts

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

// The line of the local rules of Rspamd that loads ours, by the path Rspamd sees; nothing happens without the file.
const loader = "do local f = io.open('/usr/local/etc/rspamd/newsletter-drafts.lua'); " +
	"if f then f:close(); dofile('/usr/local/etc/rspamd/newsletter-drafts.lua') end end"

// installRule puts the rule of Rspamd in place, with the addresses it judges, and reloads Rspamd if it changed.
func (c Collector) installRule(rules string) error {
	// The addresses first: the rule reads them as soon as it is loaded.
	if _, err := files.Update(filepath.Join(c.RspamdDir, RulesMap), rules, 0o644); err != nil {
		return err
	}
	path := filepath.Join(c.RspamdDir, ruleFile)
	changed, err := files.Update(path, rule, 0o644)
	if err != nil {
		return err
	}
	local := filepath.Join(c.RspamdDir, localFile)
	content, err := os.ReadFile(local)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !strings.Contains("\n"+string(content), "\n"+loader+"\n") {
		if err := files.Replace(local, loader+"\n"+string(content), 0o644); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return nil
	}
	if err := c.ReloadRules(); err != nil {
		// Without the file nothing is loaded, and the next run tries again.
		return errors.Join(fmt.Errorf("the rule of Rspamd was not taken: %w", err), os.Remove(path))
	}
	return nil
}

// Jails applies what was written to Postfix and Rspamd in their jails.
type Jails struct {
	Run             mailbox.Command
	Postfix, Rspamd string
	// MapsDir is where the maps of Postfix are, JailMapsDir the same seen from inside its jail.
	MapsDir, JailMapsDir string
}

const jexec = "/usr/sbin/jexec"

// ReloadRules has Rspamd check its configuration and read it again.
func (j Jails) ReloadRules() error {
	if _, err := j.Run(jexec, j.Rspamd, "/usr/local/bin/rspamadm", "configtest"); err != nil {
		return fmt.Errorf("configtest of Rspamd: %w", err)
	}
	if _, err := j.Run(jexec, j.Rspamd, "/usr/sbin/service", "rspamd", "reload"); err != nil {
		return fmt.Errorf("reload of Rspamd: %w", err)
	}
	return nil
}

// Alias has Postfix deliver the addresses of the map, compiling it and adding it to its virtual aliases when it
// is missing there: whoever writes main.cf again gets it back.
func (j Jails) Alias(mapChanged bool) error {
	const postconf = "/usr/local/sbin/postconf"
	entry := "hash:" + j.JailMapsDir + "/" + AliasMap
	output, err := j.Run(jexec, j.Postfix, postconf, "-h", "virtual_alias_maps")
	if err != nil {
		return fmt.Errorf("the virtual aliases of Postfix could not be read: %w", err)
	}
	current := strings.TrimSpace(string(output))
	listed := false
	for _, one := range strings.FieldsFunc(current, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		listed = listed || one == entry
	}
	_, compiled := os.Stat(filepath.Join(j.MapsDir, AliasMap+".db"))
	if listed && !mapChanged && compiled == nil {
		return nil
	}
	if _, err := j.Run(jexec, j.Postfix, "/usr/local/sbin/postmap", entry); err != nil {
		return fmt.Errorf("postmap of %s: %w", AliasMap, err)
	}
	if !listed {
		value := entry
		if current != "" {
			value = current + ", " + entry
		}
		if _, err := j.Run(jexec, j.Postfix, postconf, "-e", "virtual_alias_maps = "+value); err != nil {
			return fmt.Errorf("the virtual aliases of Postfix could not be written: %w", err)
		}
	}
	if _, err := j.Run(jexec, j.Postfix, "/usr/local/sbin/postfix", "reload"); err != nil {
		return fmt.Errorf("reload of Postfix: %w", err)
	}
	return nil
}
