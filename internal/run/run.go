// Package run is one pass of the synchronization: all or nothing.
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/certs"
	"github.com/dymmer-code/dym-mailserver/internal/dkim"
	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/maps"
)

// Source is where domains, identities and records are.
type Source interface {
	dkim.DNS
	certs.DNS
	Domains(context.Context) ([]string, error)
	Identities(context.Context, string) ([]dymmer.Identity, error)
}

type Syncer struct {
	Config Config
	Source Source
	DryRun bool
	Exec   func(name string, args ...string) error
	// Issuer gets the certificates; nil is the ACME server of the configuration.
	Issuer certs.Issuer
}

// Result of a run: why nothing was done, or what was found and which files changed (or would, in a dry run).
type Result struct {
	Skipped string
	Domains int
	Users   int
	Changed []string
	// DKIM says what was done for each domain that needed something.
	DKIM []string
	// Certificates says what was done for each name that needed something.
	Certificates []string
	// What failed of the certificates, and whether they were looked at: they keep their own status.
	certificatesFailed error
	certificatesRan    bool
}

// Status is what is kept of the last run.
type Status struct {
	At          string `json:"at"`
	OK          bool   `json:"ok"`
	Message     string `json:"message"`
	LastSuccess string `json:"last_success,omitempty"`
}

const (
	syncName = "sync"
	// certificatesName is the part of a run of sync that keeps its status apart.
	certificatesName = "certificates"
	syncLock         = "lock"
	pendingFile      = "apply-pending"
	marker           = ".generation"
)

// Run does one pass and, unless it is a dry run or another one is running, keeps how it went.
func (s Syncer) Run(ctx context.Context) (Result, error) {
	if exists(s.Config.PauseFile) {
		return Result{Skipped: fmt.Sprintf("paused (%s exists)", s.Config.PauseFile)}, nil
	}
	if s.DryRun {
		return s.pass(ctx)
	}
	unlock, ok, err := lock(s.Config.StateDir, syncLock)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{Skipped: "another run is in progress"}, nil
	}
	defer unlock()

	result, err := s.pass(ctx)
	// A run that was stopped by maintenance or by having no domains is not a success: its date must grow old.
	s.record(result, err)
	// A certificate that fails does not make the rest look stopped, nor the other way round.
	return result, errors.Join(err, result.certificatesFailed)
}

func (s Syncer) pass(ctx context.Context) (Result, error) {
	domains, err := s.Source.Domains(ctx)
	if errors.Is(err, dymmer.ErrMaintenance) {
		return Result{Skipped: err.Error()}, nil
	} else if err != nil {
		return Result{}, err
	}
	if len(domains) == 0 {
		return Result{Skipped: "no domains assigned to this server: nothing is changed"}, nil
	}

	// A domain whose key fails does not stop the others, nor the identities.
	signed, failedKeys := s.keys(ctx, domains)
	if errors.Is(failedKeys, dymmer.ErrMaintenance) {
		return Result{Skipped: failedKeys.Error()}, nil
	}
	result, err := s.identities(ctx, domains)
	result.DKIM = signed
	if result.Skipped != "" {
		return result, errors.Join(failedKeys, err)
	}
	// The certificates come last, as asking for one takes a while.
	certificates, failedCertificates := s.certificates(ctx, domains)
	result.Certificates = certificates
	if errors.Is(failedCertificates, dymmer.ErrMaintenance) {
		result.Skipped, failedCertificates = dymmer.ErrMaintenance.Error(), nil
	}
	result.certificatesFailed, result.certificatesRan = failedCertificates, s.Config.Certificates != nil
	if s.DryRun {
		return result, errors.Join(failedKeys, err, failedCertificates)
	}
	return result, errors.Join(failedKeys, err)
}

func (s Syncer) dkimKeys() dkim.Keys {
	return dkim.Keys{DNS: s.Source, Dir: s.Config.DKIMDir, Own: s.own, DryRun: s.DryRun}
}

func (s Syncer) keys(ctx context.Context, domains []string) (done []string, failed error) {
	keys := s.dkimKeys()
	var failures []error
	for _, domain := range domains {
		did, err := keys.Reconcile(ctx, domain)
		if errors.Is(err, dymmer.ErrMaintenance) {
			return done, dymmer.ErrMaintenance
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("DKIM of %s: %w", domain, err))
		} else if did != "" {
			done = append(done, domain+": "+did)
		}
	}
	return done, errors.Join(failures...)
}

// own gives a key to whoever signs: by number in the volume of a container, by name inside a jail.
func (s Syncer) own(file string) error {
	if s.Config.Variant == "jails" {
		if s.Config.DKIMOwner == "" {
			return nil
		}
		inside := s.Config.JailDKIMDir + "/" + filepath.Base(file)
		return s.Exec("bastille", "cmd", s.Config.RspamdJail, "chown", s.Config.DKIMOwner, inside)
	}
	if owned(file, s.Config.DKIMUID, s.Config.DKIMGID) {
		return nil
	}
	return os.Chown(file, s.Config.DKIMUID, s.Config.DKIMGID)
}

// ImportKey installs the original DKIM key of a domain of this server, under the same lock as a run.
func (s Syncer) ImportKey(ctx context.Context, domain, source string) error {
	unlock, ok, err := lock(s.Config.StateDir, syncLock)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("a run is in progress: try again")
	}
	defer unlock()
	domains, err := s.Source.Domains(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(domains, domain) {
		return fmt.Errorf("%s is not a domain of this server", domain)
	}
	return s.dkimKeys().Import(ctx, domain, source)
}

func (s Syncer) identities(ctx context.Context, domains []string) (Result, error) {
	identities := map[string][]dymmer.Identity{}
	for _, domain := range domains {
		list, err := s.Source.Identities(ctx, domain)
		if errors.Is(err, dymmer.ErrMaintenance) {
			return Result{Skipped: err.Error()}, nil
		} else if err != nil {
			return Result{}, err
		}
		identities[domain] = list
	}

	files, err := maps.Render(domains, identities)
	if err != nil {
		return Result{}, err
	}
	result := Result{Domains: len(domains), Users: rows(files[maps.Users])}

	previous, err := os.ReadFile(s.Config.UsersFile)
	if err != nil && !os.IsNotExist(err) {
		return Result{}, err
	}
	if s.Config.Drafts != nil && s.Config.Drafts.Mailbox == maps.Collector {
		maps.AddCollector(files)
	}
	if result.Users == 0 && rows(maps.WithoutCollector(string(previous))) > 0 {
		return Result{}, errors.New("refusing to replace a users file that has users with an empty one")
	}

	// Dovecot first: whoever receives mail has to exist there.
	names := append([]string{maps.Users}, maps.PostfixMaps...)
	paths := map[string]string{maps.Users: s.Config.UsersFile}
	for _, name := range maps.PostfixMaps {
		paths[name] = filepath.Join(s.Config.MapsDir, name)
	}
	for _, name := range names {
		current, err := os.ReadFile(paths[name])
		if err != nil && !os.IsNotExist(err) {
			return Result{}, err
		}
		if err != nil || string(current) != files[name] {
			result.Changed = append(result.Changed, name)
		}
	}
	if s.DryRun {
		return result, nil
	}

	// What has to be applied is noted before it is written, so a run that is cut short is completed by the next one.
	pending := filepath.Join(s.Config.StateDir, pendingFile)
	if len(result.Changed) > 0 || s.notCompiled() {
		if err := os.WriteFile(pending, nil, 0o600); err != nil {
			return Result{}, err
		}
	}
	for _, name := range result.Changed {
		if err := replace(paths[name], files[name]); err != nil {
			return Result{}, err
		}
	}
	if exists(pending) {
		if err := s.apply(); err != nil {
			return Result{}, err
		}
		if err := os.Remove(pending); err != nil {
			return Result{}, err
		}
	}
	for _, command := range s.Config.After {
		if len(command) == 0 {
			continue
		}
		if err := s.Exec(command[0], command[1:]...); err != nil {
			return result, fmt.Errorf("%s: %w", command[0], err)
		}
	}
	return result, nil
}

// notCompiled says whether Postfix lacks a compiled map, which only the jails compile from here.
func (s Syncer) notCompiled() bool {
	if s.Config.Variant != "jails" {
		return false
	}
	for _, name := range maps.PostfixMaps {
		if !exists(filepath.Join(s.Config.MapsDir, name+".db")) {
			return true
		}
	}
	return false
}

func (s Syncer) apply() error {
	// The containers watch the marker and compile and reload by themselves.
	if s.Config.Variant == "docker" {
		return touch(filepath.Join(s.Config.MapsDir, marker))
	}
	for _, name := range maps.PostfixMaps {
		err := s.Exec("bastille", "cmd", s.Config.Jail, "postmap", "hash:"+s.Config.JailMapsDir+"/"+name)
		if err != nil {
			return fmt.Errorf("postmap of %s: %w", name, err)
		}
	}
	if err := s.Exec("bastille", "service", s.Config.Jail, "postfix", "reload"); err != nil {
		return fmt.Errorf("reload of Postfix: %w", err)
	}
	return nil
}

func rows(users string) (n int) {
	for line := range strings.Lines(users) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			n++
		}
	}
	return n
}

func (s Syncer) record(result Result, failure error) {
	message := fmt.Sprintf("%d domains, %d users", result.Domains, result.Users)
	if result.Skipped != "" {
		message = result.Skipped
	}
	record(s.Config.StateDir, syncName, message, failure, result.Skipped == "")
	if result.certificatesRan {
		if result.Skipped != "" {
			message = result.Skipped
		} else {
			message = fmt.Sprintf("%d domains", result.Domains)
		}
		record(s.Config.StateDir, certificatesName, message, result.certificatesFailed, result.Skipped == "")
	}
}

// record keeps how a run went; the date of the last success only moves with a complete one.
func record(dir, name, message string, failure error, complete bool) {
	previous, _ := ReadStatus(dir, name)
	status := Status{At: time.Now().UTC().Format(time.RFC3339), OK: failure == nil, Message: message, LastSuccess: previous.LastSuccess}
	if failure != nil {
		status.Message = failure.Error()
	} else if complete {
		status.LastSuccess = status.At
		// What a monitor reads: the date of this file only moves with a complete run.
		_ = touch(filepath.Join(dir, name+".last-success"))
	}
	content, err := json.Marshal(status)
	if err == nil {
		// Not being able to keep the status does not undo the run.
		_ = replace(filepath.Join(dir, statusFile(name)), string(content)+"\n")
	}
}

func statusFile(name string) string {
	if name == syncName {
		return "status.json"
	}
	return "status-" + name + ".json"
}

// ReadStatus gives how the last run of one of Names went.
func ReadStatus(dir, name string) (Status, error) {
	var status Status
	content, err := os.ReadFile(filepath.Join(dir, statusFile(name)))
	if err != nil {
		return status, err
	}
	return status, json.Unmarshal(content, &status)
}
