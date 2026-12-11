// Package run is one pass of the synchronization: all or nothing.
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
	"github.com/dymmer-code/dym-mailserver/internal/maps"
)

// Source is where domains and identities come from.
type Source interface {
	Domains(context.Context) ([]string, error)
	Identities(context.Context, string) ([]dymmer.Identity, error)
}

type Syncer struct {
	Config Config
	Source Source
	DryRun bool
	Exec   func(name string, args ...string) error
}

// Result of a run: why nothing was done, or what was found and which files changed (or would, in a dry run).
type Result struct {
	Skipped string
	Domains int
	Users   int
	Changed []string
}

// Status is what is kept of the last run.
type Status struct {
	At          string `json:"at"`
	OK          bool   `json:"ok"`
	Message     string `json:"message"`
	LastSuccess string `json:"last_success,omitempty"`
}

const (
	statusFile  = "status.json"
	pendingFile = "apply-pending"
	marker      = ".generation"
)

// Run does one pass and, unless it is a dry run or another one is running, keeps how it went.
func (s Syncer) Run(ctx context.Context) (Result, error) {
	if exists(s.Config.PauseFile) {
		return Result{Skipped: fmt.Sprintf("paused (%s exists)", s.Config.PauseFile)}, nil
	}
	if s.DryRun {
		return s.pass(ctx)
	}
	unlock, ok, err := lock(s.Config.StateDir)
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
	return result, err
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
	if result.Users == 0 && rows(string(previous)) > 0 {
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
	previous, _ := ReadStatus(s.Config.StateDir)
	status := Status{At: time.Now().UTC().Format(time.RFC3339), OK: failure == nil, LastSuccess: previous.LastSuccess}
	switch {
	case failure != nil:
		status.Message = failure.Error()
	case result.Skipped != "":
		status.Message = result.Skipped
	default:
		status.Message = fmt.Sprintf("%d domains, %d users", result.Domains, result.Users)
		status.LastSuccess = status.At
	}
	content, err := json.Marshal(status)
	if err == nil {
		// Not being able to keep the status does not undo the run.
		_ = replace(filepath.Join(s.Config.StateDir, statusFile), string(content)+"\n")
	}
}

// ReadStatus gives how the last run went.
func ReadStatus(dir string) (Status, error) {
	var status Status
	content, err := os.ReadFile(filepath.Join(dir, statusFile))
	if err != nil {
		return status, err
	}
	return status, json.Unmarshal(content, &status)
}
