package run

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"gopkg.in/yaml.v3"
)

// Config says where the files of this host are and how they are applied.
type Config struct {
	Variant   string `yaml:"variant"`
	APIURL    string `yaml:"api_url"`
	UsersFile string `yaml:"users_file"`
	MapsDir   string `yaml:"maps_dir"`
	// Jail and JailMapsDir are only of `jails`: the jail of Postfix and MapsDir as seen from inside it.
	Jail        string `yaml:"jail"`
	JailMapsDir string `yaml:"jail_maps_dir"`
	PauseFile   string `yaml:"pause_file"`
	StateDir    string `yaml:"state_dir"`
	// After are commands run after each complete run, for what is particular to one installation.
	After [][]string `yaml:"after"`
}

// Defaults are the places of the Compose stack of the `mail` repository and of the Bastille jails.
func Defaults(variant string) (Config, error) {
	config := Config{Variant: variant, APIURL: "https://dymmer.com"}
	switch variant {
	case "docker":
		config.UsersFile = "/dovecot-users/users"
		config.MapsDir = "/etc/postfix/dynamic"
		config.PauseFile = "/run/sync/paused"
		config.StateDir = "/run/sync/dym-mailserver"
	case "jails":
		jails := "/usr/local/bastille/jails"
		config.UsersFile = jails + "/dovecot/root/usr/local/etc/dovecot/users"
		config.MapsDir = jails + "/postfix/root/usr/local/etc/postfix"
		config.Jail = "postfix"
		config.JailMapsDir = "/usr/local/etc/postfix"
		config.PauseFile = "/var/db/mail-sync-paused"
		config.StateDir = "/var/db/dym-mailserver"
	default:
		return Config{}, fmt.Errorf("the variant has to be docker or jails, not %q", variant)
	}
	return config, nil
}

// Load reads the file over the defaults of its variant. Without a file, the variant has to be given.
func Load(path, variant string) (Config, error) {
	content, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Config{}, err
	}
	var given struct {
		Variant string `yaml:"variant"`
	}
	if err := yaml.Unmarshal(content, &given); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if given.Variant != "" {
		variant = given.Variant
	}
	config, err := Defaults(variant)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return config, nil
	} else if err != nil {
		return Config{}, err
	}
	defer file.Close()
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil && err != io.EOF {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return config, nil
}
