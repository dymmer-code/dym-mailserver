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
	Variant string `yaml:"variant"`
	APIURL  string `yaml:"api_url"`
	// Project and VolumesDir are only of `docker`: the Compose project of the mail stack, whose containers are
	// `<project>-<service>-1`, and where Docker keeps its volumes. The plugin runs on their host.
	Project    string `yaml:"project"`
	VolumesDir string `yaml:"volumes_dir"`
	UsersFile  string `yaml:"users_file"`
	MapsDir    string `yaml:"maps_dir"`
	// DovecotJail is only of `jails`.
	DovecotJail string `yaml:"dovecot_jail"`
	// Doveadm is how to run it, and MailRoot where the mail is: for `usage`, `retention` and `purge-storages`.
	Doveadm   []string   `yaml:"doveadm"`
	MailRoot  string     `yaml:"mail_root"`
	Retention *Retention `yaml:"retention"`
	Purge     *Purge     `yaml:"purge"`
	// DMARC is only of the server whose mailbox collects the reports.
	DMARC *DMARC `yaml:"dmarc"`
	// Newsletters is only of the server that sends them.
	Newsletters *Newsletters `yaml:"newsletters"`
	// Drafts is only of the server whose mailbox takes the campaigns written by email.
	Drafts *Drafts `yaml:"drafts"`
	// Communications is only of the server that sends the notices of the bounces.
	Communications *Communications `yaml:"communications"`
	// CDR keeps the record of the deliveries: only where the log of Postfix is.
	CDR *CDR `yaml:"cdr"`
	// Learning is only of the server whose users correct the spam filter.
	Learning *Learning `yaml:"learning"`
	// Certificates are kept only if this is given.
	Certificates *Certificates `yaml:"certificates"`
	// Jail and JailMapsDir are only of `jails`: the jail of Postfix and MapsDir as seen from inside it.
	Jail        string `yaml:"jail"`
	JailMapsDir string `yaml:"jail_maps_dir"`
	// DKIMDir is where the signer reads `<domain>.mail.key`.
	DKIMDir string `yaml:"dkim_dir"`
	// DKIMUID and DKIMGID are of `docker`: who owns the keys, -1 to leave them.
	DKIMUID int `yaml:"dkim_uid"`
	DKIMGID int `yaml:"dkim_gid"`
	// RspamdJail, JailDKIMDir and DKIMOwner are of `jails`: the owner is a name inside the jail of Rspamd.
	RspamdJail  string `yaml:"rspamd_jail"`
	JailDKIMDir string `yaml:"jail_dkim_dir"`
	DKIMOwner   string `yaml:"dkim_owner"`
	PauseFile   string `yaml:"pause_file"`
	// Schedule changes when `run` runs each function.
	Schedule map[string]Calendar `yaml:"schedule"`
	StateDir string              `yaml:"state_dir"`
	// After are commands run after each complete run, for what is particular to one installation.
	After [][]string `yaml:"after"`
}

// jails is where the jails of Bastille are.
const jails = "/usr/local/bastille/jails"

const (
	composeProject = "dymmer-mail"
	dockerVolumes  = "/var/lib/docker/volumes"
)

// volume is where a volume of the Compose stack is in its host.
func (c Config) volume(name string) string {
	return c.VolumesDir + "/" + c.Project + "_" + name + "/_data"
}

// In is how a command is run inside the service of the mail that is asked for: its jail or its container.
func (c Config) In(service string) []string {
	if c.Variant == "docker" {
		return []string{"/usr/bin/docker", "exec", c.Container(service)}
	}
	jail := map[string]string{"postfix": c.Jail, "dovecot": c.DovecotJail, "rspamd": c.RspamdJail}[service]
	return []string{"/usr/sbin/jexec", jail}
}

// Container is the name of the container of a service.
func (c Config) Container(service string) string { return c.Project + "-" + service + "-1" }

// Defaults are the places of the Compose stack of the `mail` repository and of the Bastille jails.
func Defaults(variant string) (Config, error) {
	return defaults(variant, composeProject, dockerVolumes)
}

func defaults(variant, project, volumes string) (Config, error) {
	config := Config{Variant: variant, APIURL: "https://dymmer.com"}
	switch variant {
	case "docker":
		config.Project, config.VolumesDir = project, volumes
		config.UsersFile = config.volume("dovecot-users") + "/users"
		config.MapsDir = config.volume("postfix-dynamic")
		config.MailRoot = config.volume("mail")
		config.DKIMDir = config.volume("dkim")
		config.DKIMUID, config.DKIMGID = 11333, 11333
		config.StateDir = "/var/lib/dym-mailserver"
		config.PauseFile = config.StateDir + "/paused"
	case "jails":
		config.UsersFile = jails + "/dovecot/root/usr/local/etc/dovecot/users"
		config.MapsDir = jails + "/postfix/root/usr/local/etc/postfix"
		config.Jail = "postfix"
		config.JailMapsDir = "/usr/local/etc/postfix"
		config.DKIMDir = jails + "/rspamd/root/var/lib/rspamd/dkim"
		config.DKIMUID, config.DKIMGID = -1, -1
		config.RspamdJail = "rspamd"
		config.DovecotJail = "dovecot"
		config.MailRoot = jails + "/dovecot/root/mail"
		config.Doveadm = []string{"/usr/sbin/jexec", "dovecot", "doveadm"}
		config.JailDKIMDir = "/var/lib/rspamd/dkim"
		config.DKIMOwner = "rspamd:rspamd"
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
	given := struct {
		Variant string `yaml:"variant"`
		Project string `yaml:"project"`
		Volumes string `yaml:"volumes_dir"`
	}{Project: composeProject, Volumes: dockerVolumes}
	if err := yaml.Unmarshal(content, &given); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if given.Variant != "" {
		variant = given.Variant
	}
	config, err := defaults(variant, given.Project, given.Volumes)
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
	if r := config.Retention; r != nil && r.Days == 0 {
		r.Days = 60
	}
	if p := config.Purge; p != nil && p.Max == 0 {
		p.Max = 3
	}
	if d := config.DMARC; d != nil {
		if err := d.complete(); err != nil {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	if n := config.Newsletters; n != nil {
		if err := n.complete(); err != nil {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	if d := config.Drafts; d != nil {
		if err := d.complete(config); err != nil {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	if c := config.Communications; c != nil {
		if err := c.complete(); err != nil {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	if l := config.Learning; l != nil {
		if err := l.complete(); err != nil {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	if config.Certificates != nil {
		if err := config.Certificates.complete(config); err != nil {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	return config, nil
}
