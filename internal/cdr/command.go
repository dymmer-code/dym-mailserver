package cdr

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Defaults are the places of the record and of the log of Postfix in the jails of Bastille.
const (
	DefaultDB  = "/var/db/mail-cdr/cdr.sqlite"
	DefaultLog = "/usr/local/bastille/jails/postfix/root/var/log/maillog"
	minFree    = 1 << 30
)

// Options say what to collect and where.
type Options struct {
	DB   string
	Log  string
	Days int
	// Journal is the name of a container whose journal is read instead of the log.
	Journal string
}

// ErrBusy means another collector or exporter has the record.
var ErrBusy = errors.New("CDR is busy; retry query")

func withLock(path string, wait func(*DB) error) error {
	dir := filepath.Dir(path)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return errors.New("the state directory has to exist and be private")
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrBusy
		}
		return err
	}
	old := syscall.Umask(0o077)
	db, err := Open(path)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	defer db.Close()
	return wait(db)
}

// Collect takes in what is new. If another run has the record it does nothing and says so with ErrBusy; with less than
// 1 GiB free it stops without dropping what is waiting; with gaps in the coverage it takes it in and fails.
func Collect(o Options) (int, error) {
	if o.DB == "" {
		o.DB = DefaultDB
	}
	if o.Log == "" {
		o.Log = DefaultLog
	}
	if o.Days == 0 {
		o.Days = 90
	}
	if o.Days < 7 || o.Days > 365 {
		return 0, errors.New("the retention has to be 7 to 365 days")
	}
	var taken int
	err := withLock(o.DB, func(db *DB) error {
		var stat syscall.Statfs_t
		if err := syscall.Statfs(filepath.Dir(o.DB), &stat); err == nil && uint64(stat.Bavail)*uint64(stat.Bsize) < minFree {
			return errors.New("less than 1 GiB free; collection stopped without dropping pending input")
		}
		if err := db.Prune(o.Days); err != nil {
			return err
		}
		var err error
		if o.Journal != "" {
			taken, err = db.CollectJournal(o.Journal)
		} else {
			taken, err = db.CollectLog(o.Log)
		}
		if err != nil {
			return err
		}
		health, err := db.Health()
		if err != nil {
			return err
		}
		if health["gaps"].(int64) > 0 {
			return errors.New("CDR has coverage gaps; inspect the gaps table")
		}
		return nil
	})
	return taken, err
}

// Main is `dym mailserver cdr collect|export|status`, the interface that the program of before had.
func Main(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "collect" && args[0] != "export" && args[0] != "status") {
		return errors.New("usage: cdr collect|export|status [--db FILE] [--log FILE] [--journal CONTAINER] [--retention-days N] [--after N] [--limit N] [--hash H] [--queue Q]")
	}
	flags := flag.NewFlagSet("cdr", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	o := Options{}
	var after int64
	var limit int
	var hash, queue string
	flags.StringVar(&o.DB, "db", DefaultDB, "")
	flags.StringVar(&o.Log, "log", DefaultLog, "")
	flags.StringVar(&o.Journal, "journal", "", "")
	flags.IntVar(&o.Days, "retention-days", 90, "")
	flags.Int64Var(&after, "after", 0, "")
	flags.IntVar(&limit, "limit", 1000, "")
	flags.StringVar(&hash, "hash", "", "")
	flags.StringVar(&queue, "queue", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("cdr: arguments not understood")
	}
	if limit < 1 || limit > 10000 {
		return errors.New("limit must be 1..10000")
	}
	switch args[0] {
	case "collect":
		_, err := Collect(o)
		if errors.Is(err, ErrBusy) {
			return nil // another collector or exporter owns the record
		}
		return err
	case "status":
		return withLock(o.DB, func(db *DB) error {
			health, err := db.Health()
			if err != nil {
				return err
			}
			return write(out, health)
		})
	default:
		return withLock(o.DB, func(db *DB) error {
			rows, err := db.Export(after, limit, hash, queue)
			if err != nil {
				return err
			}
			return write(out, rows)
		})
	}
}

func write(out io.Writer, value any) error {
	data, err := Encode(value)
	if err != nil {
		return fmt.Errorf("the answer cannot be written: %w", err)
	}
	_, err = out.Write(data)
	return err
}
