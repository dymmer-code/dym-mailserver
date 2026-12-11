package mailbox

import (
	"strings"
	"testing"
	"time"
)

func TestASnapshotIsMadeAndOnlyOurOldOnesGo(t *testing.T) {
	var commands []string
	run := func(name string, args ...string) ([]byte, error) {
		commands = append(commands, name+" "+strings.Join(args, " "))
		if args[0] == "list" {
			return []byte("z/m@mine-20260101T000000Z\nz/m@other\nz/m@mine-20260102T000000Z\nz/m@mine-20260103T000000Z\n"), nil
		}
		return nil, nil
	}
	snapshot := Snapshot(run, "z/m", "mine-", 2, func() time.Time { return time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC) })
	if err := snapshot(); err != nil {
		t.Fatal(err)
	}
	if commands[0] != "/sbin/zfs snapshot z/m@mine-20260103T000000Z" || commands[len(commands)-1] != "/sbin/zfs destroy z/m@mine-20260101T000000Z" || len(commands) != 3 {
		t.Fatal(commands)
	}
	if Snapshot(run, "", "mine-", 2, time.Now) != nil {
		t.Fatal("without a dataset there is no snapshot")
	}
}
