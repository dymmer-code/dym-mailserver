//go:build darwin || freebsd

package cdr

import (
	"fmt"
	"os"
	"syscall"
)

// fileIdentity tells a file from another that has the same first line.
func fileIdentity(info os.FileInfo) string {
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d:%d", stat.Dev, stat.Ino, stat.Ctimespec.Nano())
}
