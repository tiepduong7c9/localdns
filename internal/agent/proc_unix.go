//go:build unix

package agent

import (
	"errors"
	"syscall"
)

// processAlive reports whether a process with this PID exists. EPERM means
// it exists but belongs to another user (a root agent seen by a normal user).
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
