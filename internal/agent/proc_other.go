//go:build !unix

package agent

// processAlive cannot check cheaply here; rely on status freshness instead.
func processAlive(pid int) bool { return pid > 0 }
