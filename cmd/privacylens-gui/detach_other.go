//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// detach puts the background server in its own session, so it outlives the
// launcher and is not tied to a terminal the launcher was started from.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
