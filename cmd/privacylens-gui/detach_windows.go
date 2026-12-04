//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// detach starts the background server without a console and in its own
// process group, so it outlives the launcher.
func detach(cmd *exec.Cmd) {
	const (
		detachedProcess       = 0x00000008
		createNewProcessGroup = 0x00000200
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: detachedProcess | createNewProcessGroup,
		HideWindow:    true,
	}
}
