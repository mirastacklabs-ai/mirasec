//go:build windows

package networkdiscovery

import "os/exec"

func setProcessGroup(*exec.Cmd) {}

// killProcessGroup kills the single process; Windows has no process groups here.
func killProcessGroup(cmd *exec.Cmd) {
	_ = cmd.Process.Kill()
}
