//go:build unix

package stress

import (
	"os/exec"
	"syscall"
)

// killGroupOnCancel puts the command in its own process group and, when its
// context ends, kills the whole group.
func killGroupOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
