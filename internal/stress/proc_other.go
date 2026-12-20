//go:build !unix

package stress

import "os/exec"

// killGroupOnCancel does nothing here: without process groups only the shell
// itself is killed on timeout, and WaitDelay bounds how long Run then waits.
func killGroupOnCancel(cmd *exec.Cmd) {}
