//go:build unix

package childproc

import (
	"os/exec"
	"syscall"
)

func setCredential(cmd *exec.Cmd, c Credential) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.UID, Gid: c.GID}}
	return nil
}
