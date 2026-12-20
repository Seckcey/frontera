package tunnel

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

func init() {
	linePriority = func(c *exec.Cmd) {
		c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.BELOW_NORMAL_PRIORITY_CLASS, HideWindow: true}
	}
}
