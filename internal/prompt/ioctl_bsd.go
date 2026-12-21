//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package prompt

import "syscall"

const (
	ioctlGet = syscall.TIOCGETA
	ioctlSet = syscall.TIOCSETA
)
