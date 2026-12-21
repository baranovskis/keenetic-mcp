//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package prompt

import (
	"os"
	"sync"
	"syscall"
	"unsafe"
)

func echoOff(f *os.File) (func(), error) {
	fd := f.Fd()
	var saved syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGet, uintptr(unsafe.Pointer(&saved))); errno != 0 {
		return nil, ErrNoTerminal
	}
	quiet := saved
	quiet.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSet, uintptr(unsafe.Pointer(&quiet))); errno != 0 {
		return nil, errno
	}
	var once sync.Once
	return func() {
		once.Do(func() { syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSet, uintptr(unsafe.Pointer(&saved))) })
	}, nil
}
