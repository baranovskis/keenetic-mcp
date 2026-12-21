//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package prompt

import (
	"os"
	"sync"
	"syscall"
	"unsafe"
)

func echoOff(f *os.File) (func() error, error) {
	fd := f.Fd()
	var saved syscall.Termios
	if err := ioctl(fd, ioctlGet, &saved); err != nil {
		return nil, ErrNoTerminal
	}
	quiet := saved
	quiet.Lflag &^= syscall.ECHO
	if err := ioctl(fd, ioctlSet, &quiet); err != nil {
		return nil, err
	}
	var once sync.Once
	var err error
	return func() error {
		once.Do(func() { err = ioctl(fd, ioctlSet, &saved) })
		return err
	}, nil
}

// ioctl gets or sets the terminal's attributes. The kernel takes the struct
// by address, which only unsafe can give a system call.
func ioctl(fd, request uintptr, t *syscall.Termios) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(t))); errno != 0 { // #nosec G103 -- converted in the call itself, as unsafe.Pointer's rules allow
		return errno
	}
	return nil
}
