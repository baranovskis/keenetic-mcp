//go:build windows

package prompt

import (
	"os"
	"syscall"
)

// kernel32.dll is a KnownDLL: always mapped from System32.
var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

const enableEchoInput = 0x0004

func echoOff(f *os.File) (func() error, error) {
	handle := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(handle, &mode); err != nil {
		return nil, ErrNoTerminal
	}
	if err := setMode(handle, mode&^enableEchoInput); err != nil {
		return nil, err
	}
	return func() error { return setMode(handle, mode) }, nil
}

func setMode(handle syscall.Handle, mode uint32) error {
	// The error is only meaningful when the call reports failure.
	if ok, _, err := setConsoleMode.Call(uintptr(handle), uintptr(mode)); ok == 0 {
		return err
	}
	return nil
}
