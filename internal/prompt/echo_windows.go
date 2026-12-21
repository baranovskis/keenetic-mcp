//go:build windows

package prompt

import (
	"os"
	"syscall"
)

// kernel32.dll is a KnownDLL: always mapped from System32.
var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

const enableEchoInput = 0x0004

func echoOff(f *os.File) (func(), error) {
	handle := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(handle, &mode); err != nil {
		return nil, ErrNoTerminal
	}
	if ok, _, err := setConsoleMode.Call(uintptr(handle), uintptr(mode&^enableEchoInput)); ok == 0 {
		return nil, err
	}
	return func() { setConsoleMode.Call(uintptr(handle), uintptr(mode)) }, nil
}
