//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package prompt

import "os"

func echoOff(*os.File) (func(), error) { return nil, ErrNoTerminal }
