//go:build !windows && !darwin && !linux

package secret

func system() (Store, error) { return nil, ErrUnavailable }
