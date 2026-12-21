// Package prompt reads answers from the terminal, including a password with
// echo turned off. It uses only the standard library's syscall package, so
// setup needs no terminal library.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
)

// ErrNoTerminal means input is not a terminal, so it cannot be hidden.
var ErrNoTerminal = errors.New("standard input is not a terminal, so the password cannot be hidden; pipe it in with --password-stdin")

// Reader asks questions on stderr and reads answers from stdin.
type Reader struct {
	in  *os.File
	buf *bufio.Reader
}

// New reads from this process's standard input.
func New() *Reader { return &Reader{in: os.Stdin, buf: bufio.NewReader(os.Stdin)} }

// Line asks a question, offering def when the answer is empty.
func (r *Reader) Line(question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", question)
	}
	answer, err := r.readLine()
	if err != nil {
		return "", err
	}
	if answer == "" {
		return def, nil
	}
	return answer, nil
}

// Piped reads one line without asking, for --password-stdin.
func (r *Reader) Piped() (string, error) { return r.readLine() }

// Hidden asks for a secret with echo off, and puts echo back however the
// read ends, Ctrl+C included.
func (r *Reader) Hidden(question string) (string, error) {
	restore, err := echoOff(r.in)
	if err != nil {
		return "", err
	}
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt)
	done := make(chan struct{})
	go func() {
		select {
		case <-interrupted:
			echoBack(restore)
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() {
		close(done)
		signal.Stop(interrupted)
		echoBack(restore)
	}()

	fmt.Fprintf(os.Stderr, "%s: ", question)
	return r.readLine()
}

func (r *Reader) readLine() (string, error) {
	line, err := r.buf.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// echoBack turns echo on again and ends the hidden line. A terminal left
// silent would look broken, so a failure is said out loud.
func echoBack(restore func() error) {
	fmt.Fprintln(os.Stderr)
	if err := restore(); err != nil {
		fmt.Fprintf(os.Stderr, "Could not turn the terminal's echo back on (%v); open a new terminal.\n", err)
	}
}
