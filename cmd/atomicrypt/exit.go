package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
)

// Exit codes (design §6).
const (
	exitOK          = 0
	exitError       = 1 // error, or failed and rolled back
	exitRefused     = 2 // refused by a safety check
	exitAborted     = 3 // aborted by the user
	exitInterrupted = 4 // interrupted; intent record kept
)

// exitErr carries an exit code. An empty message prints nothing (the caller
// already explained).
type exitErr struct {
	code int
	msg  string
}

func (e *exitErr) Error() string { return e.msg }

func refused(msg string) error { return &exitErr{exitRefused, msg} }
func failed(err error) error   { return &exitErr{exitError, err.Error()} }

// outcomeCode maps an executor outcome to an exit code.
func outcomeCode(o execute.Outcome) int {
	switch o {
	case execute.Done:
		return exitOK
	case execute.Aborted:
		return exitAborted
	case execute.Interrupted:
		return exitInterrupted
	}
	return exitError
}

// exitCode maps a command error to the process exit code and prints it.
func exitCode(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	var ee *exitErr
	if errors.As(err, &ee) {
		if ee.msg != "" {
			fmt.Fprintln(stderr, ee.msg)
		}
		return ee.code
	}
	fmt.Fprintln(stderr, "error:", err)
	return exitError
}
