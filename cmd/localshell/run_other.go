//go:build !darwin && !linux

package main

import (
	"errors"
	"io"
)

func run(runOpts, io.Reader, io.Writer, io.Writer) (int, error) {
	return 0, errors.New("localshell run supports macOS and Linux only")
}
