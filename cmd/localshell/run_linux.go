package main

import (
	"errors"
	"io"
)

// TODO(linux): wire internal/sandbox/linux (user+net namespace, Landlock,
// seccomp, proxy listener handed in from the namespace). See TESTING.md.
func run(runOpts, io.Reader, io.Writer, io.Writer) (int, error) {
	return 0, errors.New("localshell run on Linux is not implemented yet in this build")
}
