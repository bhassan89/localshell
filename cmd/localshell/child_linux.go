package main

import (
	"os"

	sandbox "github.com/bhassan89/localshell/internal/sandbox/linux"
)

// When re-executed as the sandbox helper, apply the sandbox and exec the
// command before any other startup work.
func init() {
	if len(os.Args) > 1 && os.Args[1] == sandbox.ChildArg {
		sandbox.ChildMain(os.Args[2:])
	}
}
