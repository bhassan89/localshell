# Testing

## Run the tests

    gofmt -l .          # must print nothing
    go vet ./...
    go test -race ./...

Policy tests use the fixtures under `testdata/policies/`:

| Directory | Contents | Expected |
| --------- | -------- | -------- |
| `good/` | valid, supported policies | `check` exits 0 |
| `bad/` | invalid policies (typos, wrong types, bad values) | `check` exits 1 |
| `unsupported/` | valid OpenShell fields localshell cannot enforce | exit 1 unless `--l4-only` |
| `openshell/` | examples taken from OpenShell | see test cases |

To add a case, drop a YAML file in the matching directory. The directory-wide
tests in `cmd/localshell` and `internal/policy` pick it up.

## Layout

- `cmd/localshell`: argument parsing, `check`/`explain` output, exit codes,
  proxy environment (`main_test.go`).
- `internal/policy`: loading, validation, decisions, glob matching.
- `internal/proxy`, `internal/identity`, `internal/pin`, `internal/audit`:
  network proxy, process identity lookup, binary hash pinning, audit log.
- `internal/sandbox/darwin`: Seatbelt profile generation.

## Platforms

Most tests are platform independent. Tests that need an OS facility (for
example `internal/identity/darwin_test.go`, `linux_test.go`) are guarded by
build tags and run only on that OS.

## Linux

Linux enforcement is in progress and needs a Linux kernel (Landlock,
namespaces, seccomp). Do not rely on a macOS machine for it. CI
(`.github/workflows/ci.yml`) runs `gofmt`, `go vet` and `go test -race ./...`
on `ubuntu-latest`, and the same vet and tests on `macos-latest`, so Linux
behaviour is exercised there. Locally you can cross-check that Linux code
compiles and vets:

    GOOS=linux go vet ./...
    GOOS=linux GOARCH=arm64 go build ./...
