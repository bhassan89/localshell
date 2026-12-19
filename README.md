# localshell

localshell runs a command (typically a coding agent) inside a local sandbox
governed by an [OpenShell](https://github.com/ai-openshell/openshell)-format
policy. It uses the operating system's own isolation, with no Docker, no VM
and no gateway.

- Filesystem access is limited to the paths the policy lists.
- Network access goes through a local proxy that allows a connection only if
  a rule matches the connecting binary, the destination host and the port.
  Everything else is denied.
- Policy features localshell cannot enforce are refused when the policy is
  loaded, not silently ignored.

Status: early. macOS (Seatbelt) works. Linux (Landlock) is in progress; see
[Platform status](#platform-status).

## Install

Requires Go 1.24 or newer.

    go install github.com/bhassan89/localshell/cmd/localshell@latest

Or from a checkout:

    go build -o localshell ./cmd/localshell

Tagged releases also publish prebuilt binaries for darwin/arm64, darwin/amd64,
linux/amd64 and linux/arm64 on the GitHub releases page.

## Quickstart

Save this as `policy.yaml`. It lets `curl` reach one host and lets the
sandbox read and write the working directory:

```yaml
version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /bin, /etc]
  read_write: [/tmp]
network_policies:
  example:
    name: curl-to-example
    endpoints:
      - host: api.example.com
        port: 443
        tls: skip
    binaries:
      - path: /usr/bin/curl
```

`tls: skip` states that the connection is relayed as-is. Without it,
localshell still accepts the rule but warns that OpenShell would terminate
TLS there, which localshell does not do.

Check the policy, ask what it would decide, then run:

    localshell check policy.yaml
    localshell explain policy.yaml --binary /usr/bin/curl --host api.example.com --port 443
    localshell run --policy policy.yaml -- /usr/bin/curl https://api.example.com/

Connections the policy does not allow fail, and the reason is printed on
stderr.

## CLI

    localshell run --policy p.yaml [--workdir dir] [--audit-log file] [--l4-only] -- cmd [args...]
    localshell check [--l4-only] [--workdir dir] p.yaml
    localshell explain p.yaml --binary /usr/bin/curl [--ancestor /bin/sh ...] --host api.github.com --port 443 [--ip 1.2.3.4]
    localshell version

`run` starts the command in the sandbox. `--workdir` defaults to the current
directory. `--audit-log` appends one JSON line per connection decision and per
policy reload. The command's exit code is returned; if it is killed by a
signal the code is 128 plus the signal number. Proxy environment variables
(`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and lowercase forms) are
replaced so that they point at the sandbox proxy. A program that ignores them
cannot connect at all.

`check` validates a policy and prints the normalised result: filesystem paths
(including the baseline paths added when there are network rules), Landlock
and process settings, each rule with its binaries and endpoints, and warnings.

`explain` evaluates one hypothetical connection against the policy without
running anything. `--ancestor` adds ancestor executables, nearest first. Pass
`--ip` to also apply address rules (private ranges, `allowed_ips`, blocked
ports).

`--l4-only` drops endpoints that use request inspection, credentials or
middleware instead of refusing the policy. The result is narrower than the
original policy, never broader, and each dropped endpoint is listed as a
warning.

Policy files are re-read while `run` is active. Changes to `network_policies`
apply live; an invalid reload is rejected and the previous rules stay.
Filesystem, Landlock and process changes apply at the next start.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Success. For `run`, the command's own exit code. |
| 1 | The policy was refused or could not be read, or `run` failed to start. |
| 2 | Usage error: bad flags or missing arguments. |
| 3 | `explain` only: the connection is denied. |

## What is enforced

- Policy parsing is strict. Unknown fields, wrong types, duplicate keys and
  invalid values are errors, as in OpenShell.
- Network: per-binary rules matched on executable path (globs allowed),
  checking the connecting process and its ancestors. The binary's hash is
  pinned at first use and a later change is denied. Hosts may be exact names,
  IPs, or wildcards (`*.example.com`, `**.example.com`); ports may be a list.
  `allowed_ips` restricts resolved addresses. Loopback, link-local and
  unspecified addresses are never reachable, and wildcard or hostless
  endpoints do not reach private addresses unless `allowed_ips` allows them.
- Filesystem: read-only and read-write path lists, `include_workdir`, plus the
  same baseline paths OpenShell adds when a policy has network rules.
- Anything not allowed is denied, including all direct network access that
  bypasses the proxy.

## What is unsupported and fails closed

localshell v0.1 does not inspect requests. Endpoints that depend on request
inspection, credential handling or middleware would be broader here than under
OpenShell, so `check`, `run` and `explain` reject the policy with the field
name and a pointer to `--l4-only`. See [POLICY-SUPPORT.md](POLICY-SUPPORT.md)
for the full field table.

## Threat model and limits

localshell is a guard rail against an agent doing more than you meant, not a
boundary against a determined attacker with kernel exploits.

- It relies on the OS sandbox (Seatbelt on macOS). Its strength is that
  mechanism's strength.
- The network decision uses the connecting binary and its ancestors. It does
  not see request contents, paths, methods or headers.
- Traffic is identified at the connection level. Allowed hosts are trusted for
  everything the agent sends them, and TLS is not terminated.
- Programs that do not honour proxy settings cannot reach the network. Allowed
  programs can still send data to any allowed host.
- On macOS, `process.run_as_user` and `run_as_group` other than the current
  user are refused; the command runs as you.
- Not a defence against other local users, a compromised host, or hardware
  side channels.

## Platform status

| Platform | Status |
| -------- | ------ |
| macOS (arm64, amd64) | Supported: Seatbelt filesystem and network confinement. |
| Linux | In progress: Landlock, namespaces and seccomp. `check` and `explain` work; `run` is not implemented yet and exits with an error. |
| Other | `check` and `explain` only. |

See [TESTING.md](TESTING.md) for how the code is tested.

## License

See [LICENSE](LICENSE).
