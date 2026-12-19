# Security review

Scope: internal/policy, internal/proxy, internal/identity, internal/pin, internal/audit, cmd/localshell, internal/sandbox/darwin.

## Findings

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | High | The policy file is hot-reloaded and the audit log is appended to, but either could sit inside a read_write path (the workdir is one by default). The sandboxed command could rewrite its own policy or tamper with the audit log. | Fixed: the Seatbelt profile denies writes to both files and to every parent directory entry (blocks rename-aside), placed after the allow rules. |
| 2 | Medium | Socket owner lookup returned the first process holding the client socket. A socket shared across fork/exec could be attributed to a helper with an allowed binary or ancestor chain instead of the process writing to it. | Fixed (macOS lsof and Linux procfs): more than one distinct holder is refused. |
| 3 | Medium | pin cache stat'd the path and opened it separately; swapping the path between the two could poison the cache with the wrong hash. | Fixed: open first, fstat the open file. |
| 4 | Low | IPv4-compatible (::127.0.0.1) and 6to4 (2002::/16) IPv6 forms embed IPv4 loopback/metadata addresses and were not blocked. | Fixed: both ranges are never allowed. |
| 5 | Low | Numeric hostnames (2130706433, 127.1, 0x7f.1) were accepted as hostnames and left to the resolver. Resolved addresses were still checked, so not exploitable, but audit labelled them as names and host rules could be matched oddly. | Fixed: a numeric or 0x last label is rejected. |
| 6 | Low | Seatbelt profile paths with control characters (newline) are not escaped by quote(). `"` and `\` were already escaped. | Fixed: such paths are refused. |
| 7 | Info | Pin is trust-on-first-use at the first proxied connection, and hashes by path, so there is a window between hashing and what the kernel runs. A binary the sandbox can write could be replaced before its first connection. | Not fixed (matches OpenShell; documented in code). Keep allowed binaries out of read_write paths. |
| 8 | Info | Ancestor matching: any process in the chain matching a rule's binaries is enough, so children of an allowed program (for example a shell or interpreter) inherit its network access. | Not fixed (OpenShell semantics). |
| 9 | Info | No cap on concurrent proxy connections; a sandboxed process can exhaust descriptors of the localshell process. | Not fixed. |
| 10 | Info | `localshell run -- -x` passes an argv starting with `-` to sandbox-exec; the argv is user-supplied. | Not fixed. |

## Checked and found sound

- Host header vs target: Go ignores Host for absolute-form requests and CONNECT; regression test added. Userinfo and unbracketed/zoned hosts are rejected. Trailing dot and case are normalised. Non-ASCII (punycode) hosts must be sent as ASCII.
- DNS rebinding: names are resolved once, every answer is checked, and the connection goes to a checked address, never a second lookup. Mixed answers are denied.
- Blocked ranges (loopback, link-local including 169.254.169.254, unspecified, multicast), IPv4-mapped and NAT64 normalisation, allowed_ips overlapping blocked ranges (blocks everything), control-plane ports on exact, IP and allowed_ips endpoints.
- Unsupported rule fields and middlewares fail closed (error, or dropped endpoint with --l4-only).
- Audit log: records are JSON-marshalled, so newlines and quotes in paths or reasons cannot forge extra lines.
