# OpenShell policy support

localshell accepts policies in the OpenShell schema, version 1. Loading is
strict: an unknown field is an error. A field that is known but not enforced
is **rejected**, or with `--l4-only` the endpoint using it is **dropped** (the
policy gets narrower, never broader) and a warning is printed.

Legend: Supported = enforced. L4-only = connection-level matching only.
Rejected = policy refused (dropped with `--l4-only`).

## Top level

| Field | Status | Notes |
| ----- | ------ | ----- |
| `version` | Supported | Required, must be `1`. |
| `filesystem_policy` | Supported | See below. |
| `landlock` | Supported (parsed) | `compatibility`: `best_effort` or `hard_requirement`. Enforcement is by Landlock on Linux, which is in progress. macOS uses Seatbelt. |
| `process` | Partly | `run_as_user` / `run_as_group` must be strings. On macOS anything other than the current user is refused at `run`. |
| `network_policies` | Supported | Map of rules. Keys starting with `_provider_` are reserved and rejected. |
| `network_middlewares` | Rejected | Rejected outright. With `--l4-only`, endpoints a middleware could apply to are dropped. Middleware fields are still validated (unique `order`, `on_error`). |

## filesystem_policy

| Field | Status | Notes |
| ----- | ------ | ----- |
| `include_workdir` | Supported | Adds the working directory read-write. Defaults to true when the section is absent. |
| `read_only`, `read_write` | Supported | Absolute paths, no `..`, no NUL, `read_write` cannot contain `/`. Paths that do not exist on this machine are skipped. |
| baseline paths | Supported | When a policy has at least one network rule, `/usr /lib /etc /app /var/log /proc /dev/urandom` (read-only) and `/tmp /dev/null` (read-write) are added, as OpenShell does. |

## network_policies.<key>

| Field | Status | Notes |
| ----- | ------ | ----- |
| `name` | Supported | Display name, defaults to the key. |
| `binaries[].path` | Supported | Absolute path or glob. The connecting process and its ancestors are checked. Hash pinned at first use. |
| `endpoints` | Supported | See below. |

## endpoints[]: destination

| Field | Status | Notes |
| ----- | ------ | ----- |
| `host` | Supported (L4-only) | Exact name, IP, `*.x.y` or `**.x.y` (at least three labels, `**` only as the whole first label). Optional if `allowed_ips` is set. |
| `port` / `ports` | Supported | 1-65535; set one, not both. Required. |
| `allowed_ips` | Supported | IPs or CIDRs. An entry overlapping loopback, link-local or unspecified ranges makes the endpoint block everything (as in OpenShell). |
| `protocol: tcp` | Supported | Plain L4 relay; requires `host`; no request fields allowed. |
| `tls: skip` | Supported | Only value accepted; cannot combine with request protocols. Without it the endpoint is accepted with a warning. |
| `path` | Rejected | |

Address rules applied at connection time: loopback, link-local and unspecified
addresses are never allowed; wildcard and hostless endpoints refuse private
addresses unless `allowed_ips` covers them; ports 2379, 2380, 6443, 10250 and
10255 are blocked for exact-host, IP and `allowed_ips` endpoints.

## endpoints[]: request inspection and beyond (all rejected)

| Field | Status |
| ----- | ------ |
| `protocol: rest`, `websocket`, `graphql`, `mcp`, `json-rpc` | Rejected |
| `enforcement`, `access`, `rules`, `deny_rules` | Rejected |
| `allow_encoded_slash`, `forward_request_id`, `forward_trace_context` | Rejected when `true`; `false` is accepted |
| `credential_binding` | Rejected |
| `request_body_credential_rewrite`, `websocket_credential_rewrite`, `allow_uninspected_credentials` | Rejected when `true`; `false` is accepted |
| `credential_signing`, `signing_service`, `signing_region` | Rejected |
| `persisted_queries`, `graphql_persisted_queries`, `graphql_max_body_bytes` | Rejected |
| `mcp`, `json_rpc` | Rejected |

Schema constraints from OpenShell (for example `access` and `rules` together,
`protocol: tcp` without `host`) are still reported as errors, so `check` does
not pass a policy OpenShell itself would refuse.

The rejection message is: "localshell v0.1 does not inspect requests; this
rule would be broader here than under OpenShell".
