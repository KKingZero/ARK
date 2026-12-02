# What to test next

Follows `APPSEC_CONTEXT.md`. Run Go tests with `GOTMPDIR=/home/zero/go-tmp`. Each case is one of three results: **must hold** (a failure is a defect), **contract** (the test freezes current behavior), or **learn** (the result becomes a fix or a line in `APPSEC_CONTEXT.md`).

Do not start with a live implant. A web scanner, CodeQL, Semgrep, and Snyk stay off this list until the in-process checks below exist. `server/e2e` is a lab smoke test, not this matrix.

## Already covered

Leave these unless a new test disagrees.

- HMAC window, replay, beacon body cap, DNS label caps.
- Dual control: empty CN, same CN, unknown host op, client risk ignored.
- Auto-harvest: low-risk dispatch; high-risk shell and cloud wait on the gate.
- One-shot matcher: one match, none, two matches. Not the discarded `Approve` error.
- CN allowlist for `ListSessions` and `Approve` only. No fingerprint set. No real gRPC dial.
- Go implant path jail, including symlink escape. C host test covers `..` only.
- LDAPS verify-then-fallback, `--tls-verify`, `--insecure` (`pkg/netproxy`, `pkg/krb`, `pkg/preimplant`).
- `validateLdflagValue` rejects quote, backslash, backtick, `$`, space, `#`, and ASCII controls. A bad DNS server returns before `make`.
- `socksListenPort`: garbage is an error; empty and port 0 use 1080; a set port is kept. The listen address and unknown beacon frames are not covered.

## Next: tables, no socket

| Check | Where | Pass |
| --- | --- | --- |
| Fingerprint hit, miss, empty fingerprint set falling back to CN, both lists empty | `server/auth_test.go` | Miss and empty lists are `PermissionDenied` |
| Every RPC name | same file | `Approve`, `Deny`, `ListPendingApprovals` are approver. Every other method is operator |
| `ListLoot("")` with two sessions | `server/db` | Both rows. A session id returns one. Contract |
| `DefaultTasks("Windows")` and `DefaultTasks("")` on Linux | `server/autoharvest` | Only the exact string `windows`, or a Windows teamserver, selects `whoami /all` |
| `HasAutoHarvested` returns an error | same | Harvest still runs. Contract |
| Approval description | `server/approval` | Stored text is type plus session id. The shell bytes are not in that string |
| `jailSecretPath` with cwd `/` and a symlink | `pkg/agent` | `..` stays rejected. Record the symlink. Learn |
| C path jail symlink | `cimplant/tests/pathjail_host_test.c` | Record the result. Learn |

## Next: one teamserver, two certificates

Start on `127.0.0.1` with `ARK_HOME` in a temp directory. Mint seats the way `scripts/gen_seats.go` does. Inject a session through the register handler the beacon tests already use.

1. Operator calls `ListSessions`, `GetLoot`, `ListLoot`, `KillSession`, and `ClearReplay`. Approver is `PermissionDenied` on those and succeeds on `ListPendingApprovals`.
2. Process list returns with no approval row. Shell blocks. The pending description has no command text. After `Approve`, the queued bytes are the submitted bytes.
3. A second operator certificate in the same fingerprint set reads the first operator's loot. Contract. A certificate in neither set is denied.
4. Two shell tasks for one session inside two seconds. One-shot approval approves neither. A row older than the window stays pending. Closing the approver connection leaves the task blocked. A failed `Approve` is still ignored. Contract.
5. A new session gets ifconfig and process list with no approval. The cloud modules and the shell wait, requester CN `autoharvest`. The agent watcher, given two pending rows for that session, takes the first `ListPending` returns. Learn.
6. `X-Forwarded-For` from an untrusted peer leaves the logged address as the TCP peer. With trusted-proxy and a trusted peer, the header is logged.
7. `TASK_SOCKS_START` with a valid port listens on `127.0.0.1` only. A beacon frame for a connection the hub did not open is the learn case.

## Next: parsers and argv, still local

- Truncated and overlong buffers to DNS reassembly, NTLM, and the NDR decoders in `pkg/samr`, `pkg/drs`, `pkg/scmr`, and `pkg/adcs`. A short buffer returns an error and does not panic. Golden-byte tests stay as they are.
- Fake `make` first on `PATH`. Rejected input does not spawn it. An accepted build is one argument per variable, `Dir` is `cimplant/`, and `IMPLANT_SECRET` is the in-process value.
- `httptest` for the host HTTP client: a redirect drops `Authorization`, `--insecure` sets `InsecureSkipVerify`, and `ARK_PROXY` is the dial target.
- `cimplant/src/krb5/` under `gcc -fanalyzer` or Clang `-fsanitize=address,undefined` on the Linux host build. A crash is a defect. There is no libFuzzer harness yet.

## Lab, after the three blocks above are green

Use a spawned lab only for a clock, a compiler, and a domain controller.

- An implant inside the eight-hour window registers. One at nine hours receives 404.
- `ark op shell` approves the single matching row.
- The same AD write through the agent blocks on `RequestHostApproval`. The same write through `ark ad` runs with the teamserver stopped. Contract.
- Point the agent at a local stand-in for the LLM. Record which tool results contain a password or file bytes. `list_loot` is already id, type, source, and length.
- PKINIT, UnPAC, SCMR service creation, and Windows `CreateProcessA` quoting wait for a domain-joined Windows host.

## Not this pass

Role-wide loot access is the contract, not a bug to close while writing these tests. The host CLI has no approval gate. MD5, SHA-1, and RC4 on NTLM, DRSUAPI, and PKINIT are the protocols. The Go version pin in `.github/workflows/go.yml` (1.22) against `go.mod` (1.25) is a CI check, separate from this list.
