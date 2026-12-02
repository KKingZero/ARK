# ARK application-security context

Status: architecture and data-flow map for later testing. No behavior was changed to produce this file. Statements below are what the current tree implements. Items marked **assumption** are not yet tested against a live teamserver.

ARK is a lab command-and-control framework. It is not a multi-tenant web application. There is no browser UI, no GraphQL API, no cookie session, and no product JWT or OIDC login.

## 1. Architecture summary

One operator binary, `ark`, starts four different planes:

| Plane | Process | How it is reached |
| --- | --- | --- |
| Teamserver | `ark teamserver` | gRPC `127.0.0.1:50051` (mTLS). HTTPS listener default `0.0.0.0:1750`. Optional DNS listener |
| Operator | `ark`, `ark operator`, `ark op` | mTLS client of that gRPC service |
| AI agent | `ark` agent loop | Same gRPC client, plus an outbound HTTPS call to an LLM |
| Host tools | `ark ldap`, `smb`, `ad`, `adcs`, `rbcd`, `kerberos`, `winrm`, `psexec`, `http`, `dns`, `mssql`, `mqtt`, `relay`, parts of `inbound` | Local OS user. They dial the lab directly and do not pass gRPC |

The engagement implant is C (`cimplant/`), Windows PE and Linux ELF. A Go implant under `implant/` remains the Windows fallback. Both speak protobuf (`proto/c2.proto`). The operator API is protobuf (`proto/api.proto`), service name `ErebusC2`.

State sits in SQLite at `~/.ark/ark.db` (`ARK_HOME`, then `EREBUS_HOME`, override the directory). A legacy `~/.erebus` is copied once and is not deleted. Config is YAML (`~/.ark/server.yaml`), plaintext or `EREBUS_ENC_V1:` sealed blob.

There is no Dockerfile, Terraform, Helm, or deploy workflow in this repo. CI is `.github/workflows/go.yml` (build and test on GitHub-hosted Ubuntu). That workflow pins Go 1.25.0 with `GOTOOLCHAIN=local` and `permissions: contents: read`. `go.mod` says Go 1.25.

## 2. Attack-surface inventory

### Internet-facing (lab network can reach it)

The HTTPS listener is the only default socket that binds beyond localhost (`server/config.go` default host `0.0.0.0`, port 1750). Routes in `server/listeners/https.go`:

| Route | Method | Body | Auth before the handler returns data |
| --- | --- | --- | --- |
| `/register` | POST | protobuf `Register`, cap 64 KiB | HMAC-SHA256 over implant id and timestamp. Failure is HTTP 404 |
| `/beacon` | POST | protobuf `Beacon`, cap 1 MiB | Same HMAC, then replay cache, then AES-GCM session key. Failure is HTTP 404 |
| any other path | any | ignored | HTTP 404 |

TLS is server-authenticated only (TLS 1.2+). The implant pins the teamserver CA. The listener does not ask for a client certificate.

DNS listeners (`server/listeners/dns.go`) accept unauthenticated queries and reassemble them before the same HMAC check. The DNS listener is configured, not started by the default config.

`X-Forwarded-For` is read only when the listener was constructed with reverse-proxy mode and a non-empty trusted-proxy set. Default construction does not enable that. The header is used as a logged remote address, not as an authentication input.

There is no query-string API, no cookie parser, and no redirector inside the teamserver HTTP mux. `ark inbound` can run a separate redirector or HTTP drop on the operator host. That is a different process surface, started from the CLI.

### Authenticated (any operator certificate)

Every other gRPC method. The interceptor in `server/auth.go` allows the operator role to call all methods except `Approve`, `Deny`, and `ListPendingApprovals`.

Object ids in those RPCs (`session_id`, `task_id`, loot `id`, `implant_id`) are not checked against an owner. Any accepted operator certificate can address any row in the one database.

### Admin-only (approver certificate)

`Approve`, `Deny`, `ListPendingApprovals`. Dual control additionally requires the approver certificate CN to be non-empty and different from the requester CN (`server/approval/gate.go`).

This is not a separate admin product. It is a second seat on the same teamserver.

### Internal / service

| Surface | Bind | Who can open it |
| --- | --- | --- |
| gRPC | `127.0.0.1:50051` unless `server.yaml` changes it | Local process that presents a trusted client cert |
| Reverse SOCKS | `127.0.0.1:<port>` in `server/socks/server.go`. Port comes from the task, default 1080 | Local process, after an operator `TASK_SOCKS_START` |
| SQLite file | `~/.ark/ark.db` | OS user who can read the data dir |
| Builder | `exec.Command` of `make` or `go build` on `ARK_ROOT` | Operator RPC `GenerateImplant`, running as the teamserver OS user |
| LLM | Outbound HTTPS from the agent | Whoever holds the API key in `~/.ark/llm.yaml` or the provider env var |

### CI / developer

- GitHub Actions on push and pull request to `main`: proto generate, `go build ./...`, a subset of unit tests, `make -C cimplant test-host`, `go test ./server/e2e/...`, `make agent`.
- No deploy, no `~/.ark`, no lab network.
- Developer workstations also compile implants (`make implant-c-linux`) and run host tools. Bare `make` does not register the HMAC secret. `ark op generate` and `RegisterImplantSecret` do.

### Not present

Cookies, HTML templates, DOM sinks, GraphQL, OAuth/OIDC for operators, a job queue service, and a cloud control plane for the teamserver. Cloud HTTP exists only as an implant or host task against a lab identity (including IMDS `169.254.169.254` from the Go Windows implant).

## 3. Trust boundaries

```text
lab network
  → HTTPS :1750 or DNS listener          trust: none until HMAC
  → teamserver                           trust: implant secret, then session key
  → SQLite and ~/.ark                    trust: local OS user

operator cert  → gRPC                    trust: mTLS fingerprint or CN
approver cert  → Approve/Deny            trust: different CN from requester
one-shot ark op → both certs in-process  trust: two keys, one OS user

AI agent → gRPC and LLM                  trust: operator cert; model output is not a principal
host CLI → lab (LDAP, SMB, KDC, WinRM)   trust: OS user only. No gRPC gate

teamserver → make/go build               trust: operator RPC plus filesystem of ARK_ROOT
implant → target OS                      trust: already code execution; task bytes come from the teamserver
CI → source                              trust: GitHub main. No production credentials
```

The host CLI and the gRPC control plane share the `ark` binary and do not share an authorization decision.

## 4. Authentication model

**Operator and approver.** Mutual TLS. `server/server.go` sets `tls.RequireAndVerifyClientCert` and TLS 1.2 minimum. `authorizeContext` reads the peer certificate. If a fingerprint set was loaded from `operator_cert_files` or `approver_cert_files`, the SHA-256 of the certificate bytes must be in that set. If the set is empty, the code falls back to `operator_cns` or `approver_cns`. A cert file that fails to load is skipped. An empty allowlist does not match.

There is no username, password, session cookie, or token refresh. Possession of the PEM key is the login.

**Implant.** `HandleRegister` and `HandleBeacon` (`server/listeners/beacon.go`):

1. Resolve the per-implant secret from SQLite (sealed with the master key) or the legacy fleet `implant_secret`.
2. `VerifyHMAC` (`pkg/crypto/keys.go`): HMAC-SHA256 over implant id and an 8-byte big-endian timestamp. Timestamps below `1e12` are seconds. Others are milliseconds. The window is 8 hours, absolute drift.
3. Replay cache key is `implantID|timestamp` (`pkg/crypto/replay.go`). A repeated timestamp inside the TTL is rejected. `ClearReplay` deletes that implant's keys.
4. On register, the server generates a 32-byte AES-256-GCM session key and returns it wrapped under the implant secret.

**LLM.** Bearer API key via `pkg/llm` to OpenAI, Anthropic, xAI, Gemini, Kimi, Bedrock, or Ollama. The provider is not an ARK identity.

**Host tools.** No ARK authentication. They authenticate to the lab with the password, NT hash, or Kerberos ticket the operator passed on the command line.

## 5. Authorization model

One team, one database. There is no tenant id and no per-operator owner column on sessions, tasks, or loot.

| Action | Required identity | Object check | Policy |
| --- | --- | --- | --- |
| List or get sessions, kill a session, list tasks, get a task result, list or get loot, subscribe, start or stop a listener, generate an implant, register a secret, clear replay, request host approval | Operator cert | Id is looked up globally. Empty `session_id` on `ListLoot` returns every loot row (`server/db/store.go`) | Role only |
| `ExecuteTask` | Operator cert, and a non-empty CN if the task is high-risk | Session must exist and be alive (`server/tasks/dispatcher.go`). No owner | `approval.CheckTaskApproval` on task type. For `TASK_MODULE`, also the module name inside the payload |
| `Approve` / `Deny` | Approver cert | Approval id must still be pending | CN must differ from `RequestedBy` |
| Low-risk implant task | Operator cert | Alive session | No approval. Includes file download, process kill, portscan, screenshot, sleep, and SOCKS start/stop (`pkg/taskmeta/taskmeta.go`) |
| High-risk implant task | Operator plus a different approver CN | Same | Shell, upload, keylog, inject, PE load, LDAP enum, Kerberoast, AS-REP roast, privesc, cloud, implant SMB |
| Critical implant task | Same dual control | Same | Credential dump, lateral movement, persistence |
| Agent host write | Operator cert calls `RequestHostApproval`, then the agent runs the tool locally | Allowlist name in `server/approval/hostops.go`. Client-supplied risk is ignored | Dual control. The RPC returns a boolean. It does not perform the write and does not return a capability bound to the arguments |
| `ark ad`, `ark psexec`, `ark smb`, and the other host verbs from a shell | OS user | None | None |

`CheckTaskApproval` is shared by `ExecuteTask` and auto-harvest (`server/approval/check.go`). Auto-harvest defaults to enabled (`server/autoharvest/config.go`). On `EVENT_SESSION_NEW` it dispatches low-risk tasks immediately and queues high-risk ones for the gate. The requester CN is the constant `autoharvest`, so dual control rejects only an approver whose CN is that string.

`DefaultTasks` always includes `TASK_NET_IFCONFIG` and `TASK_PROCESS_LIST` (low, dispatched now), then four `TASK_MODULE` cloud jobs (IMDS, Azure CLI, AWS credential files, GCP credential files; high, queued), then a shell. The shell is `whoami /all` when the session OS string is exactly `windows` or the teamserver process itself is Windows. Otherwise the shell is `id && env`. The OS compare is case-sensitive. A database error from `HasAutoHarvested` does not skip the harvest.

The approval description names the task type, the session, a non-secret subject, and a short SHA-256 of the raw bytes (`server/grpc.go`). Commands and short fields that do not fit are rejected. Passwords, hashes, tickets, and file bytes stay out of the subject. Module approvals still show the module name and the hash. For agent host writes, `hostApprovalDesc` (`pkg/agent/host.go`) copies a fixed set of argument keys into the description and omits secret fields.

`ApprovalRequest` in `proto/api.proto` has id, session id, description, task type, risk, and time. The requester CN is stored only on the server (`PendingApproval.RequestedBy`). `ListPending` does not return it. Dual control still compares that hidden CN to the approver CN.

**One-shot exception.** `ark op` sets `Commands.oneShot` and, while `ExecuteTask` is blocked, polls pending approvals. `selectOneShotApproval` approves the single pending row for that session and task type whose `RequestedAt` is within about two seconds. Zero matches keeps polling. Two matches approves nothing. An `Approve` error is discarded (`_, _ = Approve`). The interactive REPL does not set `oneShot`.

**Agent approval is a callback, not a model principal.** `handleApproval` (`pkg/agent/executor.go`) does nothing when `OnApproval` is nil. `core/ai.go` and `cmd/agent` return `ApprovalExternal`, which does not call `Approve`. The AI TUI Auto mode (`core/aitui/tui.go` `runAgent`) refuses to start unless approver cert and key are configured, then blocks until a person presses grant (`a`/`y`) or deny (`d`/`n`). That grant is sent with the in-process approver seat. `findPendingForSession` returns the first pending row whose session id matches. It does not match task type or the event's approval id. `ListPending` walks a map, so the row is not stable when two requests share a session. If the `Approve` RPC fails, the same seat immediately calls `Deny` to unblock the waiter.

**Where BOLA / IDOR, property checks, function checks, and workflow gaps can be tested**

- Cross-tenant BOLA is out of model. The product has one tenant.
- Inside that tenant, object access is role-wide. A second operator certificate, if one is ever issued, can `GetLoot`, `GetSession`, `KillSession`, and `ExecuteTask` for any id. That is the ID-based test.
- Property-level: approving "shell on session S" does not freeze the command bytes. The same request's `data` is what `Dispatch` queues.
- Function-level: only three RPCs are approver-only. Everything else is operator. Host CLI functions have no role check.
- Privilege escalation inside ARK means obtaining the other seat's key, or the master key, or an implant secret. The approver role cannot call `ExecuteTask` when fingerprints are loaded.
- Workflow: `RequestHostApproval` and the subsequent local write are not one transaction. `ClearReplay` lets a copied implant reuse timestamps. Auto-harvest can enqueue work without a human for low-risk types. File download is low-risk and still returns file bytes.

No code path assigns a session to an operator at registration time (`HandleRegister` stores the implant's reported hostname and username, not the operator who built it, on the session row). Build rows do store an operator name. Session tasking does not consult it.

## 6. Sensitive assets

| Asset | Location | Effect if read |
| --- | --- | --- |
| Operator and approver private keys | `~/.ark/certs/` | Full use of that seat |
| Teamserver CA and listener cert | `~/.ark/` | Forge a callback cert the implant will pin, if the key is present |
| Master key | `server.yaml` `master_key` | Open sealed implant secrets and session keys |
| Per-implant HMAC secret | `implants.secret_enc` in SQLite, and inside the built binary | Register and unwrap that implant's session |
| Session key | `sessions.session_key` | Decrypt beacon traffic for that session |
| Loot | `loot.data` | Credentials and files the implant returned |
| Tasks and results | `tasks` | Commands that were sent and their output |
| Kerberos tickets | `~/.ark/tickets/` | Replay against the lab from the operator host |
| LLM API key | `~/.ark/llm.yaml` or provider env | Spend and read whatever the agent sent |
| Lab passwords | CLI `--pass` / `--pass-file`, process list, shell history | Direct host-tool use |

The git working tree also contains engagement residue (built implants under `build/`, `docs/private/reports/`, and stray certificate and tool files at the repo root). Those are local artifacts, not runtime inputs of the teamserver. This file does not quote their contents.

`GenerateImplant` returns the binary to the operator. The hex implant secret is stored server-side and is not a response field (`BuildResult.ImplantSecret` comment in `server/builder/builder.go`).

## 7. Important source-to-sink paths

There are no query parameters or cookies on the teamserver. The sources that matter are request bodies, one header, CLI flags, environment variables, the database, and the LLM.

### Implant register and beacon

```text
SOURCE        TCP body on POST /register or /beacon
              optional X-Forwarded-For only if reverse-proxy mode and trusted peer
TRANSFORM     readLimitedBody (64 KiB or 1 MiB)
PARSE         proto.Unmarshal into Register or Beacon
VALIDATE      HMAC window, secret lookup, replay key implantID|timestamp
SANITIZE      none of the protobuf strings are escaped; they are stored and logged
AUTHZ         implant secret. No operator involved
SINK          sessions table, session-key wrap (AES-GCM under the implant secret),
              task queue read, result decrypt
CONTEXT       teamserver process. Remote address is metadata
```

On beacon, `EncryptedResults` is AES-GCM decrypted with the session key and unmarshaled as protobuf. A result is stored only if `HandleResultForSession` finds the task id and the task's session id matches the beacon session (`server/tasks/dispatcher.go`).

### Operator task

```text
SOURCE        ExecuteTaskRequest from the operator: session_id, task_type, data, timeout_ms
PARSE         gRPC protobuf
VALIDATE      high-risk types call the gate. TASK_MODULE also reads module_name from data.
              SOCKS start unmarshals SocksStartTask. A non-empty payload that does not decode is rejected. Port 0 uses 1080
AUTHZ         operator cert; dual control when the policy says so
STATE         session must exist and be alive
SINK          tasks row, in-memory queue, later the implant
CONTEXT       implant process on the target
```

Shell, Linux C (`cimplant/src/tasks/shell_linux.c`):

```text
SOURCE        task data bytes
PARSE         ark_pb_decode_shell_task → command string
VALIDATE      approval already happened on the type, not on the command text
SINK          fork, execl("/bin/sh", "sh", "-c", command)
CONTEXT       implant uid on the target. stdout/stderr capped at 1 MiB, 120s timeout
```

Windows C shell uses `CreateProcessA` on a command line. File tasks pass remote paths through `ark_resolve_jailed_path`, which rejects absolute paths and `..` (`cimplant/include/ark/pathjail.h`). That jail is the implant working directory, not a teamserver policy.

File download is `RiskLow`. The download path is still an implant filesystem read. Upload is `RiskHigh`.

SOCKS:

```text
SOURCE        SocksStartTask.port inside ExecuteTask.data
PARSE         proto.Unmarshal. A non-empty payload that does not decode is rejected.
              An empty payload, or a decoded port of 0, uses 1080
AUTHZ         operator cert, no approval (risk low)
SINK          net.Listen("tcp", "127.0.0.1:<port>")
              frames relayed over the beacon to the implant
CONTEXT       teamserver localhost, then the implant's network
```

### Generate implant

```text
SOURCE        GenerateImplantRequest: language, os, arch, transport, callbacks,
              sleep, jitter, cdn domain, dns domain, dns server, format
              env ARK_ROOT influences project root
PARSE         NormalizeBuildRequest allowlists language, os, arch, transport, format
VALIDATE      callback URL parse, https scheme for https transport,
              domain regex, validateLdflagValue rejects quotes, backslash, backtick, dollar, space, hash, and ASCII controls
AUTHZ         operator cert. No second seat
SINK          exec.CommandContext("make", "all", "CALLBACK_URL=...", "IMPLANT_SECRET=...",
              "CA_CERT_PEM=...") with Dir set to cimplant/
              or go build -ldflags for the Go implant
              then RegisterImplantSecret (sealed) and the binary returned to the client
CONTEXT       teamserver OS user, compiler, filesystem under ARK_ROOT/build
```

The secret written into the make arguments is generated in-process (`crypto/rand`), not taken from the RPC.

### Host CLI

```text
SOURCE        os.Args via ParseFlags. Bool flags are listed in pkg/preimplant/flags.go
              so --kerberos does not consume the next token
              secrets from --pass, --pass-file, --hash, --ticket
              env ARK_PROXY, ALL_PROXY, ARK_HOME, ARK_TICKET_DIR, ARK_ROOT, ARK_PYTHON
PARSE         map[string]string, no shell join of the whole command line
AUTHZ         none inside ARK
SINKS         LDAP, SMB (NTLM or Kerberos), KDC, WinRM via python3 scripts/host_winrm.py,
              MSSQL via python3, SCMR over SMB named pipe svcctl (pkg/scmr),
              HTTP client (optional InsecureSkipVerify, Authorization stripped on redirect),
              LDAPS verifies, then retries once without verification on a certificate error (--tls-verify does not),
              exec of firewall-cmd, ssh tunnel helpers, optional Impacket smbclient
CONTEXT       operator OS user, or the proxy hop
```

`ark psexec` reads a local file (cap 16 MiB), uploads to `ADMIN$\NAME.exe`, and calls CreateServiceW / StartServiceW. The service name must match `[A-Za-z0-9_]{1,32}`. The service is not deleted.

Agent secret files used by host tools go through `jailSecretPath`: reject `..`, then require the absolute path to sit under `~/.ark` or the current working directory.

### Database

```text
SOURCE        protobuf fields and generated ids
SINK          database/sql on modernc SQLite, WAL, one connection
SHAPE         queries use placeholders. ListLoot picks one of two constant query
              strings and binds session_id. Migration SQL is a constant list
CONTEXT       local file, teamserver uid
```

User-controlled strings are not concatenated into SQL in `server/db/store.go`.

### LLM

```text
SOURCE        operator objective, then tool results (session text, command output, loot summaries)
PARSE         JSON tool arguments in the agent
AUTHZ         tool calls re-enter gRPC or RequestHostApproval
SINK          HTTPS chat completion to the configured provider
CONTEXT       the provider sees the tool text the agent sent
```

### Crypto sinks

| Input | Operation | Library |
| --- | --- | --- |
| Implant secret, id, timestamp | HMAC-SHA256 | Go `crypto/hmac` |
| Session key, master key | AES-256-GCM, nonce prepended | Go `crypto/cipher` |
| Optional config passphrase | scrypt then AES-GCM | `pkg/crypto/kdf.go` |
| Build secret hash | bcrypt | builder record path |
| Operator cert | SHA-256 fingerprint | `server/auth.go` |
| Kerberos tickets, PAC, PKINIT | gokrb5 plus ARK assembly in `pkg/krb` | host tools |
| C implant Kerberos | `cimplant/src/krb5/` (RC4 and AES) | on the Windows implant, not the teamserver |

## 8. High-risk components

| Component | Why it is on the list |
| --- | --- |
| `server/listeners/https.go`, `beacon.go`, `dns.go` | Unauthenticated parsers in front of HMAC and session crypto |
| `server/auth.go`, `server/approval/` | The only role and dual-control checks |
| `server/grpc.go` `ExecuteTask`, `GenerateImplant`, loot getters | Privileged actions and id-wide reads |
| `server/builder/builder_c.go` | `make` with operator-influenced arguments and a CA file read |
| `cimplant/src/tasks/shell_linux.c`, `shell.c` | `sh -c` and `CreateProcessA` |
| `pkg/preimplant/` host verbs | AD writes and service creation with no gate |
| `pkg/agent/executor.go` | Model-chosen tools, approval, then local or gRPC execution |
| `pkg/krb`, `pkg/ldapcli`, `pkg/samr`, `pkg/drs`, `pkg/scmr`, `pkg/adcs` | Hand-built Kerberos and DCERPC that change lab directory state |
| `server/autoharvest/` | Runs on every new session when enabled |
| `server/socks/server.go` | Local listener whose port is task data |
| `~/.ark/ark.db` and `server.yaml` | Single file that unlocks the rest |

`server/grpc.go` is the large security-sensitive function (listener, session, task, builder, loot, and approval RPCs in one type). `ExecuteTask` both talks to the gate and interprets SOCKS payloads.

## 9. Important business operations

Each row is actor, identity, object, action, policy, state, effect.

**Register an implant.** Actor: whoever has the binary. Identity: HMAC secret. Object: new session row. Action: `HandleRegister`. Policy: valid secret and fresh timestamp. State: replay cache insert, session alive. Effect: a callable session and a wrapped session key.

**Run a shell.** Actor: operator. Identity: operator cert plus approver cert if the gate is used. Object: session id. Action: `ExecuteTask` `TASK_SHELL`. Policy: high-risk approval. Description does not include the command. State: session alive. Effect: `/bin/sh -c` or `CreateProcessA` on the target, output stored as a task result.

**Download a file.** Actor: operator. Identity: operator cert. Object: session id and path inside the payload. Action: `TASK_FILE_DOWNLOAD`. Policy: low-risk, no approval. State: session alive, path jail on the implant. Effect: file bytes return to the teamserver.

**Dump credentials, move laterally, persist.** Actor: operator. Identity: both seats. Object: session id. Action: critical task types. Policy: dual control. State: session alive. Effect: target credential material or a new execution path. Result bytes can land in loot.

**Start SOCKS.** Actor: operator. Identity: operator cert only. Object: session id and port. Action: `TASK_SOCKS_START`. Policy: low-risk. State: session alive, bind succeeds. Effect: localhost SOCKS5 pivots through that implant.

**Generate an implant.** Actor: operator. Identity: operator cert. Object: a new implant id. Action: `GenerateImplant`. Policy: none beyond the role. State: CA file present for HTTPS, compiler present. Effect: binary returned, secret sealed in SQLite, HMAC identity can register.

**Approve.** Actor: approver seat. Identity: approver cert. Object: approval id. Action: `Approve`. Policy: both CNs non-empty and different, pending row. The client does not receive the requester CN. State: request still in the map. Effect: the blocked `ExecuteTask` or host-approval RPC continues. `ark op` submits this itself for the one matching row. TUI Auto submits it after a keypress, using whichever pending row for that session `ListPending` returned first.

**Host AD write from the agent.** Actor: agent, after a model tool call. Identity: operator cert for the request, approver cert for the gate. Object: allowlisted op name (`host_ad_password`, `host_ad_dcsync`, `host_rbcd_write`, `host_kerberos_golden`, and the rest of `HostOpRisk`). Action: `RequestHostApproval`, then `runHostTool`. Policy: server allowlist, client risk ignored. State: one pending host approval at a time (`HasPendingHost`). Effect: LDAP or Kerberos change from the operator host. The gate does not see the raw password.

**Host AD write or PsExec from the shell.** Actor: OS user. Identity: filesystem rights. Object: whatever `--host` and `--user` name. Action: `RunAD`, `RunPsExec`, and the other `hostCommands`. Policy: none. State: none in the teamserver. Effect: the lab change happens even if the teamserver is stopped.

**Read loot.** Actor: operator. Identity: operator cert. Object: loot id, or all rows if session id is empty. Action: `GetLoot` / `ListLoot`. Policy: role only. State: row exists. Effect: credential bytes leave the database.

**Auto-harvest.** Actor: teamserver on `EVENT_SESSION_NEW`. Identity: requester CN `autoharvest`. Object: the new session. Action: `DefaultTasks` (ifconfig, process list, four cloud modules, and a shell). Policy: same `CheckTaskApproval` split. State: `HasAutoHarvested` is true. A lookup error does not count as already harvested. Effect: ifconfig and process list run without a person. Cloud modules and the shell wait on the gate. The shell text is chosen from the session OS string and the teamserver's own OS.

## 10. Security assumptions requiring validation

These are properties the code is written to rely on. They are not results from a live test.

1. gRPC stays on localhost unless an operator edits `server.yaml`. A non-loopback bind exposes every operator RPC to anyone who can present a trusted client cert.
2. Fingerprint allowlists are loaded in production. If every cert file fails to load, authorization falls back to CNs. If those lists are also empty, the role check denies.
3. Operator CN and approver CN differ for real seats. Dual control compares strings. It does not prove two people.
4. The 8-hour HMAC window plus timestamp replay key is enough for the lab skew the project accepted. It is not a single-use nonce.
5. `validateLdflagValue` plus `make` argument passing is enough to stop a callback URL or domain from changing the build command. The check rejects `' " \ ` $`, space, `#`, and ASCII controls. It is not a full shell parser. LDAPS verifies first and retries without verification when the certificate is not trusted. `--tls-verify` does not retry.
6. The implant path jail matches the Go implant. Absolute paths and `..` are rejected. Symlinks were not established by this review.
7. `X-Forwarded-For` cannot rename the peer unless reverse-proxy mode and a trusted proxy are both set.
8. AES-GCM nonces from `crypto/rand` are unique per seal. The Go wrappers use the standard library. The C Kerberos crypto is separate and hand-written.
9. Auto-harvest's low-risk set is acceptable to run on every new session without a prompt. The default is enabled.
10. One-shot approval only matches the task the operator just submitted. The matcher refuses two pending rows of the same type. It does not compare the task id, because the id does not exist until dispatch, and dispatch waits on approval. A failed `Approve` is ignored and the poll continues.
11. Sealed secrets are useless without the master key, and plaintext `server.yaml` is an accepted migration path (`LoadEncryptedConfig` unmarshals YAML that lacks the prefix).
12. Host CLI and gRPC are intentionally different trust levels. A test that expects `ark psexec` to block on the approver will fail for that reason.
13. The LLM does not receive raw loot bytes from `list_loot` (the agent formats id, type, source, and length). Other tools return command output. What a given tool prints still needs a pass over `pkg/agent`.
14. CI Go 1.22 building a Go 1.25 module either fails closed or does not match local builds. The workflow file and `go.mod` disagree. This review did not re-run CI.

## 11. Areas requiring deeper testing

Priority is the boundary, not a guessed bug.

1. Listener before HMAC: body cap, malformed protobuf, HMAC drift, replay, `ClearReplay`, unknown implant id, and DNS reassembly caps.
2. Operator versus approver: each RPC with each seat; empty CN; fingerprint hit and miss; same CN on both seats.
3. Object ids: `GetLoot`, `GetSession`, `KillSession`, `GetTaskResult`, `ListTasks`, `ExecuteTask` with another session's id, and `ListLoot` with an empty session id. Expect role-wide access. A denial would be the surprising result.
4. Approval payload binding: change shell text, file path, or lateral target between the description the approver sees and the bytes that are queued. Today they are the same RPC. Confirm nothing else can swap `data` while the gate is waiting.
5. One-shot matcher: two high-risk tasks of the same type inside the two-second window; a stale pending row; approver dial failure; discarded `Approve` error.
6. Auto-harvest: ifconfig and process list with no human; cloud modules and `whoami /all` or `id && env` waiting as requester `autoharvest`; OS string case; a `HasAutoHarvested` error; an `ark op` or TUI grant landing on the harvest row because the agent watcher takes the first pending row for the session.
7. SOCKS port and bind address, and frames accepted from a beacon for a connection the hub did not open.
8. Builder: callback, CDN domain, DNS server, and `ARK_ROOT` at the edges of `validateLdflagValue` and the domain regex. Confirm the make process environment and argv.
9. Implant shell and path jail: `..`, absolute paths, symlink, and the working-directory base. Windows `CreateProcessA` command-line parsing is a separate case from `sh -c`.
10. Host CLI versus agent gate: the same AD write through `ark ad` and through the agent. Only the agent path should block.
11. `jailSecretPath` with cwd equal to `/`, symlinks, and paths under `~/.ark`.
12. HTTP host tool: `--insecure`, redirect stripping of `Authorization`, and proxy via `ARK_PROXY`.
13. LLM transcript: which tool results include secrets, and whether a tool result can cause a later high-risk tool call. The server gate still applies to implant tasks.
14. At-rest: plaintext YAML with a master key present, copied `~/.erebus`, and file modes on certs and the database.
15. Hand-written decoders used on hostile lab input: DNS labels, NTLM, NDR in `pkg/samr`, `pkg/drs`, `pkg/scmr`, `pkg/adcs`, and `cimplant/src/krb5/`.

## 12. Unknowns and limitations

- This document is from reading the tree. Listeners were not probed. No implant was executed. No certificate was used to call gRPC.
- Session-row ownership is absent, not hidden. If a future multi-operator design adds owners, the getters in `server/grpc.go` do not enforce them today.
- Symlink behavior of both path jails and the full agent tool-output set were not line-audited. The default harvest list and the agent approval callback were.
- Reverse-proxy mode exists in `resolveRemoteAddr`. The default `NewHTTPSListener` call path was not re-checked in every test double; the default config struct has no trusted-proxy field.
- Go Windows implant task handlers were not traced path-by-path. The C implant is the engagement build. Windows shell and path jail need their own pass.
- `pkg/krb` PKINIT and UnPAC, and `pkg/scmr` service creation, are implemented and unit-tested for encoding. They were not run against a domain controller for this review.
- CI on the default branch was not inspected on GitHub. Only `.github/workflows/go.yml` was read.
- Third-party CVEs in `go.mod` were not reviewed. `SECURITY.md` treats dependency issues as out of scope unless they have an ARK-specific impact.
- No `TODO`, `FIXME`, or `HACK` security comments turned up in Go or C sources. `XXX` hits are test canaries and `mkstemp` templates, not open work.
- Duplicated security-sensitive helpers that do exist: private `dcerpcBind` copies in `pkg/samr`, `pkg/drs`, `pkg/adcs`, and `pkg/scmr`. Authorization itself is centralized in `authorizeContext` and `CheckTaskApproval`, then bypassed entirely by the host CLI.

## Code-quality notes that affect review

| Pattern | Where | Review use |
| --- | --- | --- |
| One interceptor for role checks | `server/auth.go` | Function-level bugs concentrate here |
| Shared approval predicate | `server/approval/check.go` | Implant and auto-harvest stay aligned. Host CLI is the exception |
| Large RPC type | `server/grpc.go` | Easy to add a method that skips a check the neighbors have |
| Raw SQL with placeholders | `server/db/store.go` | Injection tests should focus on the two-query `ListLoot` branch, not string building |
| Shell wrappers | `builder_c.go` `make`, `builder.go` `go build`, `winrm.go` `python3`, `inbound.go` `firewall-cmd`, Impacket `exec.Command`, implant `sh -c` | Each argv construction is its own test |
| Custom parsers | DNS, NTLM, NDR, C Kerberos | Prefer malformed-input tests over dependency CVE lists |
| Custom crypto | Go path is stdlib HMAC and AES-GCM. C `krb5/crypto_*.c` is not | Do not treat `pkg/crypto` as a home-grown cipher |
| Errors turned into 404 | HTTPS register and beacon | Clients cannot distinguish auth failure from a missing route. Logs can |
| Discarded errors | one-shot `Approve`; fingerprint files that fail to load are skipped; auto-harvest DB lookup error does not skip work | These are fail-open or fail-silent on the control path. A bad SOCKS payload is rejected. Product code has no `recover()`. `panic` appears in tests and `core/console.go` startup, not in the listeners |
| Agent approval picker | `findPendingForSession` | Session id only. Two pending rows for one session are not disambiguated |
| Go implant shell | `implant/tasks/shell.go` | Same `/bin/sh -c` or `cmd.exe /C` shape as the C implant when no argv is set. Output cap is 10 MiB. Linux C shell cap is 1 MiB |
| Success returned after a side failure | `GenerateImplant` still returns the binary if build recording fails, after the secret register has already been required | Confirm the secret row exists whenever a binary is returned |
| No open security TODO | search of `*.go`, `*.c`, `*.h` | Do not expect a comment to mark the host-CLI gap. It is structural |
