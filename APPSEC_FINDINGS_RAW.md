# ARK raw findings

Date: 2026-12-01. These are candidates. Scanner severity is not a verdict. Secret values are omitted on purpose.

Tools that produced these rows: manual review, custom Semgrep, `govulncheck` (`/tmp/ark-govuln.txt`), `osv-scanner` (`/tmp/ark-osv.json`), `gitleaks` (`/tmp/ark-gitleaks.json`, `/tmp/ark-gitleaks-private.json`), community Semgrep `p/golang` (`/tmp/ark-semgrep-community.json`). CodeQL produced no results. No network attack was run.

## ARK-001 Approval subject hid the action the approver was authorizing

- Title: High-risk approval text truncated or omitted the task subject
- File: `server/grpc.go`, `approvalText` / `approvalSubject` / `checkTaskApproval`
- Component: teamserver approval gate
- Class: insufficient dual control (CWE-285)
- Source: `ExecuteTaskRequest.Data` from an operator mTLS client
- Transformations: protobuf unmarshal, then (before this pass) `oneLine`, which cut the string at 200 bytes and appended an ellipsis. Non-shell high-risk types fell through to type and session id only.
- Validation: none on length. The approver saw a shorter string than the bytes queued by the same RPC.
- Sink: `Approval.RequestApproval` description, then `Dispatcher.Dispatch` of the original bytes
- Data flow: operator RPC bytes → description builder → approver UI → same bytes queued on approve
- Authorization:

ACTOR: operator seat (mTLS)
→ OBJECT: high-risk task payload
→ ACTION: obtain approval and queue the task
→ EXPECTED POLICY: the approver sees the full command or target, or the RPC is rejected
→ OBSERVED POLICY: a 200-byte prefix could be approved while the queued bytes continued past the ellipsis. Lateral, LDAP, Kerberos, credential, persist, privesc, and inject tasks showed type and session only.

- Entry point: `ExecuteTask` after `authorizeUnary`
- Prerequisites: operator certificate, a distinct approver seat, a high-risk task whose subject exceeded the old cap or whose type had no subject renderer
- Preliminary impact: the approver authorizes a different action than the one that runs
- Found by: manual review of `server/grpc.go` against `SECURITY.md` dual-control
- Confidence: high
- Note: this pass replaced the truncating helper. See the validated write-up before treating the old behavior as still present.

## ARK-002 Normal-mode chat runs host bash with no approval

- Title: Indirect prompt injection can reach operator-host `bash -c`
- File: `core/aitui/chat_tools.go`, `execChatTool` line 261, `runLocalBash` line 289
- Component: operator console (Normal mode)
- Class: OS command injection via the model (CWE-78, CWE-94)
- Source: tool-call argument `command`, produced by the LLM from the chat transcript. Tool results from earlier rounds are appended to that transcript (`runChatTools`).
- Transformations: JSON unmarshal of the tool arguments (`argString`). Trim space. No allowlist.
- Validation: empty string is rejected. Timeout 2 minutes. Output cap 12000 characters. No approval check. `RequiresApproval` is not consulted for the names `bash` and `shell`.
- Sink: `exec.CommandContext(cctx, "bash", "-c", command)`
- Data flow: implant or operator text in the chat → model → `bash` tool call → `runLocalBash` → host shell. The model is the propagator. Semgrep cannot see that hop. It does see the Go sink.
- Authorization: the OS user running the console. This path is outside `checkTaskApproval`. High-risk operator catalog tools in the same function do go through the gate.
- Entry point: Normal-mode chat (`ArkToolChatPrompt` says bash runs on this host)
- Prerequisites: the operator has Normal-mode tools turned on, the model follows injected text, and some tool result or pasted text the model can see contains the instruction. A compromised lab host that the operator is tasking is enough to influence a tool result.
- Preliminary impact: code execution as the operator OS user, with no second person
- Found by: manual review. Custom rule `ark-shell-string` matched line 289 (WARNING).
- Confidence: high that the sink runs unapproved model output. Medium that a given lab host can reliably steer a given model.

## ARK-003 `jailSecretPath` accepted a symlink out of the jail

- Title: Secret-file jail used `filepath.Abs` and did not resolve links
- File: `pkg/agent/host.go`, `jailSecretPath` (now lines 359–397)
- Component: operator agent host tools
- Class: path traversal via symlink (CWE-59)
- Source: operator-supplied path string into the secret-file helper
- Transformations: reject `..`, `filepath.Abs`, then a prefix check against `~/.ark` and the cwd
- Validation: the prefix check ran on the link path, not the target
- Sink: the returned path is read by the caller
- Data flow: path inside the jail that is a symlink → Abs stays inside the jail → prefix check passes → read follows the link
- Authorization: local operator process. Not an internet listener.
- Entry point: agent host secret read
- Prerequisites: ability to create a symlink in the cwd or `~/.ark` (the same OS user, or a directory the operator will accept a path from)
- Preliminary impact: read of a file outside the jail, such as a credential the helper was supposed to refuse
- Found by: manual review. Regression test `TestJailSecretPathRejectsSymlinkEscape` was added in this pass.
- Confidence: high for the missing `EvalSymlinks` check. A time-of-check/time-of-use gap remains after the fix.

## ARK-004 CI compiled with a different Go line than `go.mod`

- Title: Workflow pinned Go 1.22 and did not pin `GOTOOLCHAIN`
- File: `.github/workflows/go.yml` (historical `go-version: '1.22'`)
- Component: CI
- Class: inconsistent build toolchain (CWE-1104)
- Source: GitHub Actions environment
- Transformations: `actions/setup-go` with `GOTOOLCHAIN` defaulting to `auto` can download a newer toolchain than the pin
- Validation: none
- Sink: `go build` / `go test` in CI
- Data flow: workflow pin → setup-go → build that is not the Go 1.25.0 the module declares
- Authorization: anyone who can push or open a PR to `main` influences what CI runs, within GitHub's controls
- Entry point: push or pull request to `main`
- Prerequisites: a change that behaves differently on 1.22 versus 1.25, or a toolchain download the pin did not describe
- Preliminary impact: CI green on a different language toolchain than developers use. Security tests can pass in CI and fail locally, or the reverse.
- Found by: manual review of the workflow against `go.mod` (`go 1.25.0`)
- Confidence: high that the pin mismatched. This pass edited the file. GitHub Actions was not executed.

## ARK-005 Workflow granted the default `GITHUB_TOKEN` permissions

- Title: `go.yml` had no `permissions` block
- File: `.github/workflows/go.yml`
- Component: CI
- Class: excessive token permission (CWE-250)
- Source: GitHub Actions default `GITHUB_TOKEN` (contents write on a private repo, contents read on public, plus other defaults depending on org settings)
- Transformations: none
- Validation: none in the file
- Sink: any step that can use the token. The current steps do not publish a release. A later compromised step would inherit the token.
- Data flow: workflow run → token in the environment
- Authorization: repository workflow
- Entry point: push or pull request to `main`
- Prerequisites: a step that starts running untrusted code (a malicious dependency or a changed script) under that token
- Preliminary impact: broader repository write than this workflow needs
- Found by: manual review
- Confidence: high that the block was missing. This pass set `permissions: contents: read`. Actions was not executed. Org-level default permissions can still be wider. The file now asks for contents read only.

## ARK-006 Implant HTTPS listener has no connection cap

- Title: Default listener accepts unbounded connections
- File: `server/listeners/https.go`, `Start` lines 150–161, body caps lines 23–25 and `readLimitedBody`
- Component: implant HTTPS listener
- Class: resource exhaustion (CWE-400)
- Source: any TCP client that can reach the bind address
- Transformations: TLS 1.2+, read/write timeout 30s, body limit 64 KiB on `/register` and 1 MiB on `/beacon`
- Validation: HMAC after the body is read. No connection semaphore and no `http.Server` idle cap.
- Sink: `http.Server.Serve` on `net.Listen` of `config.Host:config.Port`. `DefaultConfig` uses `0.0.0.0:1750`.
- Data flow: remote TCP → TLS handshake → header and body read up to the cap → HMAC check → 404 on failure
- Authorization: none before TLS. The listener does not use client certificates.
- Entry point: `https://<host>:1750/register` and `/beacon`
- Prerequisites: network reachability to the listener. Default bind is all interfaces.
- Preliminary impact: file descriptors and handshake CPU on the teamserver host. Bodies are capped, so this is not an unbounded-body bug.
- Found by: manual review
- Confidence: high that no cap exists. Exploitability depends on exposure of port 1750.

## ARK-007 Loopback SOCKS has no application authentication

- Title: Session SOCKS proxy speaks unauthenticated SOCKS5 on 127.0.0.1
- File: `server/socks/server.go`, bind at line 47 (`127.0.0.1:%d`)
- Component: teamserver SOCKS
- Class: missing authentication on a local proxy (CWE-306)
- Source: any local process that can connect to the chosen port
- Transformations: port 0 becomes 1080. Frames from the implant are accepted only for existing connection ids (`OPEN_RESULT`, `DATA`, `CLOSE`).
- Validation: bind address is hard-coded loopback. No SOCKS username.
- Sink: dial from the teamserver toward destinations requested by the local SOCKS client, carried to the implant
- Data flow: local client → loopback SOCKS → implant opens the remote connection
- Authorization: low-risk task, no approval gate. Same OS user, or any other local user who can open the port.
- Entry point: `TASK_SOCKS_START` from an operator, then a local TCP client
- Prerequisites: an operator already started SOCKS for a session, and the attacker is local
- Preliminary impact: another local user uses the implant's network position
- Found by: manual review
- Confidence: high. This matches the documented contract (loopback, no auth).

## ARK-008 `httpdrop` serves a directory with no authentication

- Title: Payload dropper is an open file server
- File: `pkg/preimplant/httpdrop.go` line 132
- Component: operator host tool `ark inbound` / httpdrop
- Class: missing authentication (CWE-306)
- Source: any client that can reach the listen address the operator chose
- Transformations: Go's `http.Dir` cleans `..`
- Validation: none at the handler
- Sink: `http.FileServer(http.Dir(dir))`
- Data flow: HTTP GET → file under the drop directory, including a freshly built implant that embeds the HMAC secret
- Authorization: the operator who started the server. The network peer is unauthenticated.
- Entry point: the listen address passed to httpdrop. The suggested command binds `0.0.0.0:1723`.
- Prerequisites: the operator started the dropper, and the attacker can route to that address during the window it is up
- Preliminary impact: fetch of a working implant and its embedded callback secret
- Found by: manual review. Custom rule `ark-unauthenticated-fileserver` matched line 132 (WARNING).
- Confidence: high. This is the feature's purpose.

## ARK-009 Secret-like strings in tracked engagement writeups

- Title: Public git history and the current tree contain generic-api-key hits in lab reports
- Files (current tree, `gitleaks --no-git --source docs/private`):
  - `docs/private/reports/htb-smarthire/PENTEST_REPORT.md:31`
  - `docs/private/reports/htb-devhub/PENTEST_REPORT.md:85`
  - `docs/private/reports/htb-devhub/PENTEST_REPORT.md:97`
- Files (history only, not at those paths in HEAD): `reports/htb-smarthire/PENTEST_REPORT.md:31`, `reports/htb-devhub/PENTEST_REPORT.md:85`, `reports/htb-devhub/PENTEST_REPORT.md:97`, commit `f36c0b51967e`
- Component: repository contents
- Class: secret in source control (CWE-312, CWE-540)
- Source: report text checked into a public repository (`gh repo view`: `KKingZero/ARK`, visibility PUBLIC)
- Transformations: none
- Validation: gitleaks rule `generic-api-key`. Values were redacted in the tool output and were not verified as live credentials.
- Sink: anyone who can clone the public repository or read the commit
- Data flow: lab notes → git → public clone
- Authorization: none. The files are tracked.
- Entry point: `git clone` of the public repo, or GitHub's web UI
- Prerequisites: none beyond the repo being public
- Preliminary impact: disclosure of lab target material (credential tables, a token described in a writeup, a static API key header). This is not the teamserver CA or the implant master key.
- Found by: `gitleaks`  (history scan and a `--no-git` scan of `docs/private`)
- Confidence: medium. The rule has a high false-positive rate. The surrounding lines are credential tables and token writeups, which is why they stayed candidates. Values are not repeated here.

## ARK-010 Kerberos test fixture looks like an AES key

- Title: `AESKeyHex` fixture in a public test
- File: `pkg/krb/golden_test.go:107` (commit `f36c0b51967e` and still in HEAD)
- Component: test fixture
- Class: secret-like constant (CWE-798)
- Source: string literal passed as `AESKeyHex` into `ForgeTicket` for realm `pirate.htb`, user `Administrator`, SPN `cifs/dc.pirate.htb`
- Transformations: none
- Validation: gitleaks `generic-api-key`, entropy about 3.92. The test asserts ticket metadata, not that the bytes are a live domain key.
- Sink: public source
- Data flow: test literal → public git
- Authorization: none
- Entry point: public clone
- Prerequisites: none
- Preliminary impact: if the hex were a real key for a lab that is still online, it would forge tickets for that lab. Nothing in the test proves the key was live.
- Found by: `gitleaks`
- Confidence: low that it is a live key. High that it is a secret-shaped literal in a public file.

## ARK-011 Reachable HTTP/2 issues in the gRPC stack

- Title: `govulncheck` reports called HTTP/2 vulnerabilities in `x/net` and `grpc`
- File: `server/server.go` `startGRPC` (trace line 288), module versions in `go.mod`: `google.golang.org/grpc v1.70.0`, `golang.org/x/net v0.49.0`
- Component: operator gRPC server on `127.0.0.1:50051`
- Class: denial of service in the HTTP/2 stack (CWE-400, CWE-770)
- IDs `govulncheck` marked called:
  - `GO-2026-6617` HPACK encoder race, fixed in `x/net v0.60.0`
  - `GO-2026-6612` double flow-control refund, fixed in `x/net v0.60.0`
  - `GO-2026-6611` CPU from repeated initial window changes, fixed in `x/net v0.60.0`
  - `GO-2026-6603` trailer memory exhaustion, fixed in `x/net v0.60.0`
  - `GO-2026-6443` panic on missing `:authority` / Host, fixed in `grpc v1.82.2`. Trace: `grpc.Server.Serve` → `transport.http2Server.HandleStreams`
  - `GO-2026-6348` memory exhaustion via HTTP/2 DATA fragmentation, fixed in `grpc v1.83.1`
  - `GO-2026-6061` includes an HTTP/2 rapid-reset mitigation bypass (fixed in `grpc v1.82.1`). The same ID also describes xDS RBAC failures. See ARK-FP-006.
- Source: HTTP/2 frames on the gRPC port
- Transformations: TLS with `RequireAndVerifyClientCert` before application frames
- Validation: client certificate must chain to the teamserver CA. `authorizeUnary` runs after the transport accepts the stream.
- Sink: `grpc.Server.Serve`
- Data flow: TCP to loopback:50051 → mTLS handshake → HTTP/2 frames → grpc-go / `x/net/http2`
- Authorization: possession of a client certificate the teamserver trusts, or the ability to complete that handshake
- Entry point: `127.0.0.1:50051` only (`DefaultConfig.GRPCAddr`)
- Prerequisites: local access plus a trusted client cert for any bug that triggers after the TLS handshake. `govulncheck` symbol mode also listed unrelated `String()` methods via `fmt.Fprintln`. Those traces are not the evidence. The `Serve` → framer / `HandleStreams` traces are.
- Preliminary impact: crash or CPU/memory exhaustion of the teamserver process. The implant HTTPS listener uses the standard library `net/http`, which this scan did not flag.
- Found by: `govulncheck`  (symbol mode). Versions cross-checked with `go.mod`.
- Confidence: medium. The vulnerable packages are on the serve path. Which individual ID is triggerable through gRPC's use of `x/net/http2` was not proven with a local proof of concept.

## ARK-012 `go-ntlmssp` can panic on a malformed challenge

- Title: NTLM authentication calls a vulnerable `ProcessChallenge`
- File: `pkg/ldapcli/ldapcli.go:228` (`ldap.Conn.NTLMBind` → `ntlmssp.ProcessChallenge`)
- Component: host LDAP client and any caller of `ldapcli.authenticate`
- Class: denial of service in a client parser (CWE-248)
- ID: `GO-2026-5543`. Found `github.com/Azure/go-ntlmssp v0.0.0-20221128193559-754e69321358`. Fixed in `v0.1.1`.
- Source: NTLM challenge bytes from the server the operator connected to
- Transformations: NTLM bind inside go-ldap
- Validation: none in ARK around this parser
- Sink: `ntlmssp.ProcessChallenge`
- Data flow: operator LDAP options → `NTLMBind` → challenge from the remote server
- Authorization: the operator chose the domain controller
- Entry point: `ark ldap` and in-process LDAP helpers
- Prerequisites: a server that answers NTLM with a malformed challenge
- Preliminary impact: panic of the operator process. Not teamserver RCE.
- Found by: `govulncheck`
- Confidence: medium. The call is real. The panic was not reproduced here.

## ARK-013 `go-smb2` `ReadDir` has an advisory with no fix

- Title: SMB directory listing calls a vulnerable `Share.ReadDir`
- File: `pkg/smbcli/smbcli.go:125`
- Component: host SMB client
- Class: out-of-bounds read / panic in a client parser (CWE-125)
- ID: `GO-2026-5051`. Found `github.com/hirochachacha/go-smb2 v1.1.0`. `govulncheck` reports fixed in N/A.
- Source: SMB directory response from the server the operator listed
- Transformations: SMB2 session setup, then `ListDir`
- Validation: none around this parser
- Sink: `smb2.Share.ReadDir`
- Data flow: operator target → SMB2 → `ReadDir`
- Authorization: operator-chosen host
- Entry point: `ark smb` and `smbcli.Session.ListDir`
- Prerequisites: the operator lists a directory on a server that returns a malicious `ReadDir` payload
- Preliminary impact: panic or an out-of-bounds read inside the operator process. No upgrade path was reported by the scanner.
- Found by: `govulncheck`
- Confidence: medium. Call-site reachability is high. Impact beyond a client crash was not demonstrated.

## ARK-014 Paho MQTT encodes strings with a length limit bug

- Title: MQTT publish path uses `paho.mqtt.golang` before 1.5.1
- File: `pkg/mqttcli/client.go` (`newClient` line 53, `Publish` line 117, `Subscribe` line 87)
- Component: host MQTT client
- Class: incorrect encoding (CWE-1284)
- ID: `GO-2025-4173`. Found `v1.5.0`. Fixed in `v1.5.1`. The advisory text from `govulncheck`: strings longer than 65535 bytes may be encoded incorrectly.
- Source: operator-supplied topic and payload
- Transformations: Paho packet writer
- Validation: no ARK cap at 65535 was reviewed as a security check
- Sink: `packets.PublishPacket.Write` via `client.Publish`
- Data flow: operator arguments → `Publish` → packet encoder
- Authorization: operator
- Entry point: `ark mqtt`
- Prerequisites: a publish or subscribe whose encoded string exceeds 65535 bytes
- Preliminary impact: malformed MQTT packet toward a broker the operator configured. Not a teamserver bug.
- Found by: `govulncheck`. Many traces in the report are `fmt.Fprintln` → `String()` and are not evidence.
- Confidence: medium for reachability of the package, low for practical impact.

## ARK-015 Gorilla WebSocket mask key uses a weak PRNG

- Title: Transitive `gorilla/websocket` mask-key generator
- File: reached from `pkg/mqttcli/client.go:53` (`paho.client.Connect` → `websocket.Dialer.Dial`) when the broker URL is a websocket URL
- Component: MQTT over WebSocket
- Class: predictable PRNG (CWE-338)
- ID: `GO-2026-6278`. Found `github.com/gorilla/websocket v1.5.3` (indirect). Fixed in pseudo-version `v1.5.4-0.20240701034025-d67f41855da4`.
- Source: the WebSocket client inside Paho
- Transformations: mask key applied to client frames
- Validation: none
- Sink: `websocket.Dialer.Dial`
- Data flow: operator broker URL → Paho → Gorilla dial. Other traces (`donut.ShellcodeFromBytes`, `krb.SendKDC`) land in websocket symbols through shared dependencies and are not treated as independent entry points.
- Authorization: operator
- Entry point: MQTT client configured with a `ws://` or `wss://` broker
- Prerequisites: an observer who can see the masked frames and predict the mask
- Preliminary impact: unmasking of client-to-server websocket frames. Masking is not the confidentiality layer. TLS is.
- Found by: `govulncheck`
- Confidence: low for practical exposure. Medium that the symbol is linked.

## ARK-016 Module approval subject is still the name and a hash

- Title: Module executions do not render their configuration
- File: `server/grpc.go` lines 367–368, `checkTaskApproval` module branch
- Component: approval gate
- Class: incomplete authorization evidence (CWE-285)
- Source: module name and raw module bytes on `ExecuteTask`
- Transformations: `payloadTag` (first 8 hex bytes of SHA-256 of `data`)
- Validation: approver must approve the string. The string does not include the configuration fields.
- Sink: `RequestModuleApproval`, then dispatch of the same bytes
- Data flow: operator bytes → `"module %s on session %s %s"` → approver → dispatch
- Authorization:

ACTOR: operator seat
→ OBJECT: module payload
→ ACTION: run a compiled-in module on a session
→ EXPECTED POLICY: the approver can see the non-secret arguments, or the task is rejected
→ OBSERVED POLICY: the approver sees the module name, the session id, and a short hash

- Entry point: `ExecuteTask` for a task type `CheckTaskApproval` classifies as a module
- Prerequisites: dual control is on, and the module arguments matter to the decision
- Preliminary impact: the approver attests to a name, not to the arguments. The hash binds the bytes only if the approver compares it out of band. Nothing in the UI does that.
- Found by: manual review of the approval rewrite
- Confidence: high that the subject is thin. Medium that operators rely on it.

## ARK-017 OSV inventory that `govulncheck` did not mark called

- Title: Lockfile advisories without a called-symbol trace
- Component: `go.sum`
- Class: vulnerable dependency (CWE-1395) as inventory, not as a confirmed sink
- `osv-scanner` 2.5.1 reported 64 records: `golang.org/x/crypto@0.48.0` (30), `golang.org/x/net@0.49.0` (16), `google.golang.org/grpc@1.70.0` (10), `github.com/eclipse/paho.mqtt.golang@1.5.0` (2), `golang.org/x/mod@0.32.0` (2), `golang.org/x/text@0.34.0` (2), `github.com/gorilla/websocket@1.5.3` (1), `github.com/hirochachacha/go-smb2@1.1.0` (1).
- `govulncheck` said the code is affected by 12 vulnerabilities in 6 modules, plus 11 in imported packages and 20 in required modules that the code does not appear to call.
- The 12 called IDs are ARK-011 through ARK-015. `x/crypto` is absent from that called list.
- Found by: `osv-scanner` and `govulncheck`
- Confidence: high that the records exist. Low that each record is reachable. Individual IDs are not repeated here. The JSON is `/tmp/ark-osv.json`.

## Candidates from community Semgrep (`p/golang`)

Nineteen warnings, all WARNING. Recorded so they are not silently dropped.

| ID | Rule | Location | Why it is a candidate |
| --- | --- | --- | --- |
| ARK-FP-010 | `missing-ssl-minversion` | `implant/transport/https.go:37`, `implant/modules/lateral/winrm_ntlm_hash.go:78`, `pkg/ntlmrelay/sticky.go:73` and `:102`, `pkg/preimplant/http.go:393`, `scripts/htb_op.go:224` | `tls.Config` without an explicit `MinVersion` |
| ARK-FP-011 | `use-of-rc4` / `use-of-md5` / `use-of-sha1` | `implant/modules/lateral/winrm_ntlm_seal.go`, `pkg/drs/crypt.go`, `pkg/krb/pkinit.go`, `pkg/krb/pkinit_cms.go`, `pkg/samr/samr.go` | Protocol primitives |
| ARK-FP-012 | `cookie-missing-httponly`, `cookie-missing-secure` | `pkg/preimplant/http.go:357` | `http.Cookie` built by the host HTTP client |

## Candidates reviewed and not advanced as product defects

These were traced so a later pass does not rediscover them as fresh bugs.

| ID | Claim | Where | Result of the trace |
| --- | --- | --- | --- |
| ARK-FP-001 | SQL injection | `server/db/store.go` | Queries use `database/sql` placeholders. `ListLoot("")` returns every row for the one tenant. Custom rule `ark-sql-sprintf` had zero production hits. |
| ARK-FP-002 | LDAP filter injection via `domain_admins` base DN | `pkg/ldapcli/queries.go` | Callers pass `BaseDN`, which allowlists labels. `ldap.EscapeFilter` was still added. A filter built from `CustomFilter` is operator-controlled by design. |
| ARK-FP-003 | DNS beacon unmarshals as `Register` and passes HMAC | `server/listeners/dns.go`, `pkg/crypto` | `TestBeaconWireIsNotARegister` passed. A normal beacon does not verify as a register. |
| ARK-FP-004 | Builder command injection | `server/builder/builder.go`, `builder_c.go` | `make` and `go` are argument vectors. `validateLdflagValue` rejects controls and quotes. `ProjectRoot` is not an RPC field. The HMAC secret is generated in-process. |
| ARK-FP-005 | gRPC `:path` authorization bypass `GO-2026-4762` | `server/auth.go` `requiredRole` | The advisory bypasses path-based deny rules that match a canonical `/service/method` and default-allow. ARK takes the substring after the last `/` and switches on `Approve`, `Deny`, and `ListPendingApprovals`. A missing leading slash still yields `Approve`. gRPC is loopback and mTLS. |
| ARK-FP-006 | xDS RBAC half of `GO-2026-6061` | gRPC server | No xDS management configuration in this tree. The HTTP/2 half stays in ARK-011. |
| ARK-FP-007 | Gitleaks hits that are not secrets | `pkg/ldapcli/acl.go:28`, `pkg/krb/keylist_test.go:25`, `scripts/smoke_test.sh` | Schema GUIDs, the canary `deadbeef`, and the repeating smoke `IMPLANT_SECRET` fixture. |
| ARK-FP-008 | SSRF in the relay control client | `pkg/ntlmrelay/control.go` `ClientGet` / `ClientSessions` | `http.Get` of an operator-supplied local control URL. |
| ARK-FP-009 | Intentional product contracts | auth, approval policy, host CLIs, LDAPS, one-shot, replay | Listed in `APPSEC_TEST_PLAN.md`. Filing them as vulnerabilities would fight the product. |

`InsecureSkipVerify: true` as a literal did not appear in production Go. The custom rule returned zero ERROR findings. The variable form in `pkg/netproxy/tls.go` is the LDAPS/HTTP opt-in, including verify-then-one-insecure-retry unless `--tls-verify` is set.

No production `math/rand` import and no production `http.Redirect` of a request parameter were found. `http.Redirect` appears in tests only.

## This pass changed code before validation finished

The following edits exist in the working tree. They are described as changes, not as proof, until the validated document says which tests ran.

- `server/grpc.go` approval subject: reject oversize text, render non-secret fields, append `sha256=` of the raw bytes.
- `pkg/agent/host.go` `jailSecretPath`: `filepath.EvalSymlinks` on the file and on the allow roots.
- `pkg/ldapcli/queries.go`: `ldap.EscapeFilter` on the domain-admins base DN.
- `.github/workflows/go.yml`: `permissions: contents: read`, `GOTOOLCHAIN: local`, `go-version: '1.25.0'`, Semgrep ERROR gate.
- `security/semgrep/`: seven rules and fixtures. `semgrep --test` reported 7/7 passed.
- Tests added or updated: `server/approval_text_test.go`, `pkg/agent/host_test.go`, `pkg/ldapcli/ldapcli_test.go`, `server/listeners/framing_test.go`.
