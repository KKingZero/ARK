# ARK validated findings

Date: 2026-12-01. Every candidate in `APPSEC_FINDINGS_RAW.md` is classified here. False positives stay, with the reason they were rejected.

Local checks that ran and passed:

```text
go test ./server/ -count=1 -run 'TestApprovalText'
go test ./pkg/agent/ -count=1 -run 'TestJailSecretPath'
go test ./pkg/ldapcli/ -count=1 -run 'TestFilterFor'
go test ./server/listeners/ -count=1 -run 'TestBeaconWireIsNotARegister'
semgrep --test security/semgrep    # 7/7
```

`GOTMPDIR=/home/zero/go-tmp` and `GOCACHE=/home/zero/.cache/go-build-ark`. No listener was started. No proof-of-concept against a running teamserver was attempted. GitHub Actions was not executed.

## ARK-001 TRUE POSITIVE

Confidence: high. The pre-change behavior is fixed in this working tree. Residual gaps are ARK-016 and the notes below.

Evidence. Before this pass, approval text for a shell was cut at 200 bytes with an ellipsis, and other high-risk types rendered as type plus session only. `ExecuteTask` then queued the original bytes. That is a real dual-control hole: the approver's decision is about a different string than the payload.

The current `approvalText` (`server/grpc.go` lines 149–159) returns `(string, error)`. `mustFit` (lines 171–177) errors when a field exceeds 2048 bytes (commands) or 512 bytes (short fields). `checkTaskApproval` (lines 378–380) turns that error into `InvalidArgument` and does not queue the task. Subjects for shell, upload, download, lateral, LDAP, Kerberoast, AS-REP, credential dump, persist, privesc, and inject include the non-secret fields. `payloadTag` is `sha256=` plus eight hex bytes of SHA-256 of the raw data. Passwords, NT hashes, tickets, file bytes, and shellcode bytes are not formatted into the subject.

Tests that passed: `TestApprovalTextIncludesShellCommand`, `TestApprovalTextRejectsHiddenShellSuffix`, `TestApprovalTextShowsLateralTargetNotSecret`, `TestApprovalTextOmitsUploadBytes`, `TestApprovalTextKeepsTypeWhenPayloadIsGarbage`.

Reachability. `ExecuteTask` → `authorizeUnary` (operator cert) → `checkTaskApproval` → `RequestApproval` → `Dispatcher.Dispatch`. Reachable whenever dual control is on and the task is high-risk.

Attacker control. Authenticated operator. The approver is the victim of the misleading text. An unauthenticated client never reaches `ExecuteTask`.

Data flow. SOURCE `ExecuteTaskRequest.Data` → protobuf unmarshal → `mustFit` / `flattenApproval` (CR/LF to spaces only) → description string → approval record. The same `data` slice is what dispatch queues. `flattenApproval` is not a security sanitizer. The safety property is "the approver sees the whole field, or the RPC fails," plus the hash of the exact bytes.

Authorization.

ACTOR: operator mTLS seat
→ OBJECT: high-risk task bytes
→ ACTION: queue the task
→ REQUIRED POLICY: approver sees the full non-secret subject, or the call fails
→ ACTUAL ENFORCEMENT: that policy now holds for the task types listed above

Mitigations. mTLS, distinct approver seat, server-side gate. They did not fix truncation. The new renderer does.

Residual uncertainty. If protobuf unmarshal fails, `approvalSubject` returns an empty subject and a nil error, and the approver sees type, session, and hash only. The same bytes are what the implant would reject if they are not a valid message of that type. A valid message unmarshals and hits `mustFit`. Module tasks are ARK-016, not this row.

False-positive note. Not a false positive.

## ARK-002 TRUE POSITIVE

Confidence: high that the sink executes model-chosen shell text. Medium on how easily a lab host steers a given model. The behavior is intentional. It is still a vulnerability in the operator host.

Evidence. `execChatTool` (`core/aitui/chat_tools.go` lines 261–262) handles `bash` and `shell` before the approval check. `runLocalBash` (line 289) runs `bash -c` on the string. `runChatTools` appends tool results and loops up to six rounds. `ArkToolChatPrompt` states that bash runs on this host. Custom Semgrep `ark-shell-string` matched line 289 and no other production file.

Reachability. Normal-mode chat with tools. The agent catalog in `pkg/agent` has no `bash` sink. Implant shells are a different feature and are excluded.

Attacker control. Indirectly attacker-controlled. The operator chose to run the model. The bytes that steer the model can come from a tool result (command output on a host the operator is assessing) or from text the operator pasted. The operator does not have to type the `bash -c` payload themselves.

Data flow. SOURCE tool result or chat text → LLM → tool-call JSON → `argString` → `runLocalBash`. There is no sanitizer. The two-minute timeout and the output cap limit damage. They do not decide whether the command runs.

Authorization.

ACTOR: text that reached the model (often a lab host the operator is driving)
→ OBJECT: operator OS process
→ ACTION: `bash -c`
→ REQUIRED POLICY: a person confirms host shell, the way high-risk implant tasks wait for the approver
→ ACTUAL ENFORCEMENT: the command runs

Mitigations. The operator must already be in Normal mode. High-risk implant tools in the same function still call `RequiresApproval`. Nothing wraps this `exec`.

Remaining uncertainty. Whether a particular model obeys a particular implant banner. The code path does not depend on that. A model that complies is enough.

## ARK-003 TRUE POSITIVE

Confidence: high. Fixed for the case the new test covers.

Evidence. `jailSecretPath` used to prefix-check `filepath.Abs` output. A symlink whose path is inside the cwd or `~/.ark` and whose target is outside passed that check. The function now calls `filepath.EvalSymlinks` on the file (lines 370–375) and on each existing allow root (lines 386–388), then `filepath.Rel`. `TestJailSecretPathRejectsSymlinkEscape` creates `pw.txt` outside the temp cwd, symlinks it from inside, and expects an error. The test passed, along with the older cwd, `..`, and `ARK_HOME` cases.

Reachability. Any agent helper that reads a secret through `jailSecretPath`. Local process, not the implant listener.

Attacker control. Authenticated operator, or anyone who can plant a symlink in a directory the operator will pass in. On a single-user lab workstation that is the same person. It becomes interesting when the cwd is a shared directory or the path comes from model tool arguments.

Data flow. SOURCE path string → reject `..` → `Abs` → `EvalSymlinks` → prefix check against resolved roots → return the resolved path. `EvalSymlinks` is the sanitizer, and it matches this sink (open the target, not the link). It does not close the window between the check and a later `ReadFile` if the directory is replaced.

Authorization. Local file read. No tenant boundary.

Mitigations. `..` rejection remains. The prefix check remains. Symlink resolution is new.

Remaining uncertainty. Time-of-check/time-of-use if the attacker can swap the path after `EvalSymlinks`. Not demonstrated.

## ARK-004 TRUE POSITIVE

Confidence: high for the mismatch. The file is fixed. CI has not run.

Evidence. `go.mod` says `go 1.25.0`. The workflow previously set `go-version: '1.22'` and did not set `GOTOOLCHAIN`. `actions/setup-go` with the default `GOTOOLCHAIN=auto` may download a toolchain other than the pin. The file now sets `go-version: '1.25.0'` and `GOTOOLCHAIN: local`.

Reachability. Every push and pull request to `main`.

Attacker control. Deployment-controlled / repository-controlled. Not an internet attacker against the teamserver.

Data flow. Workflow YAML → setup-go → `go build` and `go test`. No sanitizer beyond the pin.

Mitigations. The new pin. `GOTOOLCHAIN=local` fails the job instead of fetching a random newer toolchain. That job has not been observed on GitHub.

Remaining uncertainty. The runner image must already contain Go 1.25.0, or setup-go must download that exact version. `GOTOOLCHAIN=local` does not stop setup-go from installing the requested version. It stops the Go command from silently upgrading during the build.

## ARK-005 TRUE POSITIVE

Confidence: high that the workflow token was unbounded in-file. Low that this specific workflow is currently exploitable.

Evidence. `permissions: contents: read` is now at the top of `.github/workflows/go.yml`. It was absent. The steps compile and test. They do not deploy.

Reachability. Workflow runs on push and pull request. Pull-request workflows from forks receive a read-only token on GitHub's defaults. A same-repo push is the case that mattered.

Attacker control. A person who can change a workflow step, or a build that runs attacker-controlled code under the token.

Data flow. `GITHUB_TOKEN` in the job environment. The permission block is the control. It is necessary and was missing. It is not sufficient if a step checks out a malicious PR with `pull_request_target` (this file does not).

Mitigations. `contents: read`. Org settings can still grant broader tokens. That was not inspected.

Remaining uncertainty. GitHub's current default for a public repository is already contents read. The in-file block makes that explicit and survives a future org default of write. Practical risk was low. The missing block was still a real gap relative to least privilege.

## ARK-006 TRUE POSITIVE

Confidence: high that the cap is absent. Medium on operational impact.

Evidence. `HTTPSListener.Start` (`server/listeners/https.go` lines 150–161) sets TLS 1.2 as the minimum, 30s read and write timeouts, and no connection limit. `maxRegisterBody` is 64 KiB and `maxBeaconBody` is 1 MiB (`readLimitedBody`). `DefaultConfig` binds `0.0.0.0:1750`. Failed HMAC still consumes a connection until the timeout. Paths other than `/register` and `/beacon` return 404.

Reachability. Any host that can route to the bind address. Default is all interfaces. An existing `~/.ark/server.yaml` is not rewritten by this repo, so a deployed lab may bind something else. Fresh defaults are `0.0.0.0:1750`.

Attacker control. Unauthenticated network client. No implant secret is required to open connections.

Data flow. TCP → TLS handshake → limited body → HMAC. The body limit is a real sanitizer for memory per request. It does not bound the number of handshakes.

Authorization. None before HMAC. HMAC rejects unauthenticated registration. It does not reject the connection attempt itself.

Mitigations. Timeouts, body caps, 404 on unknown paths, HMAC, CA pinning on the implant side. They reduce bandwidth per connection. They do not cap connection count.

Remaining uncertainty. No load test was run. Impact is availability of the teamserver host, not authentication bypass.

## ARK-007 TRUE POSITIVE, accepted exposure

Confidence: high.

Evidence. `server/socks/server.go` line 47 binds `127.0.0.1` only. There is no SOCKS authentication. Unknown implant frames do not create dials. Starting SOCKS is low risk and does not enter the approval gate. That is the product contract in `APPSEC_CONTEXT.md` and `AGENTS.md`.

Reachability. After an operator starts SOCKS for a live session.

Attacker control. Any local OS user who can connect to that loopback port. Not a remote internet client. Remote clients cannot bind this address from outside the host.

Data flow. Local SOCKS client → teamserver → implant opens the outbound connection. The implant cannot invert that and make the teamserver dial.

Authorization.

ACTOR: local OS user
→ OBJECT: implant network position
→ ACTION: open outbound connections through the session
→ REQUIRED POLICY: documented contract is loopback with no SOCKS auth
→ ACTUAL ENFORCEMENT: matches the contract

Mitigations. Loopback bind. Frame types limited to an existing connection id. Same-user workstations have no second user.

Remaining uncertainty. Port 1080 (the port-0 default) may already be in use, or a multi-user lab host may have an untrusted local account. Not demonstrated on this machine.

Classification note. True positive against a generic "authenticate every proxy" checklist. Not a defect against this product's contract. Do not add SOCKS passwords as a drive-by fix.

## ARK-008 TRUE POSITIVE, accepted exposure

Confidence: high.

Evidence. `pkg/preimplant/httpdrop.go:132` is `http.FileServer(http.Dir(dir))` with no auth handler. Semgrep `ark-unauthenticated-fileserver` matched only this production site. Go's `http.Dir` rejects `..` traversal. The binary in that directory contains the implant HMAC secret because that is how the implant authenticates.

Reachability. Only while the operator runs the dropper. The default suggestion binds all interfaces on port 1723. The operator can pass another address.

Attacker control. Unauthenticated, for the lifetime of the process, on whatever interface was bound.

Data flow. GET → file bytes. No transformation. No auth sanitizer.

Mitigations. The process is short-lived and operator-started. Path cleaning stops traversal outside `dir`. It does not stop download of files inside `dir`.

Remaining uncertainty. None on the behavior. Whether a given lab exposes that port is operational.

## ARK-009 TRUE POSITIVE

Confidence: medium.

Evidence. `gitleaks detect --source . --redact` returned 9 `generic-api-key` hits from commits. Three of those paths are not in HEAD (`reports/htb-smarthire`, `reports/htb-devhub`). `gitleaks detect --no-git --source docs/private --redact` returned the same three line locations under `docs/private/reports/`, and those files are tracked. The repository is public (`gh repo view`: visibility PUBLIC, `isPrivate` false). The tool stored the secret field as the redaction marker, so this review did not re-open the files to copy values. The line context from the scanner is a credential table (smarthire) and a writeup about a token and a static API key header (devhub).

Reachability. `git clone` of `github.com/KKingZero/ARK`, including history for the old paths.

Attacker control. Effectively constant once committed. Any internet user.

Data flow. Report markdown → git object → public clone. No sanitizer.

Authorization. None.

Mitigations. None in the repo. `.gitignore` does not untrack a file that is already committed.

Remaining uncertainty. The strings were not checked against a live lab. `generic-api-key` misfires often (see ARK-FP-007). The report context is why this row stayed a true positive at medium confidence rather than a false positive. Do not treat the values as verified live secrets.

## ARK-010 TRUE POSITIVE, low practical confidence

Confidence: low that the fixture is a live key. High that gitleaks fired on a 64-hex `AESKeyHex` literal in a public test.

Evidence. `pkg/krb/golden_test.go:107`, commit `f36c0b51967e`, still in HEAD. Realm `pirate.htb`, principal `Administrator`, SPN `cifs/dc.pirate.htb`. Entropy reported about 3.92. The test checks ticket metadata. The hex is not repeated in this document.

Reachability. Public clone.

Attacker control. Constant.

Data flow. Test literal → public source. No sanitizer.

Mitigations. It is a test, not a teamserver credential store. A repeating smoke secret was classified separately as a false positive because it is an obvious fixture. This one is not obvious.

Remaining uncertainty. Whether `pirate.htb` was a real lab key or a generated test vector. No evidence either way was collected. Do not rotate a lab from this document.

## ARK-011 TRUE POSITIVE

Confidence: medium.

Evidence. `govulncheck` (symbol mode) listed `GO-2026-6617`, `GO-2026-6612`, `GO-2026-6611`, `GO-2026-6603`, `GO-2026-6443`, `GO-2026-6348`, and the HTTP/2 portion of `GO-2026-6061` as called. The credible traces end at `server/server.go` `grpc.Server.Serve` / `HandleStreams`, not at `fmt.Fprintln`. `go.mod` has `grpc v1.70.0` and `x/net v0.49.0`. Fixed versions reported by the scanner: `x/net v0.60.0`, `grpc v1.82.2` (panic), `v1.83.1` (DATA fragmentation), `v1.82.1` (rapid reset bypass). The GitHub advisory for `GO-2026-6061` describes a rapid-reset mitigation bypass that queues client `RST_STREAM` without counting it, plus xDS issues handled in ARK-FP-006.

Reachability. `startGRPC` serves on `127.0.0.1:50051` with client certificates required. The implant listener on `0.0.0.0:1750` uses `net/http` from the standard library and was not in this called set.

Attacker control. A client that completes mTLS. That is possession of a teamserver-trusted certificate, which on a default install is the operator or approver cert on the same host. Not an unauthenticated internet client. `govulncheck` does not prove each ID is triggerable through gRPC's wrapper around `x/net/http2`. The serve path does link those stacks.

Data flow. SOURCE HTTP/2 frames after TLS → grpc-go transport → `x/net/http2`. No application sanitizer exists for these parser bugs. mTLS is a gate on who can send the frames, not a patch.

Authorization. Certificate required. `authorizeUnary` does not run if the transport panics first.

Mitigations. Loopback bind. Client cert. They make this a local availability bug, not an internet RCE.

Remaining uncertainty. No crash was reproduced. Do not treat the scanner's `String()` traces as exploits. Upgrading and re-running `govulncheck` is the validation that was not done.

## ARK-012 TRUE POSITIVE

Confidence: medium.

Evidence. `govulncheck` trace: `pkg/ldapcli/ldapcli.go:228` `ldapcli.authenticate` → `ldap.Conn.NTLMBind` → `ntlmssp.ProcessChallenge`. Advisory `GO-2026-5543`: malformed challenges can panic. Fixed in `github.com/Azure/go-ntlmssp v0.1.1`. Installed version is `v0.0.0-20221128193559-754e69321358`.

Reachability. Host LDAP NTLM binds. The operator invokes them. The teamserver gRPC port does not parse this challenge.

Attacker control. The server at the address the operator typed. In a lab that is the assessed domain controller, which is a hostile parser input by design.

Data flow. SOURCE challenge bytes → go-ldap → `ProcessChallenge`. No ARK sanitizer.

Mitigations. The operator chooses the target. A panic takes down the client process, not the implant listener.

Remaining uncertainty. Panic not reproduced in this pass.

## ARK-013 TRUE POSITIVE

Confidence: medium.

Evidence. Trace: `pkg/smbcli/smbcli.go:125` `Session.ListDir` → `smb2.Share.ReadDir`. `GO-2026-5051`: out-of-bounds read and panic. Installed `github.com/hirochachacha/go-smb2 v1.1.0`. Fixed version: N/A. No fix is claimed.

Reachability. `ark smb` directory listing and any caller of `ListDir`.

Attacker control. The SMB server the operator listed.

Data flow. SOURCE SMB2 directory response → `ReadDir`. No sanitizer in ARK.

Mitigations. Operator-initiated. Impact is the client process.

Remaining uncertainty. OOB read versus clean panic was not reproduced. Memory disclosure is possible per the advisory wording and was not confirmed here.

## ARK-014 TRUE POSITIVE

Confidence: medium on reachability, low on impact.

Evidence. `pkg/mqttcli/client.go` calls `Connect`, `Publish`, and `Subscribe` on `paho.mqtt.golang v1.5.0`. `GO-2025-4173` is fixed in `v1.5.1` and concerns string lengths above 65535 bytes. Traces that only show `fmt.Fprintln` calling `String()` were ignored.

Reachability. Operator MQTT commands.

Attacker control. Operator-supplied broker, topic, and payload. A remote broker cannot by itself choose ARK's encode length. The operator, or data the operator forwards, can.

Data flow. SOURCE payload string → Paho writer. No 65535 cap in ARK.

Mitigations. The bug is an encoder edge, not an auth bypass.

Remaining uncertainty. No packet capture was taken.

## ARK-015 TRUE POSITIVE

Confidence: low.

Evidence. `GO-2026-6278` is called from `mqttcli.newClient` → `paho.client.Connect` → `websocket.Dialer.Dial` when the broker URL uses WebSocket. Installed indirect module `github.com/gorilla/websocket v1.5.3`. The advisory is a weak PRNG for the client mask key. Masking is an intermediary-confusion control, not encryption. Traces through `donut.ShellcodeFromBytes` and `krb.SendKDC` were treated as symbol over-approximation because those features do not speak WebSocket on their own.

Reachability. Only websocket MQTT brokers.

Attacker control. A network observer on the websocket path. `wss://` removes the practical impact.

Data flow. Paho dial → Gorilla mask. No ARK sanitizer.

Mitigations. Use TLS to the broker. The product does not require it.

Remaining uncertainty. The fixed pseudo-version was not tested for module compatibility.

## ARK-016 TRUE POSITIVE

Confidence: high on the missing subject. Medium on how often the approver is misled.

Evidence. `server/grpc.go` lines 367–368 format `module %s on session %s %s` with `payloadTag(data)` and no configuration fields. `mustFit` does not run on module arguments. The hash covers the bytes. A human approver who only reads the sentence cannot see the arguments.

Reachability. `ExecuteTask` when `CheckTaskApproval` returns a module name. Operator cert required. Approver must accept.

Attacker control. Authenticated operator, same as ARK-001.

Data flow. SOURCE module bytes → name and hash only → `RequestModuleApproval` → dispatch of the original bytes. The hash is a binding if it is compared. The UI does not compare it.

Authorization.

ACTOR: operator seat
→ OBJECT: module arguments
→ ACTION: run the module
→ REQUIRED POLICY: approver sees the non-secret arguments or the call is rejected
→ ACTUAL ENFORCEMENT: approver sees the module name, session id, and a short hash

Mitigations. Dual control still blocks unapproved module runs. It does not explain them. Secrets are not spilled into the subject, which is correct.

Remaining uncertainty. Some modules may have no arguments worth showing. The gap is structural for the ones that do.

## ARK-017 NEEDS FURTHER VALIDATION

Confidence: low as product vulnerabilities. High as an inventory.

Evidence. `osv-scanner` reported 64 records across eight modules. `govulncheck` reported 12 called vulnerabilities and explicitly said 11 imported-package and 20 required-module vulnerabilities are not called. `golang.org/x/crypto@0.48.0` accounts for 30 OSV records and is not in the called set of 12. The called set is ARK-011 through ARK-015.

Reachability. Not shown for this bucket. `govulncheck` symbol mode is an over-approximation when it says called, and a useful under-approximation filter when it says not called. It can miss reflection. This repo's crypto use is direct standard-library calls, which the tool sees.

Attacker control. Not established per ID.

Decision. Do not promote these  records into the risk register as individual vulnerabilities. Re-run `govulncheck` after any `x/crypto` or `x/net` bump. Escalate a single ID only if a future trace names an ARK function.

## Community Semgrep, classified

### ARK-FP-010 FALSE POSITIVE

`missing-ssl-minversion` on six `tls.Config` literals. This module is `go 1.25.0`. Go has defaulted `MinVersion` to TLS 1.2 since Go 1.18. The implant HTTPS transport also pins the teamserver CA and sets `InsecureSkipVerify: false` (`implant/transport/https.go` lines 37–39). The teamserver listener sets `MinVersion: tls.VersionTLS12` explicitly. The WinRM, relay, and preimplant sites set `InsecureSkipVerify` from an operator opt-in flag. That opt-in is the LDAPS contract, not an accidental default. No production literal `InsecureSkipVerify: true` exists. The custom ERROR rule returned zero hits.

### ARK-FP-011 FALSE POSITIVE

RC4, MD5, and SHA1 hits are in NTLM sealing, DRSUAPI, PKINIT CMS, and SAMR. Those protocols require the primitives. Replacing them would break lab authentication, not harden it. They are not used as password hashes for ARK accounts. ARK account material uses bcrypt for build-secret storage and HMAC-SHA256 / AES-256-GCM on the implant channel (`pkg/crypto`).

### ARK-FP-012 FALSE POSITIVE

`pkg/preimplant/http.go:357` builds an `http.Cookie` so the host HTTP client can send a `Cookie` header (`cookiesFor`). `HttpOnly` and `Secure` are attributes of a `Set-Cookie` response. They do not apply to a client replay jar. The jar file is written with mode `0600` (`saveCookieJar`, line 350).

## Rejected product-defect candidates

### ARK-FP-001 FALSE POSITIVE

SQL injection. `server/db/store.go` uses placeholders. `ListLoot` with an empty session id returns every loot row. There is one tenant, and every operator already has that role. Custom Semgrep `ark-sql-sprintf` did not match production code. `fmt.Sprintf` is not a sanitizer here because it is not used to build the query.

### ARK-FP-002 FALSE POSITIVE for injection, defense in depth kept

`FilterFor("domain_admins", baseDN)` used to concatenate `baseDN`. Callers pass `ldapcli.BaseDN`, and `validDNSLabel` allows letters, digits, and internal hyphens, which cannot break an LDAP filter. `TestFilterFor` now also asserts that a base DN containing `)(objectClass=*` does not appear raw, and the production string uses `ldap.EscapeFilter`. The escape is correct for this sink (RFC 4515 filter escaping). It was not required for exploitability through `BaseDN`. `CustomFilter` remains an operator-supplied filter on purpose.

### ARK-FP-003 FALSE POSITIVE

Beacon-as-register authentication bypass. `Register` and `Beacon` share field 1 (`implant_id`) and both carry a length-delimited field 4, but field 3 differs (string username versus int64 timestamp). `TestBeaconWireIsNotARegister` marshals a beacon with a valid HMAC and fails the test if `VerifyHMAC` succeeds on a `Register` unmarshal. The test passed. Either unmarshal failed or HMAC verification failed. Both outcomes reject the bypass. `c2.proto` was not changed.

### ARK-FP-004 FALSE POSITIVE

Builder command injection. `exec.CommandContext` of `make` and `go` does not invoke a shell. Flag values go through `validateLdflagValue`. The CA path is the teamserver CA file. The implant secret is `crypto/rand` inside the builder, not an RPC field. `ProjectRoot` comes from `resolveProjectRoot`, not from the operator request.

### ARK-FP-005 FALSE POSITIVE

`GO-2026-4762` (gRPC `:path` missing a leading slash) bypasses authorization that matches the full canonical method and default-allows. `requiredRole` in `server/auth.go` lines 27–37 takes the text after the last slash. `/ark.api.ErebusC2/Approve` and `ark.api.ErebusC2/Approve` both require the approver seat. A path with no slash whose entire string is `Approve` still requires the approver. ARK does not use `grpc/authz` path policies. The gRPC server also requires a client certificate and binds loopback. `govulncheck` marking `Server.Serve` as a vulnerable symbol does not mean this policy is bypassed.

### ARK-FP-006 FALSE POSITIVE for the xDS half only

`GO-2026-6061`'s xDS RBAC fail-open and NOT-rule panic need an xDS control plane pushing RBAC policy. This repository does not. The HTTP/2 rapid-reset half remains ARK-011 because `NewServerTransport` is on the serve path.

### ARK-FP-007 FALSE POSITIVE

Gitleaks `generic-api-key` on:

- `pkg/ldapcli/acl.go:28`, commit `f36c0b51967e`. Well-known Microsoft schema GUIDs (`GUIDForceChangePassword` and neighbors). Not credentials.
- `pkg/krb/keylist_test.go:25`, commit `92ed90838b1b`. `AESKeyHex` value `deadbeef`, which the test expects to fail as too short.
- `scripts/smoke_test.sh` lines in commits `20769f0b2f37`, `89cba1413460`, and `454266b483f6`. Repeating `IMPLANT_SECRET=0123456789abcdef` smoke fixture, with `IMPLANT_ID=smoketest...` and `CALLBACK_URL=https://127.0.0.1:8443`.

### ARK-FP-008 FALSE POSITIVE

`pkg/ntlmrelay/control.go` `http.Get` uses the operator's local control base URL. It is not the implant listener and it is not an open proxy. A careless operator can point it at an arbitrary URL. That is operator-local SSRF of their own tool, the same class as `curl`.

### ARK-FP-009 FALSE POSITIVE as defects

The following were re-read and match the published contract. They are not authorization bugs to close in this pass.

| Behavior | Enforcement that was observed |
| --- | --- |
| 8-hour HMAC absolute window | `VerifyHMAC` in `pkg/crypto`. A stolen message inside the window replays until the replay cache sees `implantID\|timestamp`. |
| Replay TTL not applied on the hit path | Entries are pruned when the map grows past 256. A hit still rejects. Failing closed is stricter than the TTL comment. Do not weaken it. |
| Role-wide session and loot ids | One tenant. Any operator cert can address any session id. `SECURITY.md` excludes "already an operator, no extra privilege." |
| Host CLIs have no approval gate | They run as the OS user. `hostApprovalDesc` omits `pass_file` and `hash` when a description is shown. The client cannot pick the risk level. |
| Download, kill, portscan, screenshot, SOCKS are low risk | `pkg/taskmeta` / approval policy. They do not enter dual control. |
| Auto-harvest default on | Low-risk harvest runs. High-risk harvest waits. |
| `ark op` approves one matching in-flight task | `selectOneShotApproval` requires one row, matching session and type, `RequestedAt` within about two seconds. Zero or two matches approve nothing. The Approve error is discarded. Intentional for one-shot. |
| LDAPS verify, then one insecure retry | `pkg/netproxy/tls.go` and `pkg/preimplant/ldap.go`. `--tls-verify` must not fall back. That flag was not re-broken by this pass. |

### Other traces that stayed false

- Empty fingerprint set with empty CN lists fails closed. `authorizedClient` returns false when the fingerprint map is non-empty and the cert is absent, and `containsCN` does not match an empty CN.
- `X-Forwarded-For` is read only when reverse-proxy mode is on and the TCP peer is in the trusted set. Default config has an empty trusted set.
- HMAC `MinInt64` absolute-difference overflow was not promoted. Without the implant secret, HMAC verification still fails. No test showed an authentication bypass.
- C path jail (`cimplant/src/tasks/pathjail.c`) rejects absolute paths and `..`, then `realpath` and a prefix check. A symlink race after `realpath` is the same residual class as ARK-003 and was not re-tested in C. Not filed as a new defect. Do not change the jail contract casually.
- Agent approval selection matches the approval id (`pkg/agent/executor.go`). `APPSEC_CONTEXT.md` is stale if it still says the first pending row is approved. That stale sentence is not a bug in the code.
