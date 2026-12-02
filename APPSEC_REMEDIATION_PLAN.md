# ARK remediation plan

Date: 2026-12-01. Source: `APPSEC_FINDINGS_VALIDATED.md` and `APPSEC_RISK_REGISTER.md`. Order is P2, then P3. P0 and P1 are empty.

Edits already in the working tree are marked **done**. They were not committed. GitHub Actions was not run. `go test` results below are the ones that actually passed.

## 1. Immediate fixes

### ARK-001 Approval subject matched the queued bytes

- Root cause: the approval description was a lossy summary. `oneLine` cut at 200 bytes and added an ellipsis. Several high-risk types had no subject at all. Dual control then displayed that summary while `Dispatch` queued the original protobuf.
- Recommended change: **done.** `approvalText` returns an error when a rendered field exceeds 2048 bytes (commands) or 512 bytes (short fields). `checkTaskApproval` maps that to `InvalidArgument`. Subjects list the non-secret fields. `sha256=` of the raw bytes is appended. Passwords, hashes, tickets, file bytes, and shellcode stay out of the sentence.
- Affected components: `server/grpc.go`, `server/approval_text_test.go`, `ExecuteTask`.
- Verification: `go test ./server/ -count=1 -run 'TestApprovalText'` passed (shell included, oversize shell rejected, lateral target shown and password omitted, upload bytes omitted, garbage payload stays type plus hash).
- Regression protection: those tests. A Semgrep rule for English sentences is the wrong tool. Keep the tests next to any edit of `approvalSubject`.
- Expected risk reduction: an approver can no longer accept a hidden shell suffix or a lateral move that was described only as "TASK_LATERAL_MOVE on session …". Module arguments remain ARK-016.
- Change risk: clients that sent shells longer than 2048 bytes now get `InvalidArgument` instead of a truncated approval. That is the intended break. Descriptions are longer, so a UI that assumed 200 bytes will wrap. The approval id and the queued bytes are unchanged.

### ARK-003 Resolve secret-file symlinks

- Root cause: the jail compared the symlink's path, and `filepath.Abs` does not follow links.
- Recommended change: **done.** `jailSecretPath` runs `filepath.EvalSymlinks` on the candidate and on each allow root, then the prefix check.
- Affected components: `pkg/agent/host.go`, `pkg/agent/host_test.go`.
- Verification: `go test ./pkg/agent/ -count=1 -run 'TestJailSecretPath'` passed, including `TestJailSecretPathRejectsSymlinkEscape`.
- Regression protection: that test. Do not replace it with a regex on `..`.
- Expected risk reduction: a link inside the cwd or `~/.ark` whose target is outside no longer returns a readable path.
- Change risk: a path whose components do not exist now fails at `EvalSymlinks` instead of failing later at `ReadFile`. Callers that probed a not-yet-created path will see an error. Broken links are rejected. A race remains if the directory changes after the check. Accept that rather than holding a directory file descriptor across every caller in this pass.

### ARK-004 and ARK-005 CI pin and token scope

- Root cause: the workflow pin (`go 1.22`) had drifted from `go.mod` (`go 1.25.0`), `GOTOOLCHAIN` was free to download another toolchain, and the job did not declare token permissions.
- Recommended change: **done in the file, not observed on GitHub.** `go-version: '1.25.0'`, `GOTOOLCHAIN: local`, `permissions: contents: read`.
- Affected components: `.github/workflows/go.yml`.
- Verification: diff review only. No Actions run in this pass.
- Regression protection: the Semgrep job in section 4 does not cover this. A one-line check that `go-version` equals the `go` line in `go.mod` can be added later. Until then, review the workflow when `go.mod` changes.
- Expected risk reduction: CI builds the module's Go line, and a compromised step does not get contents write from this file.
- Change risk: `GOTOOLCHAIN=local` fails the job if the toolchain is older than 1.25.0 and setup-go did not install it. setup-go is what installs 1.25.0. If the runner cannot download that version, CI goes red, which is the right failure.

## 2. Short-term engineering fixes

### ARK-002 Confirm or isolate operator-host bash

- Root cause: Normal mode treats model tool calls as the operator. `bash` and `shell` are handled before `RequiresApproval`. Tool results are written back into the same conversation, so implant output becomes the next instruction. There is no central "this string may reach a shell" wrapper.
- Recommended change: keep `runLocalBash`. In `execChatTool`, do not run `bash` or `shell` until the operator confirms that exact command in the console, the same way the approver confirms a high-risk implant task. Show the full command. Reject on timeout. Do not add a blocklist of "dangerous" commands. A second acceptable shape is to run bash only on text the operator typed, and to mark tool results as data that cannot select the `bash` tool. The confirm is the smaller change and matches the product's existing approval idea.
- Affected components: `core/aitui/chat_tools.go`, `pkg/llm/prompt.go` (the prompt already says bash runs on this host; update it to say it waits), console tests in `core/aitui/empty_test.go`.
- Verification: a unit test that a `bash` tool call without a confirm returns an error and does not start `exec.Command`. A second test that a confirmed command still runs. Do not point this at a live lab.
- Regression protection: custom rule `ark-shell-string` already matches this sink (WARNING). Leave the finding in place until the confirm exists, then change the rule to require the confirm helper as a sanitizer (`pattern-sanitizers` on that helper only). Do not `nosemgrep` the line.
- Expected risk reduction: injected tool output can propose a command and cannot run it. The operator still has host bash.
- Change risk: Normal-mode chats that used bash without a click will pause. Scripts that drive the TUI non-interactively need a flag. Do not silently auto-confirm. Implant `run_shell` is a different tool and stays on the task gate.

### ARK-016 Show module arguments to the approver

- Root cause: module approval was bolted on as a name plus a hash. There is no shared renderer from module config to a non-secret subject. The hash binds bytes and does not inform a person.
- Recommended change: extend `approvalSubject` (or the module branch in `checkTaskApproval`) so each compiled-in module has a function that returns the non-secret fields, then `mustFit` those fields. On oversize, return `InvalidArgument`, as with shells. Keep `payloadTag`. Do not print raw config if it can contain a password. Modules with no safe renderer fail closed (no approval record, error to the operator) rather than falling back to the name alone.
- Affected components: `server/grpc.go`, `server/approval`, module registration in `cimplant/src/modules/registry.c` and the Go module set. Start with the Go `ExecuteTask` path. C implant modules ride the same RPC.
- Verification: table test per module: known config produces a subject that contains the target and omits any secret field; oversize config is rejected; the dispatched bytes are unchanged on success.
- Regression protection: those tests. Do not try to Semgrep-match English.
- Expected risk reduction: the second seat sees the module action. Combined with ARK-001, dual control covers the high-risk RPC surface that has a renderer.
- Change risk: modules that cannot render will stop until a renderer exists. That is a short outage for those module names only. Ship renderers for the modules operators actually run before flipping the fail-closed default, or gate the default behind the next release note.

### ARK-009 and ARK-010 Public secret-shaped report text

- Root cause: lab notes were committed on a repository that is public. `.gitignore` does not rewrite history. Gitleaks `generic-api-key` cannot tell a lab token from a GUID, so the fix is editorial, not a new regex.
- Recommended change: do not delete the writeups in an automated pass. A person should replace credential tables and key material in `docs/private/reports/htb-smarthire/PENTEST_REPORT.md` and `docs/private/reports/htb-devhub/PENTEST_REPORT.md` with a pointer that the material lives offline. For `pkg/krb/golden_test.go`, replace the 64-hex `AESKeyHex` with a clearly fake pattern only if the test still asserts metadata and not those bytes. A history rewrite (`git filter-repo`) is destructive, needs a force push, and is a separate decision. Adding `docs/private/reports` to `.gitignore` does not untrack files that are already in the index.
- Affected components: those markdown files, possibly `pkg/krb/golden_test.go`, GitHub secret scanning.
- Verification: `gitleaks detect --no-git --source docs/private --redact` returns no hits on the edited lines, and `go test ./pkg/krb/ -count=1 -run TestForgeSilverSPN` if the fixture changes.
- Regression protection: GitHub push protection. Local `gitleaks` before push. An allowlist for `pkg/ldapcli/acl.go` schema GUIDs, `deadbeef`, and the smoke `0123456789abcdef` fixture, so real hits are visible.
- Expected risk reduction: new clones of HEAD do not contain the current three lines. History remains until a rewrite. Clones that already exist are not recalled.
- Change risk: the writeups get thinner. Collaborators who used them as the lab record need the offline copy first. A force push breaks existing forks.

### Dependency bump for ARK-011, ARK-012, ARK-014, ARK-015

- Root cause: `go.mod` pins `grpc v1.70.0`, `x/net v0.49.0`, `go-ntlmssp` from 2022, and `paho.mqtt.golang v1.5.0`. The called advisories are inside those modules. Application code cannot sanitize HTTP/2 frame parsers.
- Recommended change: a dedicated change, not mixed with the approval edits.
  - `google.golang.org/grpc` to at least v1.83.1 (highest fixed version `govulncheck` named for a called ID).
  - `golang.org/x/net` to at least v0.60.0.
  - `github.com/Azure/go-ntlmssp` to v0.1.1.
  - `github.com/eclipse/paho.mqtt.golang` to v1.5.1.
  - Re-run `govulncheck ./...`. Let the websocket module move only if the MQTT bump pulls a fixed Gorilla. Do not hand-edit a pseudo-version without that run.
- `go-smb2` (ARK-013) has no fixed version in the scan. Do not pretend a bump exists. Track upstream. Until then, keep listing as an operator-client risk when the SMB server is hostile.
- Affected components: `go.mod`, `go.sum`, gRPC server, LDAP NTLM, MQTT.
- Verification: `go test ./server/... ./pkg/ldapcli/ ./pkg/mqttcli/ ./pkg/operatorcli/ -count=1`, then the e2e suite only if a local teamserver is intended. `govulncheck` should drop the called IDs that have fixes. This pass did not upgrade.
- Regression protection: `govulncheck` in CI once the tree is clean enough that the job is red only on a new called ID. Do not fail CI on the current 12 until the bump lands, or the gate is noise.
- Expected risk reduction: known HTTP/2 parser bugs and the NTLM panic leave the built binary. Loopback and mTLS remain.
- Change risk: grpc 1.70 to 1.83 can change status codes, idle behavior, and HTTP/2 settings. The e2e tests are the compatibility net. `x/net` 0.60 may force a newer `x/sys` and `x/crypto`. Read the `go.sum` diff. Do not use `replace` directives to hide the advisories.

### ARK-006 Cap implant-listener connections

- Root cause: `http.Server` is configured with timeouts and body limits and with no connection limit. Default bind is all interfaces.
- Recommended change: a small semaphore or `http.Server.ConnContext` counter around `HTTPSListener`, with a default such as 256 in-flight connections and a config field to raise it. Return a close on the excess. Do not drop the body limits. Do not put the limit only on `/register` while `/beacon` is open.
- Affected components: `server/listeners/https.go`, `server/config.go`.
- Verification: a local test that the N+1 connection is refused while N are held, using `httptest` or an in-process listener on `127.0.0.1:0`. Do not scan an external host.
- Regression protection: that test.
- Expected risk reduction: a connection flood cannot open unbounded fds. Handshake CPU is still possible up to the cap.
- Change risk: a busy lab with many implants can hit 256 and drop beacons. The config field is the escape hatch. Pick the default from how many implants a single teamserver is meant to hold, not from a generic web number, if operators already exceed it.

## 3. Architectural security improvements

### One approval renderer

- Finding: ARK-001, ARK-016.
- Root cause: each task type hand-rolls a sentence, and modules skipped the helper.
- Recommended change: one function from `(task type, bytes) -> (subject string, error)` that every queue path calls, including modules. Fail closed on unknown types that `CheckTaskApproval` marks high-risk.
- Affected components: `server/grpc.go`, `server/approval`.
- Verification: the existing approval tests plus one test that an unknown high-risk type does not approve with an empty subject.
- Regression protection: the same tests.
- Expected risk reduction: the next task type cannot ship with "type and session only."
- Note: the working tree already moved the non-module types onto `approvalSubject`. The architectural piece left is "unknown high-risk and modules fail closed."

### Separate model data from model actions

- Finding: ARK-002.
- Root cause: the chat loop trusts the model with both a shell and untrusted tool output.
- Recommended change: after the confirm in section 2, keep tool results in a channel the model can quote and the shell helper cannot read as a command. The confirm is the short-term control. The separation is how this stays fixed when someone adds another host tool.
- Affected components: `core/aitui/chat_tools.go`, `pkg/agent` tool loop if it ever grows a host shell. Today `pkg/agent` has no `bash` sink.
- Verification: a test that tool-result text containing `bash` markup does not execute.
- Expected risk reduction: a new host tool inherits the boundary.

### Listener exposure defaults

- Finding: ARK-006, ARK-008.
- Root cause: fresh HTTPS defaults to `0.0.0.0`, and httpdrop's suggested command does too. Both are operator choices, and both are easy to leave open.
- Recommended change: leave the implant listener default if labs depend on `0.0.0.0:1750`. Document it next to the connection cap. Change the httpdrop help text so the suggested bind is the lab interface the operator names, and print the address it actually bound. Do not remove `FileServer`.
- Affected components: `pkg/preimplant/httpdrop.go`, `SECURITY.md` or the listener docs.
- Verification: help-text test if one exists. Manual read of the suggestion.
- Expected risk reduction: fewer droppers bound on every interface by copy-paste.

## 4. CI/CD protections

### Semgrep ERROR gate

- Finding: guardrail for ARK-002's class, SQL, LDAP filters, hard-coded `InsecureSkipVerify: true`, `math/rand`, open redirects.
- Recommended change: **done in the workflow file.** The job installs Semgrep 1.177.0 and runs:

```bash
semgrep --metrics=off --config security/semgrep --severity ERROR --error \
  --exclude '*_test.go' --exclude pkg/pb --exclude server/e2e --exclude security/semgrep \
  --exclude build --exclude docs --exclude graphify-out
```

- Warnings (`ark-shell-string`, `ark-unauthenticated-fileserver`) do not fail the build. They are the accepted sinks. Do not raise them to ERROR until ARK-002 has a confirm, or CI goes red on purpose.
- Verification: local repo scan returned those two warnings and zero errors. `semgrep --test security/semgrep` was 7/7. The GitHub job has not run.
- Expected risk reduction: a new `fmt.Sprintf` SQL query, an unescaped `sAMAccountName` filter, a literal `InsecureSkipVerify: true`, or `math/rand` fails CI.
- Change risk: `pip install semgrep` needs network on the runner and adds minutes. Pin the version, as the workflow does.

### govulncheck after the bump

- Finding: ARK-011 and the other called advisories.
- Recommended change: add `govulncheck ./...` only after the bump in section 2, with `GOTOOLCHAIN=local`. Failing on "not called" OSV rows will train people to ignore the job. Fail on called symbols.
- Verification: a clean `govulncheck` log checked in spirit (the command output), not a committed binary DB.
- Expected risk reduction: the next vulnerable `grpc` pin is visible the day it is merged.

### Secrets

- Finding: ARK-009, ARK-010, ARK-FP-007.
- Recommended change: turn on GitHub secret scanning and push protection for `KKingZero/ARK`. Add a gitleaks allowlist for the schema GUIDs, the `deadbeef` canary, and the smoke fixture so new hits are not buried. Run `gitleaks detect --redact` locally. Do not upload the JSON reports. They were written under `/tmp` with redaction.
- Expected risk reduction: the next committed token fails the push instead of failing a quarterly read of this document.

### CodeQL

- This pass created a Go database at `/home/zero/go-tmp/ark-codeql-db` and then `codeql` 2.27.0 failed to load `codeql/go-queries` 1.6.16 (data-extension JSON the CLI rejected). No SARIF, no findings.
- Recommended change: upgrade the CLI to a release that matches the query pack, then run `go-security-extended` weekly. Do not add a red CI job until that pair has succeeded once locally. Custom models worth writing after the CLI works: `checkTaskApproval` as a barrier, `ldap.EscapeFilter` as a sanitizer, `jailSecretPath` as a sanitizer, `exec.CommandContext` of `bash -c` as a sink.

### Supply-chain extras that stay off the critical path

- No Dependabot config was added. GitHub Dependabot is optional and useful for the bump in section 2. Snyk and Trivy do not add a Go signal `govulncheck` lacks, and there is no image to scan.
- `go.sum` is the lockfile. `go mod verify` can sit next to `govulncheck` once CI is green.

## 5. Developer guardrails

Shipped in `security/semgrep/`:

| Rule | Level | Sanitizer or exclusion | Production result this pass |
| --- | --- | --- | --- |
| `ark-shell-string` | WARNING | Excludes `implant/`, `cimplant/`, tests. Sink is `bash`/`sh`/`cmd -c` of a string parameter. | `core/aitui/chat_tools.go:289` only |
| `ark-sql-sprintf` | ERROR | None. Placeholders do not match. | No production hit |
| `ark-insecure-skip-verify-literal` | ERROR | Tests excluded. Variable `skip` is allowed. | No production hit |
| `ark-ldap-filter-unescaped` | ERROR | `ldap.EscapeFilter` via `pattern-not` / `pattern-not-regex` | No production hit after the domain-admins edit |
| `ark-math-rand` | ERROR | Tests excluded | No production hit |
| `ark-open-redirect` | ERROR | Taint from a string parameter to `http.Redirect` | No production hit |
| `ark-unauthenticated-fileserver` | WARNING | None | `pkg/preimplant/httpdrop.go:132` only |

Fixtures live beside the rules. `semgrep --test security/semgrep` passed 7/7. `go build ./security/semgrep/` passed, so `go build ./...` in CI can compile the fixtures.

Do not add rules for MD5, SHA1, RC4, or generic secrets. Protocol crypto and gitleaks already split that work, and the community `p/golang` run showed the noise (19 warnings, all false positives after review: default TLS 1.2, protocol hashes, and a client cookie jar).

Functions that must not grow new call sites outside their wrappers:

- `exec.Command` / `CommandContext` with `-c` or `/C` and a non-literal, outside the implant trees.
- `db.Query` / `Exec` / `QueryRow` whose query argument is `fmt.Sprintf`.
- `http.FileServer(http.Dir(...))` without an explicit operator-facing comment and the WARNING rule.
- `tls.Config{InsecureSkipVerify: true}` in non-test code. The opt-in is `pkg/netproxy/tls.go`.
- `math/rand` in non-test code. IDs and keys stay on `crypto/rand`.
- LDAP filter concatenation. The wrapper is `ldap.EscapeFilter`.
- Reading operator secret files except through `jailSecretPath`.

`p/c` was not run. Implant command execution is the product. Review new C sinks in `cimplant/src/tasks/` by hand, especially anything before authentication.

## 6. Long-term security improvements

- CodeQL models in section 4, once the CLI and the pack agree. That is the interprocedural check Semgrep will keep missing on `ExecuteTask` bytes.
- A real connection and handshake budget on the implant listener (ARK-006), and the same review if a DNS listener is turned on by default. DNS is off in `DefaultConfig`.
- Upstream fix or a fork pin for `go-smb2` `ReadDir` (ARK-013). Until a fixed version exists, the mitigation is operational: the SMB client is only as trusted as the server it lists.
- History rewrite for ARK-009 only after the offline copy of the reports exists and every collaborator expects the force push.
- An SBOM (`govulncheck -format json` or CycloneDX) when a consumer asks. `go.sum` is enough until then.
- No container baseline until a Dockerfile exists. When it does, run Trivy on that image and decide root, capabilities, and ports there. Do not invent a container just to scan one.
- Keep the intentional contracts listed in `APPSEC_TEST_PLAN.md` out of "hardening" backlogs. Changing the HMAC window, replay cache, `c2.proto`, CA pin, glibc floor, path-jail contract, SOCKS bind, or Kerberos stack needs its own design, not a scanner ticket.

## What this pass did not do

- Did not start a teamserver, an implant, Burp, or ZAP.
- Did not bump `grpc` or the other modules.
- Did not edit or delete pentest reports.
- Did not add a confirm dialog in front of `runLocalBash`.
- Did not claim a CodeQL finding. Analysis failed on a pack/CLI mismatch.
- Did not run `p/c`, Snyk, Trivy, Checkov, tfsec, TruffleHog, GitGuardian, Bandit, or gosec.
