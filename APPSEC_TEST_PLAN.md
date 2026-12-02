# ARK security testing strategy

Date: 2026-12-01. Repository: `github.com/KKingZero/ARK` (public). Scope is this tree and local in-process checks. No teamserver, implant, or external target was started for this pass.

ARK is a lab command-and-control framework: a Go teamserver, an operator CLI, an AI console, host tools, a C implant, and a Go Windows implant. It is one operator tenant. It has no browser UI, no JWT, no cookies, no GraphQL, no HTML templates, and no Terraform, Kubernetes, Helm, CloudFormation, or container image build.

The useful program is small. Generic web scanners mostly rediscover the product (shells, TLS opt-in, a payload file server) and miss the controls that actually matter: mTLS seat checks, the approval subject versus the bytes that are queued, HMAC and replay, path jails, and the host CLI sitting outside the gate.

## Ordered program

1. Manual review of the trust boundaries below. This is required and is the highest-signal step.
2. Custom Semgrep pack in `security/semgrep/`, tested with `semgrep --test`, then a repo scan. Required on every change that touches Go.
3. In-process Go tests for approval text, path jail, LDAP filter construction, and beacon-versus-register framing. Required.
4. `govulncheck` for reachable Go vulnerabilities, with `osv-scanner` as the lockfile inventory. Required on dependency changes.
5. `gitleaks` on the worktree and on git history, with redaction. Required before a public push.
6. Community Semgrep `p/golang` and `p/python`, triaged by hand. Optional on each change, useful on a weekly pass. `p/c` is optional and noisy because the implant is supposed to run commands.
7. CodeQL `go-security-extended` when the Go query pack is installed. Optional weekly. It does not replace step 1.
8. GitHub secret scanning and push protection on the public repo. Required as a hosting control. It is not a local scanner.

Do not add Snyk, Trivy, Checkov, tfsec, TruffleHog, GitGuardian, Bandit, or gosec to the default loop. Reasons are in the tool notes. Do not point Burp or ZAP at anything that is not a local listener you started yourself.

## Trust boundaries to review every time

| Boundary | What must stay true |
| --- | --- |
| Operator gRPC `127.0.0.1:50051` | `tls.RequireAndVerifyClientCert` and `authorizeUnary` / `authorizeStream`. Approver methods are `Approve`, `Deny`, `ListPendingApprovals`. Role comes from the method name after the last `/`. Empty CN does not match. Fingerprints win when any cert file loaded. |
| Implant HTTPS `0.0.0.0:1750` and optional DNS | HMAC-SHA256 over implant id and timestamp, 8-hour absolute window, replay key `implantID\|timestamp`. AES-256-GCM after the session key is wrapped. Unknown HTTP paths are 404. Body caps 64 KiB register / 1 MiB beacon. |
| Approval gate | High-risk `ExecuteTask` is dual-control when both seats exist and differ. The approver must see the full command or target, or the RPC must reject the task. The description must not include passwords, hashes, tickets, or file bytes. A hash of the raw payload is the binding when the subject cannot show bytes. |
| Operator console Normal mode | `bash` / `shell` in `core/aitui/chat_tools.go` runs on the operator host with no approval gate. That is product behavior. A new shell sink outside the implant is a finding. |
| Secret file reads | `jailSecretPath` must resolve symlinks and stay under `~/.ark` or the process cwd. `..` is rejected. |
| Host CLIs (`ark ldap`, `smb`, `ad`, `psexec`, and the rest) | They run as the OS user and are outside the gRPC approval gate. That is the contract. Do not file it as a missing middleware bug. |
| Builder | `make` and `go` are `exec.Command` argument vectors. ldflag values reject controls and quotes. `ProjectRoot` is not an RPC field. |
| SQL | `database/sql` placeholders only. `ListLoot("")` returns every loot row for this one tenant. That is the contract. |
| SOCKS | Bind is `127.0.0.1` only. No SOCKS auth. The implant cannot make the teamserver dial. |
| Public git | Lab writeups and test keys are world-readable. Scanner hits here are hygiene findings, not C2 protocol bugs. |

Intentional contracts are not defects to "fix" in a scanner cleanup: 8-hour HMAC window, replay map that fails closed when it skips TTL expiry on the hit path, role-wide object ids, ungated host CLIs, low-risk download / SOCKS / kill / portscan / screenshot, auto-harvest, one-shot `ark op` self-approval of the single matching in-flight task, and LDAPS verify-then-one-insecure-retry unless `--tls-verify` is set. Do not casually change HMAC, replay, `c2.proto`, the CA pin, the glibc 2.35 floor, the path-jail contract, `~/.ark` migration, the SOCKS bind, or the Kerberos stack.

## SAST

### Custom Semgrep (required)

Why: the bugs that matter are project-shaped. Community rules do not know the approval subject, the seat check, or which `exec.Command` calls are the implant.

What it covers: non-literal `bash`/`sh`/`cmd -c` outside the implant, `fmt.Sprintf` flowing into `database/sql`, a hard-coded `InsecureSkipVerify: true` outside tests, LDAP filters that skip `ldap.EscapeFilter`, `math/rand` imports, `http.Redirect` of a function argument, and `http.FileServer(http.Dir(...))`.

What it misses: HMAC and replay mistakes, seat logic, approval text that is complete but wrong, protobuf field confusion, symlink races after `EvalSymlinks`, business-logic bypass, and every C implant sink. Taint mode does not cross the LLM.

False positives: the two WARNING rules are real call sites that are accepted product behavior (`runLocalBash`, `httpdrop`). Do not `nosemgrep` them. ERROR rules should stay at zero outside `security/semgrep/`.

Command:

```bash
semgrep --test security/semgrep
semgrep --metrics=off --config security/semgrep --severity ERROR --error \
  --exclude '*_test.go' --exclude pkg/pb --exclude server/e2e --exclude security/semgrep \
  --exclude build --exclude docs --exclude graphify-out
```

CI in `.github/workflows/go.yml` runs the ERROR slice only, so the two accepted warnings do not fail the build.

### Community Semgrep `p/golang`, `p/python`, `p/c` (optional)

Why: a second opinion on Go `exec`, TLS, path joins, and the small Python host scripts.

Covers: generic dangerous APIs. Misses: everything in the trust-boundary table. False positives: implant `exec`, lab `InsecureSkipVerify` fields, protocol MD5/SHA1/RC4, `http.FileServer`.

```bash
semgrep --metrics=off --config p/golang --config p/python \
  --exclude '*_test.go' --exclude pkg/pb --exclude server/e2e \
  --exclude security/semgrep --exclude build --exclude docs --exclude graphify-out
```

`p/c` against `cimplant/` is optional. Treat command execution there as the product unless a sink is reachable before the implant is supposed to run tasks.

### CodeQL Go `go-security-extended` (optional)

Why: interprocedural queries for SQL, command injection, path traversal, and hard-coded credentials that Semgrep taint can miss.

Covers: Go only, and only queries shipped in the pack. The pack used here is `codeql/go-queries` 1.6.16. Misses: C implant, HMAC, approval policy, and any query that needs a custom model of `ExecuteTask`. False positives: the same accepted shells and TLS flags. A CodeQL result is a candidate until the data flow is read.

```bash
codeql database create /tmp/ark-codeql-db --language=go --source-root .
codeql database analyze /tmp/ark-codeql-db \
  /path/to/codeql/go-queries/codeql-suites/go-security-extended.qls \
  --format=sarif-latest --output=/tmp/ark-codeql.sarif
```

There is no C CodeQL database in this program until a `compile_commands.json` exists. Building one is not worth a weekly slot while the C jail and task handlers are reviewed by hand.

### Snyk Code (not used)

Overlaps Semgrep and CodeQL and needs a Snyk account. Skip.

### gosec (not installed, optional)

`gosec` would restate `exec`, TLS, and weak RNG. `govulncheck` plus the custom pack covers the Go slice that matters. Do not add it unless gosec is already on the machine.

### Other language analyzers

- Go tests in the packages under test are the language-specific check for auth and approval. They are required.
- `gcc`/`ccache` exist. There is no `scan-build` or CodeQL C run in this pass.
- Python: `scripts/host_mssql.py`, `scripts/host_winrm.py`, `scripts/deploy_winrm.py`, `cimplant/scripts/check_glibc.py`. Bandit is not installed. Manual review of the MSSQL quoter is enough. A Bandit run would mostly flag `subprocess` in lab scripts.

## Custom Semgrep model

Sources

- gRPC request bytes (`ExecuteTaskRequest.Data`) and the operator identity from the client certificate. Model these in review, not in Semgrep. The protobuf unmarshal boundary is too wide for a stable taint rule.
- Function string parameters that reach a shell or a redirect. Semgrep source: `focus-metavariable` on a `string` parameter.
- `fmt.Sprintf(...)` when the result is a SQL query or an LDAP filter.
- LLM tool-call arguments. Semgrep cannot see them. The shell rule is the backstop once they become a Go string.

Sinks

- `exec.Command` / `CommandContext` of `bash`, `sh`, `cmd`, or `cmd.exe` with `-c` or `/C`.
- `database/sql` `Query`, `QueryContext`, `Exec`, `ExecContext`, `QueryRow`, `QueryRowContext`.
- `http.Redirect`.
- `http.FileServer(http.Dir(...))`.
- LDAP filter string concatenation.

Sanitizers

- `ldap.EscapeFilter` before a filter value is interpolated. `BaseDN` is also an allowlist (letters, digits, internal hyphen). The rule does not treat `BaseDN` as a sanitizer, so a future direct concatenation still fails CI.
- `database/sql` placeholders. The SQL rule has no sanitizer. A placeholder query does not match because it is not `fmt.Sprintf`.
- `allowShell` exists only so the fixture can show a sanitizer. Production code must not call it to silence the rule.
- `filepath.EvalSymlinks` plus a prefix check is the secret-path sanitizer. It is enforced by `TestJailSecretPathRejectsSymlinkEscape`, not by Semgrep. Semgrep cannot judge the prefix check.

Propagators

- Protobuf unmarshal into a task struct, then a field read. Review this by hand.
- `flattenApproval` only replaces CR/LF. It is not a security sanitizer.
- Chat tool results appended to the next LLM turn. That is how indirect prompt injection reaches `runLocalBash`.

Dangerous APIs that must not grow new call sites

- `exec.Command(..., "-c", <non-literal>)` and `cmd /C` outside `implant/` and `cimplant/`.
- `InsecureSkipVerify: true` as a literal outside tests. The variable form in `pkg/netproxy/tls.go` is the supported opt-in.
- `http.FileServer` on a non-loopback listen address.
- `math/rand` in non-test Go.
- `yaml.Unmarshal` of untrusted network input. Today YAML is operator-local config. A new network YAML parser is in scope for review.
- `proto.Unmarshal` into the wrong message type on an authentication path. Covered by `TestBeaconWireIsNotARegister`.

Required wrappers

- `ldap.EscapeFilter` for any filter value.
- `database/sql` placeholders for every query.
- `jailSecretPath` for operator reads of secret files.
- `validateLdflagValue` for every builder string that becomes a compiler flag.
- `checkTaskApproval` on `ExecuteTask` before dispatch.

Organization invariants the rules do not encode

- Approver and operator are different certificates when dual control is on.
- Approval text either fits `maxApprovalCommand` (2048) and `maxApprovalField` (512) or `ExecuteTask` returns `InvalidArgument`.
- Passwords, NT hashes, tickets, and file bytes never enter the approval subject. `payloadTag` is the first 8 bytes of SHA-256, hex.
- gRPC listens on loopback. The implant listener does not use client certificates.
- `X-Forwarded-For` is honored only when reverse-proxy mode is on and the TCP peer is in the trusted set.

Rules that were considered and dropped

- MD5, SHA1, RC4: required by NTLM, DRSUAPI, PKINIT, and SAMR.
- Generic secret regex: gitleaks already does this, with a high false-positive rate on this repo.
- JWT, XSS, SSTI, open-redirect-on-web-framework: there is no such stack. The redirect rule is a tripwire.

## SCA and supply chain

Lockfile is `go.sum`. Module is `go 1.25.0`. Direct dependencies that carry attack surface include `google.golang.org/grpc`, `golang.org/x/crypto`, `github.com/go-ldap/ldap/v3`, `github.com/jcmturner/gokrb5/v8`, `github.com/hirochachacha/go-smb2`, `github.com/eclipse/paho.mqtt.golang`, `github.com/Azure/go-ntlmssp`, `github.com/Binject/go-donut`, and `modernc.org/sqlite`. Donut and the Kerberos stack are intentional lab capability, not accidental bloat.

| Tool | Role | Verdict |
| --- | --- | --- |
| `govulncheck` | Reachable symbol trace against the Go vuln DB. Required. | A symbol trace through `fmt.Fprintln` into an unrelated `String` method is not, by itself, a product bug. Prefer traces that enter the vulnerable function from a real call (`grpc.Server.Serve`, `ldap.Conn.NTLMBind`, `smb2.Share.ReadDir`, `paho` publish). |
| `osv-scanner` | Inventory of IDs in `go.mod` / `go.sum`, including unreachable ones. Required as inventory. | Do not file an OSV row as a vulnerability until `govulncheck` or a call-site read shows the vulnerable function runs. |
| `go mod verify` | Check `go.sum` against downloaded modules. Optional, cheap. | Does not detect a malicious module that was honestly summed. |
| Dependabot / GitHub | Update PRs. Optional hosting control. | No Dependabot config is in the tree. |
| Snyk, Trivy | Not used. | They duplicate OSV for Go and need an account or a container image. There is no image. |
| SBOM | `govulncheck` and `go.sum` are the SBOM for this pass. | A CycloneDX file is optional. Do not block releases on generating one until a consumer asks. |
| Dependency confusion | The module path is `github.com/KKingZero/ARK`. Builds use the public proxy default. | A private module name is not in play. Confusion risk is a typo-squat of a direct requirement. Review new `require` lines. |
| Malicious packages | No dedicated scanner ran. | The practical control is reading the diff of `go.mod` and not running `go run` on untrusted paths. |
| Reachability | `govulncheck` symbol mode. | It over-approximates. It is still the right first cut. |

```bash
GOTOOLCHAIN=local govulncheck ./...
osv-scanner --lockfile=go.sum
```

`x/crypto` advisories that `govulncheck` does not place in the called set stay as upgrade hygiene, not as incidents. Protocol use of MD5 inside NTLM is not a CVE finding.

## Secrets

Scan source, git history, CI YAML, `config/*.example`, and fixtures. Do not print secret values in tickets or in these reports.

| Tool | Verdict |
| --- | --- |
| Gitleaks | Required locally. `--redact` always. |
| GitHub secret scanning and push protection | Required because the repo is public. |
| TruffleHog | Not installed. Gitleaks already covers history. Skip until a second opinion is needed on a specific commit. |
| GitGuardian | Not used. Overlaps GitHub secret scanning. |

```bash
gitleaks detect --source . --redact --report-path /tmp/ark-gitleaks.json --exit-code 0
gitleaks detect --no-git --source docs/private --redact --report-path /tmp/ark-gitleaks-private.json --exit-code 0
```

Known false-positive shapes in this repo: Microsoft schema GUIDs in `pkg/ldapcli/acl.go`, the short canary `deadbeef` in a Kerberos test, and the repeating `IMPLANT_SECRET=0123456789abcdef` smoke fixture. `generic-api-key` also hits lab writeups. Those writeups are not false positives just because the rule is noisy. They are engagement material in a public tree. Do not delete them as part of a scanner cleanup.

`config/llm.yaml.example` uses empty keys and the dummy value `ollama`. That is not a live credential.

## IaC

There is no Terraform, Kubernetes, Helm, CloudFormation, Docker Compose, or deployment manifest. Checkov, tfsec, Trivy IaC, and Snyk IaC do not apply. Revisit this section if a Dockerfile or a compose file appears.

The one deployment artifact is `.github/workflows/go.yml`. Review it for `permissions`, `GOTOOLCHAIN`, and the Go version matching `go.mod`.

## Containers

No Dockerfile and no image build. Nothing to scan for base packages, Linux capabilities, or image secrets. The process model to review by hand:

- `ark teamserver` is a long-running daemon. It should not run with more OS privilege than it needs. There is no manifest forcing non-root.
- gRPC binds loopback. The default HTTPS listener binds `0.0.0.0:1750`.
- SOCKS binds `127.0.0.1` only.
- `httpdrop` binds whatever address the operator passes, and the help text suggests `0.0.0.0`.

## DAST and manual dynamic testing

Burp Suite and OWASP ZAP are out of scope unless a listener is started on loopback for a test the operator asked for. This pass did not start one. There is no GraphQL and no cookie session to authenticate in a browser.

Dynamic coverage is the Go tests:

```bash
GOTMPDIR=/home/zero/go-tmp GOCACHE=/home/zero/.cache/go-build-ark \
  go test ./server/ ./pkg/agent/ ./pkg/ldapcli/ ./server/listeners/ -count=1 \
  -run 'TestApprovalText|TestJailSecretPath|TestFilterFor|TestBeaconWireIsNotARegister'
```

Do not point those tests, or a scanner, at a lab VPN, an HTB machine, or a production network.

## Execution record (2026-12-01)

Only the rows below were executed. "Not run" means this pass must not claim results for that tool.

| Tool | Result |
| --- | --- |
| Custom Semgrep `--test` | 7/7 passed (`semgrep` 1.177.0). |
| Custom Semgrep repo scan | 2 warnings, 0 errors: `ark-shell-string` at `core/aitui/chat_tools.go:289`, `ark-unauthenticated-fileserver` at `pkg/preimplant/httpdrop.go:132`. |
| `govulncheck ./...` | Completed. 12 called vulnerabilities in 6 modules. 11 more in imported packages and 20 in required modules were reported as not called. Output: `/tmp/ark-govuln.txt`. |
| `osv-scanner` 2.5.1 on the lockfile | Exit 1. 64 records: `x/crypto` 30, `x/net` 16, `grpc` 10, `paho.mqtt.golang` 2, `x/mod` 2, `x/text` 2, `gorilla/websocket` 1, `go-smb2` 1. |
| `gitleaks` history, `--redact` | 9 `generic-api-key` hits. |
| `gitleaks --no-git docs/private`, `--redact` | 3 `generic-api-key` hits in current tracked writeups. |
| Go tests named above | Passed. |
| CodeQL database create, language Go | Succeeded at `/home/zero/go-tmp/ark-codeql-db`. |
| CodeQL `go-security-extended` 1.6.16 | Failed. CLI 2.27.0 rejected the pack’s data-extension JSON (`codeql resolve extensions-by-pack` exit 2). No SARIF file was produced. No CodeQL findings are claimed. |
| Community `p/golang` + `p/python` | Exit 0. 19 warnings, all from `p/golang`. Zero Python findings. Rules: `missing-ssl-minversion` (6), `use-of-rc4` (4), `use-of-sha1` (4), `use-of-md5` (3), `cookie-missing-httponly` (1), `cookie-missing-secure` (1). |
| Snyk, Trivy, Checkov, tfsec, TruffleHog, GitGuardian, Bandit, gosec, Burp, ZAP | Not run. |
| `p/c` | Not run. |

Go on the analysis host was 1.26.11. `go.mod` says `go 1.25.0`. `govulncheck` used `GOTOOLCHAIN=local`.
