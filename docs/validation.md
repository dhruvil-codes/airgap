# Validation record

## 0.4.0 candidate, 2026-12-20

These checks used Linux x86-64 in an isolated build VM. The candidate used local mocks and synthetic fixtures, not live sandbox or model accounts. The results do not verify cloud isolation, editor integrations or other operating systems.

- Rust 1.100.0: formatting, locked check, all-target Clippy and documentation with warnings denied passed. The default suite passed 464 tests and the TUI suite passed 466. Each skipped four tests. The separate PR timeout regression passed, and the synthetic detector benchmark scored 20/20. Rust 1.89 passed the locked all-target check.
- The PowerShell packaging tests checked ZIP and tar.gz archives, exact members, versions, checksums and overwrite protection. The Linux x64 musl TUI archive passed its checksum and contained the executable and both licenses. Its binary reported `airgap 0.4.0`, passed all four `selftest` checks and completed `setup --yes` in an empty temporary home.
- The six-file npm tarball passed a cold install using local responses for the expected GitHub archive and checksum URLs, then ran from cache with downloads disabled. Both the packaged launcher and native executable completed MCP initialization, discovery, local redaction, configuration and diff checks over stdio. All 18 version files matched the tag check. The 12 Node tests and offline Action installer checks passed.
- Node 24 built 43 website pages plus the 404 page. The analytics test and all 38 agent checks passed. Chromium checked setup command copies for all four install methods, the Cursor command bundle, the docs and the mobile install guide. The website matched the running server's 12 tool names, input property names and required fields.
- The native Linux release build passed. The Rust source package contained 139 tracked inputs and Cargo's generated `Cargo.toml.orig`, with no website or npm files. Cargo warned that `pin-project-lite` 0.2.17 is yanked. The locked version was unchanged. Review that dependency before publication.

**Publication is on hold.** The review found issues with baseline test evidence, partial advisory lookups, mandatory BYOK with server-owned compute, cancellation of kept commands, replay previews and audit export. Fix and retest before tagging. The remaining five native targets, fresh public downloads and live provider behavior are unverified for this version.

## Historical Windows validation

Recorded on 2026-11-17 with Rust 1.99.1 on Windows x86_64 GNU. These results describe one development environment and one GMI account. They are not a platform certification or a provider-isolation guarantee.

## Automated checks

The setup/init upgrade passed 49 offline tests on Windows, including real stdio sessions in both launch modes, editor merge/idempotency checks, bounded diagnostic mocks, and a PowerShell installer fixture using the real executable. Formatting, locked checks, all-target Clippy with warnings denied, and the release build passed. The resulting Windows GNU executable was 6,173,696 bytes. Linux/macOS installer fixtures run in their native CI jobs; these Windows results do not establish their outcome.

A read-only `airgap doctor` check with the authorized account confirmed MaaS credentials, the configured model, and AgentBox eligibility in about 1.9 seconds. It found no editor registration in the diagnostic directory and returned a nonzero status accordingly. It created no sandbox or inference completion. This does not resolve the patch-verification denial described below.

The following measurements predate the setup/init upgrade:

- `cargo fmt --check`, `cargo check --locked`, and all-target Clippy with warnings denied passed.
- `cargo test --locked --all-targets` passed 31 tests: 14 provider-mock tests, two real stdio tests, and 15 scanner/configuration/receipt tests.
- `cargo build --release --locked` produced a stripped native Windows executable.
- Default tests use local mocks and a child process. They require no GMI keys and create no billable resources.

The [initial GitHub CI run](https://github.com/dhruvil-codes/airgap/actions/runs/44098293818) passed on commit `74fd005`: native tests and release builds on Linux, macOS and Windows, Rust 1.89 all-target checks, static Linux musl compilation, and formatting/lint/docs/packaging checks. These are offline checks, not additional live provider tests. Consult [GitHub Actions](https://github.com/dhruvil-codes/airgap/actions) for the current commit's results.

## Release measurements

The PowerShell probe launched 10 fresh release processes and measured 100 warmed `tools/list` requests without cloud calls.

- Executable size: 6,033,408 bytes.
- Median working set after protocol requests: 6,932,480 bytes.
- Median startup through the initialize response: 27.22 ms; first launch: 73.64 ms.
- Median warmed `tools/list` roundtrip: 1.06 ms, including PowerShell/.NET I/O and host JSON parsing.

These are idle protocol measurements, not peak memory under uploaded snapshots or concurrent jobs. The size and idle-memory targets were met in this run. The original startup and sub-millisecond roundtrip targets were not met. Do not interpret the host-side probe as isolated server processing time.

Reproduce the probe after a release build:

```powershell
./scripts/measure.ps1
```

On a memory-constrained Windows machine, use `CARGO_PROFILE_DEV_DEBUG=0` and `-j 1` for development tests. Building a Linux static artifact additionally requires the musl target and linker described in [the reference](reference.md).

## Live GMI checks

A maintainer-authorized smoke test used dedicated compute and inference keys with synthetic data. Credentials were not copied into the project or stored in evidence. All inference calls used `deepseek-ai/DeepSeek-V4.1-Flash`.

Sandbox execution passed on `docker.io/library/alpine:3.20`: a fixture uploaded, ran remotely, returned exit 0, and had its synthetic API key redacted from stdout. Deletion succeeded.

Injection classification passed for both benign build instructions and a hidden instruction override. Testing exposed an overly broad use of the findings array. The prompt now requires an empty array for clean content; fail-closed consistency checks remain enforced and covered by a regression test.

The initial repository audit misclassified ordinary hardening advice as a vulnerability. The prompt now requires a source-supported security impact and reachable untrusted entry point leading to a dangerous sink or violated boundary. One recheck failed closed on a model schema mismatch. The final retry completed six calls and returned zero vulnerabilities and 29 rejected hypotheses for the harmless fixture, with provider-reported token usage and a receipt. This small sample does not establish general audit accuracy.

**Patch verification, 2026-12-04.** AgentBox returned HTTP 403 for the direct verification request on the tested account. The published v0.3.2 release reports this failure without retrying.

**Main after [#32](https://github.com/dhruvil-codes/airgap/pull/32).** The sandbox runner retries eligible execution failures, including a 403 with explanatory text. Two subsequent end-to-end benchmark runs completed in about 12.5 seconds each. This result applies to the tested build and account, not every provider.

The final resource check found zero active sandboxes and no remaining `airgap-*` templates. Existing unrelated resources were left untouched. A scan found no supplied API key values in source, documentation, scripts or evidence.

Raw development probes and logs stay in the ignored `.artifacts/` directory and are not distributed. None of these checks proves provider isolation or a specific CVE mitigation. Client-specific Cursor and Claude integration remains untested live.
