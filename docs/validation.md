# Validation record

## Opt-in backend smoke check

The default suite previews a disposable synthetic directory without starting a sandbox. To run the upload check against one configured backend, explicitly select it and opt in. For example, on a machine with a running Docker engine:

```sh
AIRGAP_SANDBOX_BACKEND=docker AIRGAP_LIVE_SMOKE=1 cargo test --locked --test test_live_backend live_backend_upload -- --ignored --exact
```

Use process environment variables for provider credentials. Cloud runs may cost money. The test uses the backend's default image selection and requires `sh`, `cat`, `od` and `tr`. It compares the preview digest with the CLI report and checks the text marker, binary bytes and absence of the dummy `.env` in the sandbox. It does not verify provider isolation or network controls.

## 0.4.0 candidate, 2026-12-20

At `9497858`, the Linux x86-64 default suite passed 480 tests with four ignored. Formatting and strict all-target Clippy passed. Regression tests covered Vercel API URL validation, command cancellation under a proxy path and repeated setup when the workspace is the home directory. The merged website built 43 pages plus the 404 page and passed all 38 agent checks. Chromium displayed the updated Docker and Kata FAQ at 390 and 1280 pixels.

The [first candidate workflow](https://github.com/dhruvil-codes/airgap/actions/runs/50637313276) built all six targets and verified their checksums at `008031a`. That run did not execute the archives. It predates the Vercel and setup fixes. Use the [release workflow for the actual tag](https://github.com/dhruvil-codes/airgap/actions/workflows/release.yml) for native smoke results.

### Earlier Linux checks at `6dc41b4`

Provider tests used mocks and synthetic fixtures. Running the build in a VM does not verify the candidate's cloud backends or their isolation.

- Rust 1.100.0 passed formatting, locked check, all-target Clippy and rustdoc with warnings denied. Rust 1.89.0 passed the locked all-target check. The default native Linux release build reported `airgap 0.4.0` and passed the same stdio checks as the packaged binary.
- The default suite passed 477 tests and the OpenTUI suite passed 479. Each ran 23 test binaries with zero failures and four ignored tests. Two of those passed separately: the 20-second PR advisory timeout regression and the synthetic detector benchmark (20/20 cases). The live npm reputation lookup and cloud isolation benchmark did not run.
- Regression checks covered failing baseline evidence, partial OSV results, mandatory BYOK, cancellation of kept commands, replay previews and audit export. Result cards distinguish Docker and SSH direct mode from AgentBox and report when a blocked PR never started a sandbox. The SSH test used a simulated transport.
- The Linux x64 musl OpenTUI archive passed its checksum and contained only the executable and both licenses. The extracted binary reported `airgap 0.4.0`, passed all four `selftest` checks and completed `setup --yes` in an empty home without keys. Terminal navigation, resizing from 100x28 to 48x14 and launching `selftest` from the menu passed.
- All 18 version files matched v0.4.0. The 12 Node tests and 19 Action installer checks passed. PowerShell checked ZIP and tar.gz fixtures for exact members, binary integrity, checksums, version matching and overwrite protection.
- The six-file npm tarball installed offline. On first use the launcher fetched the Linux archive and checksum from local responses for the expected GitHub URLs, then ran from cache with downloads disabled. Both the launcher and extracted binary passed stdio initialization, discovery of 12 tools, redaction, configuration and diff checks. The Action installed the same archive and found the required `verify-pr` options.
- The Cargo package matched 140 tracked inputs plus Cargo's generated `Cargo.toml.orig`, with no website or npm files. Updating `pin-project-lite` to 0.2.19 removed the yanked dependency warning.

**Earlier website checks.** On the preparation candidate `b1e5655`, Node 24 built 43 pages plus the 404 page. The analytics test and all 38 agent checks passed. Chromium checked setup command copies for four install methods, the Cursor command bundle, the docs and the mobile install guide. The website matched that server's tool names, input property names and required fields. These checks did not run again on `6dc41b4`.

**Release gates.** Check CI and all six native [release jobs](releasing.md) before publishing. These checks do not establish live provider or editor behavior, or compatibility with older receipt verifiers. After publishing the GitHub assets, verify a clean launcher install against the public downloads before publishing to npm.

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
