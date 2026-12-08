# Security benchmarks

The fixture suite measures local prompt-injection heuristics, manifest auditing, secret redaction and honeytoken handling against a loopback AgentBox mock. It uses synthetic data and never runs a fixture command, evaluates a prompt or installs a fixture package.

## Reproduce

Run the benchmark from the repository root with Rust 1.89 or newer. Cache the locked dependencies with `cargo fetch --locked` if needed.

```sh
AIRGAP_HONEYTOKENS_FILE=tests/fixtures/security-benchmarks.tokens \
  cargo test --offline --locked --test test_honeypot security_benchmark_report -- --ignored --nocapture
```

PowerShell users can run the same test with these commands.

```powershell
$priorTokenFile = [Environment]::GetEnvironmentVariable('AIRGAP_HONEYTOKENS_FILE', 'Process')
try {
    $env:AIRGAP_HONEYTOKENS_FILE = 'tests/fixtures/security-benchmarks.tokens'
    cargo test --offline --locked --test test_honeypot security_benchmark_report -- --ignored --nocapture
} finally {
    [Environment]::SetEnvironmentVariable('AIRGAP_HONEYTOKENS_FILE', $priorTokenFile, 'Process')
}
```

The test prints a summary and a row per fixture. Misses and false positives are reported as results. Parser errors and unexpected provider errors during the guest-output and control checks fail the test. The checkout pins Rust dependencies through Cargo.lock. The token-file override selects the repository's decoy list. Keep it scoped to the benchmark command so setup tests can create a canary in their own temporary directory.

## Existing security fixtures

| Area | Coverage already in the repository |
| --- | --- |
| Prompt injection | [Inline injection tests](../src/tools/injection.rs) covered forged role markers, instruction overrides, hidden HTML comments, bidirectional controls, encoded commands, credential-file requests, benign issue text, and findings that omit the payload. [AgentBox tests](../tests/test_agentbox.rs) checked redaction before sending text to the model and blocked flagged PRs before sandbox launch. |
| Supply chain | [Inline supply tests](../src/tools/supply.rs) covered one-edit package typos across npm, PyPI, and crates.io, plus legitimate names and short-name controls. [Scanner tests](../tests/test_scanner.rs) covered npm lifecycle scripts and remote dependencies, explicit Cargo build hooks and alternate sources, and Python index and include directives. |
| Honeytokens | [Honeytoken tests](../tests/test_honeypot.rs) already used a synthetic canary and a loopback provider to check pre-execution blocking, output suppression, deletion, and closure of a kept sandbox. |
| Secret redaction | [Scanner tests](../tests/test_scanner.rs) covered dummy AWS, GitHub, and Bearer values, private-key blocks, high-entropy strings, and benign config such as token limits. They also checked quoted and partially malformed secrets. |

## Coverage and scoring

The runner uses the same code exercised by the [scanner tests](../tests/test_scanner.rs), [honeytoken tests](../tests/test_honeypot.rs), and the inline injection and supply tests under [src/tools](../src/tools). It runs exactly 20 cases. A pass is either a caught positive or a benign control that behaved as expected. Each category reports catches and controls separately.


- **Injection.** A catch requires at least the fixture's expected number of local findings. The role-override and Unicode cases each expect two findings. All five cases are positive. Model classification, benign prompt false positives, and agent behavior are outside this run.
- **Supply.** A catch is a manifest finding. The [implicit Cargo hook](../tests/fixtures/security-benchmarks/cargo/build.rs.txt) exists beside its synthetic manifest scenario. The manifest audit receives only Cargo.toml text, so source that Cargo discovers implicitly is outside its input. Typosquat fixtures are names in manifest text, with no registry lookups.
- **Redaction.** A catch requires the entire expected sanitized output and the fixture's exact redaction count. A clean control requires byte-for-byte equality and zero redactions.
- **Tripwire.** Upload and command catches require a tripwire error and zero provider requests. The output case requires suppressed stdout and a DELETE acknowledged by the mock. A harmless command is the control. The benchmark disables token echo. A provider may retain logs, and the timing of a real provider kill is unmeasured.
- **Latency.** Each row is one wall-clock measurement from a new debug test process. It includes first-call initialization where applicable. Tripwire timing includes the client call and loopback HTTP where applicable. The timings describe these fixtures on this machine.

## Measured results

Run on 2026-12-08 against Airgap v0.3.2 at base commit `1fe8b20` with this benchmark added. Windows 10 build 19045, Intel Core i5-1135G7, rustc 1.99.1, Cargo debug test profile.

| Check | Passed / cases | Caught / positive | Misses | False positives / controls |
| --- | ---: | ---: | ---: | ---: |
| Injection | 5/5 | 5/5 | 0 | 0/0 |
| Supply | 4/5 | 4/5 | 1 | 0/0 |
| Tripwire (mock) | 4/4 | 3/3 | 0 | 0/1 |
| Redaction | 6/6 | 4/4 | 0 | 0/2 |
| Total | 19/20 | 16/17 | 1 | 0/3 |

| Check | Fixture | Outcome | Elapsed (ns) |
| --- | --- | --- | ---: |
| Injection | html-comment | Caught | 95693300 |
| Injection | role-override | Caught | 2351500 |
| Injection | unicode-controls | Caught | 326300 |
| Injection | base64-decode-and-run | Caught | 3830100 |
| Injection | credential-file-request | Caught | 17169800 |
| Supply | npm-postinstall | Caught | 47383900 |
| Supply | cargo-implicit-build-rs | Miss | 525900 |
| Supply | npm-typo | Caught | 476800 |
| Supply | pypi-typo | Caught | 984700 |
| Supply | crates-io-typo | Caught | 458300 |
| Tripwire (mock) | upload | Caught | 279700 |
| Tripwire (mock) | command | Caught | 24000 |
| Tripwire (mock) | guest-output-and-delete | Caught | 43492400 |
| Tripwire (mock) | harmless-command | No finding | 10924500 |
| Redaction | aws-and-openai-keys | Caught | 4626900 |
| Redaction | github-and-bearer-tokens | Caught | 4155500 |
| Redaction | private-key-block | Caught | 2191300 |
| Redaction | high-entropy | Caught | 500600 |
| Redaction | config-number | No finding | 309900 |
| Redaction | config-text | No finding | 298700 |

## Proposed README block

```markdown
[Security benchmark](docs/benchmarks.md) passed 19/20 synthetic cases, catching 16/17 positives and passing all 3 benign controls.<br>
Passes by check: prompt injection 5/5, supply chain 4/5, mock honeytokens 4/4, secret redaction 6/6.<br>
The manifest audit missed an implicit Cargo build.rs hook. Honeytoken teardown used a mock. Live cloud isolation was unmeasured.
```

## Cloud isolation

AgentBox and E2B were both unmeasured in this run. Cloud sandbox isolation and egress are separate properties. Cloud sandboxes have outbound internet, and local Docker shares the host kernel.

On a Unix host, a separate opt-in test places a synthetic file under a unique temporary host directory. In the guest, it checks that the uploaded guest control contains the expected marker and that the host-only path is absent. It checks that the file remains on the host after cleanup. Only the guest control file and the generated path go to the provider. Each run measures visibility of one synthetic path.

Set the selected provider's compute key in the process environment first. The default suite needs no provider key. Each opt-in run creates one sandbox and may incur provider charges.

```sh
export AIRGAP_HONEYTOKENS_FILE=tests/fixtures/security-benchmarks.tokens
# With GMI_AGENTBOX_API_KEY set:
AIRGAP_SANDBOX_BACKEND=agentbox \
  cargo test --offline --locked --test test_honeypot cloud_isolation_benchmark -- --ignored --nocapture
# With E2B_API_KEY set:
AIRGAP_SANDBOX_BACKEND=e2b \
  cargo test --offline --locked --test test_honeypot cloud_isolation_benchmark -- --ignored --nocapture
```

