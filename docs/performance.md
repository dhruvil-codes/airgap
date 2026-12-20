# Where the v0.4 development build spends time

The same 2,300 warm stdio calls took **148.67 s before and 4.90 s after**. That is 30.4× for this particular mix, not a prediction for users. One workload, a single-line export with 3,001 URLs, accounted for 79% of the original time. Remove that case from both runs and the ratio falls to **8.2×** (31.94 s to 3.89 s). These results do not measure live VM provisioning or guest execution.

## Findings ranked by time saved on affected calls

The order reflects these fixtures, not production frequency. Times are warm medians. The two largest wins require unusually dense inputs.

| Path | Before → after | Cause and change | Cost and risk |
|---|---:|---|---|
| `audit_diff` at the 8 MiB files limit | 6,195 → 916 ms | `src/tools/static_scan.rs`, `Scanner::scan_lines` restarted its search over all network lines for each matching environment line. Advance one cursor through the ordered indices. | Small change. Keep the five-line window inclusive in both directions, including across gaps in source line numbers. Still redact excerpts and count all omitted findings. |
| `redact_secrets`, single-line JSON | 1,167 → 10 ms | `src/tools/secrets.rs`, `url_password_spans` and `enclosing_quote` repeatedly scanned the prefix for escaped quotes. Carry quote state between matches, resetting at newlines. | Small state change, high consequence if wrong. Test escaped quotes, line boundaries and credential delimiters. No result cache. |
| `verify_pr`, 12 manifests | 271 → 97 ms | `src/tools/pr/mod.rs`, `audit_pr_manifests` waited for each SHA-pinned download and then each OSV audit. Overlap independent requests in each phase. | Moderate complexity. Four download slots, then four OSV slots shared by batch and detail requests. The classifier can run alongside downloads. Preserve file order, checks and the 20 s deadline. |
| `audit_supply`, online | 199 → 53 ms registry; 206 → 60 ms OSV | `src/tools/supply/reputation.rs`, `npm_reputation` and `src/tools/supply.rs`, `osv_lookup_with_slots` awaited independent GETs serially. Buffer four futures in input order. | More simultaneous sockets and response bytes. No extra requests on successful controls. Up to three later requests can already be in flight when one fails. |
| `audit_supply`, 1,200 packages | 51–110 → 1.3–2.6 ms | `src/tools/supply.rs`, `catalog`, `typosquat`, `one_edit_apart` repeatedly normalized the same catalog and allocated edit comparisons. Normalize immutable names once, reject impossible lengths and compare character slices. | Small resident catalog per ecosystem. No caller data retained. Exact names outrank near matches, and catalog order still breaks ties. |

The kept workspace fix is about correctness. `src/gmi/agentbox/kept.rs` previously notified a caller before releasing the busy guard in `reuse_snapshot` and `exec_raw_kept`. A sequential request could see a busy workspace. The guard now drops after execution and safety processing, before notification. A deterministic wakeup test failed on the old code. All 100 consecutive reuses completed after the fix. The isolated warm median changed from 13.104 to 13.261 ms, not a speedup.

### Security and resource bounds

* The registry still filters names and specs, uses the first 30 eligible dependencies and parses one registry document at a time. Four bodies can contain up to 16 MiB of payload in total, excluding allocations, transport buffers and parsed JSON. A missing or oversized document still produces a note. The first failing package in sorted order still determines the error. Reputation must finish before an optional OSV phase starts.
* OSV still queries up to 200 exact pins per manifest, deduplicates detail IDs and starts at most 50 details within the 30 s start window. Detail responses retain their individual limits. No detached lookup tasks, global response caches or cross-owner workspace reuse. Concurrency limits are per audit, not process-wide rate limits.
* PR downloads still check path segments, head SHA, removal status, HTTP status, UTF-8 and the 2 MiB cap. Four buffered downloads can hold 8 MiB of payload. The existing 20-manifest cap, lockfile exceptions and blocking findings still apply. A timed-out OSV lookup remains a warning with `osv_scanned=false`. If a later manifest completed before the deadline, its findings must not disappear. In the 20 s regression case the serial build tried to provision the mock VM. The new build reported the first timeout and blocked on the second manifest's malicious advisory.
* The same test inputs, audit logging, synthetic honeytoken checks, policy gates and response screening remained enabled. The timings measure finished calls, not Task acceptance. HTTP credentials and live guest workloads were not used.

## Stdio results

Linux x86-64, two-vCPU medium AgentBox, Rust 1.100.0, locked release profile with `tui`, opt-level 3, fat LTO, one codegen unit, stripped, panic abort. The primary comparison rebuilt the original ca3c68a and final fb10059 production sources on the same second VM. The later a86330c change adds only an optional snapshot workload. The first VM independently measured a 29.0× warm ratio after the URL and catalog changes.

Five fresh processes per case, each with its own temporary home, one first request after initialization and 20 repetitions. Nearest-rank p50/p95/p99 in ms, not averages of percentiles. With only five cold observations p95 and p99 are the same maximum. The timer ends at the last response byte before client JSON parsing. Each process checks warm results against its first response. All 115 process pairs matched on request length and digest of `structuredContent` or the discovery tool list. Human-readable duration fields can change response length.

* Spawn through initialize p50/p95/p99: 6.358/7.226/7.581 → 6.237/6.889/7.062 ms. The repository PowerShell script, including client JSON parsing, measured median initialize 6.90 → 6.78 ms and warm list 7.51 → 6.43 ms. Its tool-count check now expects 12 instead of seven.
* Spawn plus first call across the 115 processes: 8.879 → 1.618 s total (5.49×), p50/p95/p99 16.382/130.773/1183.205 → 10.513/31.237/39.595 ms. Summing initialize, first and warm intervals gives 157.55 → 6.52 s (24.2×). These are summed server round trips, not the Python driver's runtime.
* Server process CPU, user plus system including startup and shutdown, fell from 157.20 to 6.34 s. Max sampled Linux `VmHWM` rose from 18,020 to 18,416 KiB. No allocator profiler was used. The integer audit timer, before the log append and final response formatting, had large-case medians of 1,160 → 4 ms for JSON and 71/109/50 → 0/0/2 ms for npm/Python/Cargo. Zero here means below one millisecond.
* S/M/L use 12/150/1,200 generated packages, plus one typo for npm, or 16/400/3,000 records or code lines. `json` and `lines` contain the same records and one synthetic credential. `diff` and `issue` use benign generated code. Online lookups are off in this matrix.

Each pair below is original → final. CPU is amortized ms per call including process overhead. RSS is max KiB. Bytes are request and first response from one final process, excluding initialization.

| Case | First p50/max | Warm p50/p95/p99 | CPU | RSS | Bytes out/in |
|---|---:|---:|---:|---:|---:|
| discovery | 0.832/1.050 → 0.875/1.082 | 0.608/0.856/0.945 → 0.607/0.824/1.020 | 0.799 → 0.810 | 10668 → 10960 | 59/94690 |
| config | 0.247/0.272 → 0.287/0.331 | 0.093/0.188/0.221 → 0.095/0.187/0.216 | 0.464 → 0.458 | 10284 → 10396 | 102/1029 |
| npm-s | 4.843/5.254 → 4.077/4.848 | 1.064/1.339/1.553 → 0.234/0.391/0.771 | 1.582 → 0.789 | 13380 → 12688 | 662/2040 |
| python-s | 2.156/2.263 → 0.980/1.038 | 1.398/1.539/1.728 → 0.200/0.354/0.462 | 1.743 → 0.594 | 11764 → 11740 | 474/1850 |
| cargo-s | 1.413/1.464 → 0.926/1.007 | 0.783/0.963/1.250 → 0.224/0.372/0.453 | 1.131 → 0.600 | 11684 → 11764 | 393/1912 |
| json-s | 3.855/3.964 → 3.997/4.048 | 0.262/0.441/0.837 → 0.208/0.375/0.809 | 0.787 → 0.760 | 12800 → 12892 | 1814/3629 |
| lines-s | 3.956/3.969 → 3.754/4.247 | 0.209/0.420/0.819 → 0.225/0.476/0.899 | 0.772 → 0.777 | 12412 → 13072 | 1846/3725 |
| diff-s | 21.912/21.998 → 21.986/24.922 | 0.197/0.387/1.641 → 0.194/0.382/1.591 | 1.648 → 1.659 | 15640 → 15796 | 826/885 |
| issue-s | 7.179/7.305 → 7.283/7.462 | 0.171/0.474/0.844 → 0.165/0.351/0.937 | 0.894 → 0.895 | 12800 → 12908 | 821/456 |
| npm-m | 13.043/13.205 → 3.980/4.131 | 9.339/9.983/10.863 → 0.426/0.628/0.862 | 9.871 → 0.922 | 13408 → 13408 | 6232/2040 |
| python-m | 14.476/14.522 → 1.091/1.151 | 14.084/16.829/26.719 → 0.442/0.576/0.647 | 14.972 → 0.802 | 11944 → 11692 | 4388/1850 |
| cargo-m | 7.318/7.364 → 1.227/1.441 | 6.653/6.871/7.017 → 0.590/0.769/0.823 | 7.038 → 0.951 | 11900 → 12020 | 3203/1912 |
| json-m | 25.721/26.279 → 4.944/5.192 | 21.564/22.257/22.681 → 1.383/1.763/2.074 | 21.972 → 1.770 | 13372 → 13508 | 42650/85301 |
| lines-m | 5.357/5.484 → 5.314/5.871 | 1.437/2.073/2.570 → 1.485/2.126/2.375 | 1.871 → 1.865 | 13432 → 13508 | 43450/87701 |
| diff-m | 23.263/23.783 → 23.076/23.384 | 1.698/2.144/3.084 → 1.667/2.160/3.175 | 3.059 → 3.021 | 15488 → 15652 | 18706/887 |
| issue-m | 7.398/7.646 → 7.475/7.527 | 0.437/0.635/1.045 → 0.407/0.662/1.070 | 1.119 → 1.097 | 13304 → 13656 | 18701/456 |
| npm-l | 75.927/76.953 → 4.957/5.457 | 71.926/73.748/74.196 → 1.417/1.775/2.074 | 72.624 → 1.934 | 14248 → 13620 | 49482/2040 |
| python-l | 121.581/123.900 → 2.187/2.316 | 110.042/112.710/113.131 → 1.347/1.600/1.733 | 111.162 → 1.704 | 12368 → 12404 | 35038/1850 |
| cargo-l | 52.746/52.840 → 3.829/3.859 | 51.249/52.279/52.897 → 2.637/2.963/3.377 | 51.730 → 3.050 | 14048 → 14012 | 25453/1912 |
| json-l | 1175.868/1177.733 → 16.861/17.775 | 1167.146/1170.964/1172.563 → 10.000/11.189/12.542 | 1166.046 → 9.851 | 17784 → 18120 | 326850/653701 |
| lines-l | 17.252/18.681 → 17.185/17.912 | 10.769/11.965/12.296 → 10.582/12.236/13.193 | 10.689 → 10.640 | 18020 → 18416 | 332850/671701 |
| diff-l | 32.671/33.131 → 32.706/33.032 | 10.270/12.982/13.411 → 10.680/13.323/13.953 | 12.303 → 12.539 | 17368 → 17488 | 144906/889 |
| issue-l | 9.645/10.055 → 9.718/9.904 | 2.227/2.766/2.958 → 2.186/2.680/2.895 | 2.871 → 2.861 | 14888 → 15048 | 144901/456 |

Controls did not all improve. Large benign diff p50 rose 4%, and small and medium multiline redaction rose 8% and 3%. Large multiline p50 fell 2% here but rose 5% in the first VM. These are separate sequential runs, not statistically isolated effects. Do not rely on a general multiline or benign diff speedup.

### Dense scan stress test

Separate from the 23 cases. The control is fe2d753 immediately before the cursor change. The input alternates two inert fixture comments that match the two patterns. Both binaries returned the same digests, 200 high findings in order and the same exact omitted counts. The test also checks both window edges at distances five and six.

| Input | First p50/max ms | Warm p50/p95/p99 ms | CPU ms/call | Max KiB |
|---|---:|---:|---:|---:|
| 24,000 pairs, 5 processes × 20 warm | 539/543 → 251/252 | 507/556/558 → 262/266/267 | 528 → 242 | 50,940 → 51,036 |
| 8 MiB including path, 2 processes × 3 warm | 6122/6140 → 982/986 | 6195/6334/6334 → 916/1134/1134 | 6168 → 1013 | 167,616 → 167,304 |

The larger input cost 2.79× as much per request byte before, 0.92× after. Only six warm observations at the limit, so both tail values are the maximum. The remaining cost includes scanning, constructing and redacting findings before sorting and truncation. Bounding that intermediate set would have to preserve stable tie order, duplicate handling, omission counts and redaction.

## Loopback results

`examples/bench_stages.rs` calls the production APIs against an in-process Axum server. It sleeps 5 ms per request, returns immediate simulated execution completion and does no guest work. This includes the real client, archive preparation and response handling, but excludes stdio, real TLS, remote queueing, model inference, checkout, installation and guest tests. Each row has one initial observation and 100 warm ones. Bytes are HTTP bodies, excluding headers. Peak means overlapping requests seen by the server.

| Same-VM comparison | First ms | Warm p50/p95/p99 ms | Requests | Sent/received bytes | Peak |
|---|---:|---:|---:|---:|---:|
| VM1 fresh command | 63.448 → 65.151 | 44.963/45.314/45.479 → 45.242/45.815/45.963 | 7 | 1790/217 | 1 |
| VM1 kept command | 39.016 → 38.900 | 13.104/13.294/13.353 → 13.216/13.447/13.585 | 2 | 554/75 | 1 |
| VM1 registry | 198.431 → 54.105 | 199.059/200.669/200.986 → 53.080/54.047/54.558 | 30 | 0/1950 | 1 → 4 |
| VM1 advisories | 207.373 → 60.080 | 206.368/207.715/208.046 → 60.141/61.147/62.792 | 31 | 2073/2673 | 1 → 4 |
| VM2 PR | 297.521 → 124.397 | 271.442/273.260/274.586 → 97.208/98.219/98.676 | 44 | 4235/2740 | 2 → 5 |

VM1 compares original production code with 3c0dc57. VM2 isolates 3c0dc57 → fe2d753. Request counts and bytes are warm medians and matched for every paired warm PR run. The initial fresh run includes template setup. Initial kept creates a workspace, then warm calls send only a command. Explicit close took 6.4 ms in the final run, one DELETE. This driver awaits one-shot deletion. Normal successful MCP calls can already use tracked background cleanup.

The final VM2 replay measured warm medians of 44.523, 12.917, 51.939, 58.327 and 96.843 ms respectively. The entire driver including the mock server used 1.924 CPU seconds and 14,888 KiB peak RSS. On VM1 the original and post-metadata drivers used 4.476 → 3.047 CPU seconds, 14,352 → 14,884 KiB. On VM2 the isolated PR change took 2.803 → 1.998 CPU seconds, 14,924 → 14,936 KiB for the whole driver.

### Workspace size

The optional `snapshots` mode times fresh `sandbox::run` from a prepared inline request, then measures `pack_files` independently on the same files. Do not add these columns. Generated JS is compressible, not representative of binary assets. The first size pays template setup, the others use the same client and template. Seven warm HTTP requests each. Whole driver CPU 8.87 s, peak RSS 46,860 KiB, including the second packing pass.

| Files and bytes including paths | First run ms | Warm run p50/p95/p99 ms | Pack p50/p95/p99 ms | Archive bytes | HTTP sent/received |
|---|---:|---:|---:|---:|---:|
| 8, 32 KiB | 64.510 | 44.759/45.372/45.694 | 0.200/0.246/0.268 | 4,698 | 5831/217 |
| 256, 1 MiB | 51.144 | 49.298/49.744/50.043 | 4.304/4.424/4.585 | 141,535 | 142668/217 |
| 2,000, 8 MiB | 89.974 | 81.106/83.073/83.262 | 32.541/33.607/34.570 | 1,062,979 | 1064112/217 |

## What still limits end-to-end performance

* Startup and routing: stdio or HTTP initializes the shared client, tool schemas and owner scope. `src/tools/mod.rs::call_tool` routes eligible Tasks or direct work. `screen`, `audited` and `respond` perform safety checks, audit logging, JSON conversion and summary formatting. CPU-bound parsing and serialization can occupy a runtime worker. These single-client tests do not measure contention or justify dropping a check. `config_check` reads settings. `configure` mutates scoped settings and was not timed.
* Workspace and isolation: `src/tools/sandbox.rs::run_with` resolves inline, directory or git-ref snapshots, applies source limits, prepares commands and optional setup, and dispatches through the configured backend. Directory discovery and batched Git object reads in `snapshot.rs` were inspected, not timed. `src/gmi/agentbox` handles template reuse, owner permits, provisioning, readiness, upload, optional network lock, execution, polling and cleanup. `sandbox_read` checks the kept lease and screens decoded data. `sandbox_close` cleans up that workspace. No new cross-request cache. At the size limit even removing the entire packing cost would give roughly 1.7× on the loopback run. A real upload also pays bandwidth and latency.
* Remote execution: seven sequential 5 ms responses set a 35 ms floor for the small fresh run. Two set a 10 ms floor for explicit reuse. That leaves at most about 1.3× from local changes on these workloads. GMI already polls immediately and adapts delays. Shorter delays raise request volume. Template sharing does not authorize sharing guest state. Other backends and live polling distributions were not benchmarked.
* `verify_patch` gates the diff before applying it and running tests. `verify_pr_with_api_base` already overlaps metadata with the first file page and classification with manifest checks. It still checks added lines, enforces gates and prepares the guest. The 12-file fixture includes one exact pin and one advisory per manifest. Four concurrent requests need at least eight waves for 30 registry GETs and nine for a batch plus 30 details. Raising the limit trades time for memory and rate-limit risk.
* `scan_injection` has a local path and an optional redacted model call. `audit_repo` uses dependent model stages. No paid model, real provider, authenticated repository, Docker daemon or native Windows/macOS run was used for these measurements. The overall bound for a workflow spending fraction `f` in a stage sped up `s` times is `1 / (1 - f + f/s)`. Even eliminating a stage that takes 10% of a guest-heavy job only yields 1.11×.

## Reproduce

Use an isolated Linux environment with Python 3, a Rust toolchain and the pinned OpenTUI libraries. Run from the repository root. Save the original binary separately and use the same final drivers for both binaries. To rebuild an older provider control, use the same example source in that isolated checkout.

```sh
export OPENTUI_LIB_DIR="$(python3 scripts/fetch-opentui.py)"
cargo build --locked --release --features tui
cargo build --locked --release --features tui --example bench_stages
python3 scripts/bench-mcp.py target/release/airgap > samples.jsonl
python3 scripts/bench-mcp.py samples.jsonl --summary
python3 scripts/bench-mcp.py target/release/airgap --cases dense > dense.jsonl
python3 scripts/bench-mcp.py target/release/airgap --cases dense-limit --processes 2 --warm 3 > limit.jsonl
export AIRGAP_HONEYTOKENS_FILE=tests/fixtures/security-benchmarks.tokens
target/release/examples/bench_stages 100 > stages.txt
target/release/examples/bench_stages 100 snapshots > snapshots.txt
pwsh -NoProfile -File scripts/measure.ps1 -BinaryPath target/release/airgap -OutputPath target/metrics.json
```

Stage rows are case, iteration, ms, requests, sent bytes, received bytes, peak concurrency. Snapshot rows are label, file count, iteration, full ms, pack ms, packed bytes, requests, sent and received bytes. Exclude iteration zero from warm quantiles. `scripts/bench-mcp.py` records raw timings, structured digests, audit durations, bytes and process resource measurements. For stage CPU and memory, invoke each binary in its own parent process and read Linux `getrusage(RUSAGE_CHILDREN)` after exit.

Validation on a86330c: 466 tests passed, zero failures, four ignored by the normal all-targets run. The real-duration loopback deadline case and [security benchmark](benchmarks.md) were run explicitly and passed (20/20 fixtures). The public npm and paid cloud tests stayed off. Strict Clippy, rustdoc with warnings denied and Rust 1.89 all-target checks passed with and without `tui`. Formatting, 17 default CLI/protocol tests and 12 Node tests passed.
