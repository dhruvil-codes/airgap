# Architecture

airgap is one Cargo package with a binary entry point and library modules shared by the tests. The runtime is Rust; packaging and measurement scripts are separate maintainer tools.

```mermaid
flowchart LR
    client[AI coding client] -->|stdio JSON-RPC| server[airgap / rmcp]
    server --> local[Local scanners and configuration]
    server -->|Explicit snapshot and command| sandbox[Selected sandbox backend]
    server -->|Review data and system prompt| model[GMI MaaS]
    sandbox -->|Exit status and logs| server
    model -->|Validated JSON| server
    server -->|Tool result and optional receipt| client
```

## Request flow

`main.rs` loads configuration, creates the shared HTTP client and serves MCP over stdio. The tool router defines the 12 public tools and their generated input schemas. No provider call occurs during startup.

Local scanners return results directly. Cloud tools validate the input, take a bounded concurrency slot and call the appropriate provider. A sandbox job uploads an in-memory archive, executes inside `/workspace`, collects output and deletes its sandbox, on every backend. AgentBox templates are reused across runs with the same image and instance type and are not deleted. A tracked task keeps cleanup alive when the MCP caller cancels.

Runtime model and timeout settings are snapshotted for each request. Updating defaults does not change credentials or provider destinations and does not rewrite a running job's settings.

## Source map

| Path | Responsibility |
| --- | --- |
| `src/main.rs` | Stdio server lifecycle and shutdown signals |
| `src/config.rs` | Trusted environment discovery, precedence and validation |
| `src/gmi/agentbox/` | Archive creation, sandbox lifecycle, execution and teardown for every backend, and the GMI AgentBox calls |
| `src/backend/` | The other cloud providers, local containers and SSH |
| `src/gmi/maas.rs` | Inference requests and strict JSON decoding |
| `src/gmi/mod.rs` | Shared HTTP client and bounded response reading |
| `src/tools/` | Tool input types, routing and behavior |
| `src/receipt.rs` | Integrity hashes and receipt verification |
| `tests/` | Protocol, provider-mock and scanner regression tests |

## Trust boundaries

Commands are never passed to a local shell. Callers can supply explicit UTF-8 files or select a bounded directory or committed Git tree for sandbox execution and patch verification. The directory walker uses Git ignore rules without running repository commands. Git snapshots use fixed local `rev-parse`, `ls-tree` and `cat-file --batch` commands, never hooks or the submitted command. Binary files and symlinks are not uploaded. Cloud output and model prose remain untrusted data after parsing or redaction.

The repository audit executes a fixed inventory command. Model-generated text is never executed. Matching an audit quote to a source line establishes provenance, not exploitability. See [the security model](security-model.md) and [tool reference](reference.md).
