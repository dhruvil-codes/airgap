# Security model

## Intended boundary

airgap separates caller-submitted command execution from the machine hosting the MCP server. Commands and snapshots go to the sandbox backend you choose: a cloud provider, a container on your computer, or your own server over SSH. Isolation depends on that choice. Docker and Podman containers normally share your computer's kernel, and SSH direct mode has no isolation at all. See [sandbox backends](reference.md#sandbox-backends). Apart from SSH direct mode, which you must point at a machine yourself, no submitted command runs outside a sandbox. Sandbox execution and patch verification read local source only when a local stdio caller selects `dir` or `git_ref`. Remote HTTP tenants cannot use these sources; they must supply explicit files.

Sandboxes have outbound internet unless you set a `network` policy, and some backends cannot restrict it. This project does not implement an offline environment, certify microVM isolation, prove a CVE mitigation, or enforce the AI client's other tool permissions.

## What leaves the machine

| Operation | Data sent to the provider |
| --- | --- |
| Sandbox execution | Explicit files, or source selected by `dir`/`git_ref`, plus the image and command |
| Patch verification | Base snapshot selected by explicit files, `dir` or `git_ref`, plus the diff and test command |
| PR verification (`airgap_verify_pr`) | Redacted PR title/body to GMI MaaS when a MaaS key is set; shallow-clone/test script to the selected backend (`GITHUB_TOKEN` stays host-only) |
| Injection scan | Submitted text and optional source label |
| Repository audit | Heuristically redacted source, fixed inventory output and prior review data |
| Local secret and supply scanners | Nothing |

Sandbox and verification snapshots are uploaded unchanged. Do not submit secrets unless you intend the cloud environment to receive them. `dir` and `git_ref` authorize local source discovery and upload, not arbitrary host reads. Both tools return the exact paths and file count after packing. Key headers stay in the provider client; host credentials are not forwarded as sandbox environment variables.

## Host-side controls

The explicit `setup`/`init` commands write local editor configuration and routing instructions, separate from MCP mode. Discovered keys are stored only in user-level editor config files, never workspace files. See [setup credential handling](setup.md#credentials). Symlinked config files and immediate parent directories are refused rather than redirecting credential writes.

- Snapshot paths must be relative, with no traversal, Windows drive prefixes, control characters or `.git` metadata. Files are regular UTF-8 entries with mode 0644.
- A `dir` is relative to the server working directory. The walker honors `.gitignore`, `.git/info/exclude` and standard global excludes. It does not follow symlinks or junctions, and rejects them in the selected path. No ignore negation can include a mandatory sensitive exclusion.
- A `git_ref` must resolve to one committed tree through `git rev-parse --verify`. `git cat-file --batch` reads raw blobs from that tree, not dirty or untracked files. Git attributes cannot omit or rewrite committed files. A non-repository, missing or ambiguous revision fails before upload. Any symlink or submodule in the tree fails the snapshot.
- Discovered snapshots exclude `.git`, `.airgap`, `.env`, `.env.*`, common private keys, credential stores and Terraform state, plus `node_modules` and `target`. They skip binary, non-UTF-8 and over-1-MiB files in directories. A Git tree with a symlink, submodule or oversized file is rejected. Mandatory exclusions are checked before reading file contents.
- Snapshot size, file count, command length, scanner input and provider response size are bounded.
- Provider configuration requires HTTPS and redirects are disabled. A proxy is used only when `HTTPS_PROXY` or `ALL_PROXY` is in the process environment; workspace `.env` files cannot set one. HTTPS stays encrypted through the proxy unless your computer trusts the proxy's own certificate.
- Cloud requests and executions have deadlines. Sandbox lifetimes are explicit, caller cancellation aborts execution immediately, and cleanup is awaited.
- Provider errors omit raw response bodies. Returned logs receive heuristic redaction and exact replacement of configured provider keys.
- Contradictory classifier output, missing exit codes and invalid model JSON cannot become successful verification.

These controls are enforced by this client. The optional `network` policy is enforced only where the backend exposes egress control, and an unsupported policy fails the call. Image trust, sandbox isolation, egress at the provider edge (including cloud metadata endpoints such as `169.254.169.254`), provider retention and account authorization remain separate responsibilities of the sandbox provider.

## Residual risks

Environment-file discovery is a trusted configuration mechanism. Start the server from a directory you trust; `.env` files cannot override provider URLs, container images, compute SKUs, regions, or the classifier model, and process credentials strictly take precedence over `.env` files.

Forced termination, an outage or a lost create response can prevent cleanup. Sandbox expiry bounds sandbox lifetime. Deployment templates are kept on purpose for reuse; they hold only the public base image and start command, never uploaded files. Delete `airgap-*` templates in the console to reclaim them. A client cancellation aborts in-flight execution while still allowing the cleanup worker to delete the remote task.

Secret scanners can miss credentials and redact harmless text. Manifest checks are heuristics without package-source or transitive-dependency analysis. With `osv: true`, `airgap_audit_supply` sends exact pinned package names, ecosystems and versions to OSV.dev and reports its advisories; it never sends manifest text or paths. Model classifiers and audits can produce false positives or false negatives. Never use those outputs as authorization to disclose data or perform sensitive actions.

Hostile tests can forge stdout, summaries and exit codes. A successful test command does not prove that every intended test ran. Receipts detect changes to the recorded data. A signed receipt proves possession of the signing key when the verifier pins its public key, but no receipt proves that remote execution occurred.

## Disclosure

Follow [SECURITY.md](../SECURITY.md) for reports about airgap. The [validation record](validation.md) describes observed behavior and remaining gaps.
