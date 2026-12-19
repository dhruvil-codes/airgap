# GitHub Action

The airgap action verifies the pull request that triggered the workflow. It scans the PR text for prompt injection, audits changed dependency manifests, clones the PR head at its pinned SHA inside a sandbox, builds and tests it there, and posts one result comment that it updates on later pushes. It never checks out or runs PR code directly on the runner.

## Copy-paste workflow

```yaml
# .github/workflows/airgap.yml
name: Airgap verify
on: pull_request
permissions:
  contents: read
  pull-requests: write
  security-events: write # only needed with sarif: true
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: dhruvil-codes/airgap@v1
        with:
          sarif: true
```

That is the whole setup. With no API key the action runs the PR in a Docker container on the GitHub-hosted runner, so it works on a fresh repository without an account.

The `v1` tag is created when v0.4.0 is released. Until then, pin a release tag or a full commit SHA, for example `dhruvil-codes/airgap@v0.4.0`. Pinning a full SHA is the safest choice for production.

## Choosing the sandbox

| Inputs given | Where the PR runs | Isolation |
| --- | --- | --- |
| `agentbox-api-key` | GMI Cloud AgentBox microVM | separate kernel |
| `e2b-api-key` (and no AgentBox key) | E2B Firecracker sandbox | separate kernel |
| neither | Docker container on the runner | shares the runner's kernel |

The Docker mode starts containers with no host mounts, all capabilities dropped except the few package managers need, `no-new-privileges`, and CPU, memory and process limits. It still shares the runner's kernel, so a kernel or Docker escape reaches the runner. GitHub-hosted runners are discarded after the job, but anything the job can reach is exposed during it. If Docker does not answer on the runner (for example a macOS or Windows runner), the action stops with an error instead of running the PR elsewhere.

To use a microVM, store the key as a repository secret and pass it:

```yaml
      - uses: dhruvil-codes/airgap@v1
        with:
          agentbox-api-key: ${{ secrets.GMI_AGENTBOX_API_KEY }}
          maas-api-key: ${{ secrets.GMI_MAAS_API_KEY }} # optional: model-based injection scan
```

## `pull_request` or `pull_request_target`

- `pull_request` is the safe default for the Docker mode. For pull requests from forks, GitHub gives the job a read-only token and no secrets, so the comment and the SARIF upload are skipped by GitHub's permissions. Set `comment: false` to keep fork runs green.
- `pull_request_target` runs in the base repository's context, so fork pull requests can use secrets and comment. The job then holds a write token, so use it only with `agentbox-api-key` or `e2b-api-key`. The action prints a warning when `pull_request_target` runs in Docker mode.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `agentbox-api-key` | none | GMI AgentBox key (compute scope) |
| `e2b-api-key` | none | E2B key, used when no AgentBox key is set |
| `maas-api-key` | none | GMI MaaS key for the model injection scan; local heuristics always run |
| `github-token` | `github.token` | token used to post or update the PR comment |
| `comment` | `true` | post or update the result comment |
| `test-command` | detected | command to run instead of the detected test suite |
| `build-command` | none | command to run before the tests |
| `fail-on-error` | `true` | fail the job when the PR is not verified |
| `sarif` | `false` | write findings as SARIF 2.1.0 and upload them to code scanning |

Output: `sarif-file`, the path of the SARIF file when one was written.

## SARIF

With `sarif: true` the action runs `airgap verify-pr --sarif-out` and uploads the file with `github/codeql-action/upload-sarif`, pinned to a full commit SHA. The upload needs `security-events: write`. Results use these rules:

| Rule | Level | Location |
| --- | --- | --- |
| `airgap/prompt-injection` | warning, or error when the model says malicious | `airgap/pull/N` |
| `airgap/supply-chain` | warning | first audited manifest |
| `airgap/advisory` | error | first audited manifest |
| `airgap/blocked` | error | `airgap/pull/N` |
| `airgap/tests-failed` | error | `airgap/pull/N` |

Code scanning requires a file location for every result, so findings about the PR itself point at the synthetic path `airgap/pull/N`. Messages are redacted before they are written.

## How the binary is installed

The action downloads the prebuilt release archive for the runner's OS and CPU from GitHub Releases: first the release matching the version in the action's own `Cargo.toml`, then the latest release. Each archive is checked against its `.sha256` file and the binary must report the expected version. A checksum mismatch stops the job. Only when no release can be downloaded does the action fall back to `cargo install` from the pinned action source, which needs Rust on the runner and takes several minutes.

## Run it locally

The same verification runs from a terminal:

```sh
airgap verify-pr --repo OWNER/REPO --pr 123 --no-comment --sarif-out airgap.sarif
```

Set `AIRGAP_SANDBOX_BACKEND=docker` to use local Docker without a cloud key.
