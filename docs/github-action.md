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
      - uses: dhruvil-codes/airgap@v0.4.1
        with:
          sarif: true
```

No API key is required for the default setup: the action runs Docker on the runner and checks PR text with local prompt-injection rules. Pass `maas-api-key` as a repository secret if you also want the GMI MaaS model scan.

Use the example after the matching release assets are public. Pin a reviewed commit SHA in production.

## Choosing the sandbox

| Inputs given | Where the PR runs | Isolation |
| --- | --- | --- |
| `agentbox-api-key` | GMI Cloud AgentBox microVM | separate kernel |
| `e2b-api-key` (and no AgentBox key) | E2B Firecracker sandbox | separate kernel |
| neither | Docker container on the runner | shares the runner's kernel |

The Docker mode starts containers with no host mounts, all capabilities dropped except the few package managers need, `no-new-privileges`, and CPU, memory and process limits. It still shares the runner's kernel, so a kernel or Docker escape reaches the runner. GitHub-hosted runners are discarded after the job, but anything the job can reach is exposed during it. If Docker does not answer on the runner (for example a macOS or Windows runner), the action stops with an error instead of running the PR elsewhere.

To use a microVM, store the key as a repository secret and pass it:

```yaml
      - uses: dhruvil-codes/airgap@v0.4.1
        with:
          agentbox-api-key: ${{ secrets.GMI_AGENTBOX_API_KEY }}
          maas-api-key: ${{ secrets.GMI_MAAS_API_KEY }}
```

## `pull_request` or `pull_request_target`

- Use `pull_request` for trusted branches. Fork workflows normally get no repository secrets and a read-only token. Disabling comments does not supply the missing inference key. Comment or SARIF uploads can fail when permissions are insufficient.
- Do not switch to `pull_request_target` just to expose secrets to a fork workflow. It runs with the base repository's permissions. Review the workflow and its trust boundary first.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `agentbox-api-key` | none | GMI AgentBox key (compute scope) |
| `e2b-api-key` | none | E2B key, used when no AgentBox key is set |
| `maas-api-key` | none | Optional GMI MaaS key for the PR model scan; without it, PR text is checked with local rules only |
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
| `airgap/tests-unconfirmed` | warning | `airgap/pull/N` |

An unconfirmed run exited 0 without enough evidence that tests passed. The action does not count it as verified. After a failure, airgap can run a second sandbox at the exact base commit. Each run gets the configured timeout. The card reports both outcomes, but does not assume they failed for the same reason.

Code scanning requires a file location for every result, so findings about the PR itself point at the synthetic path `airgap/pull/N`. Messages are redacted before they are written.

## How the binary is installed

The action tries the GitHub release matching its `Cargo.toml` version, then the latest release for the runner's OS and CPU. A checksum or version mismatch stops the job. The installer skips binaries that lack `verify-pr` with `--sarif-out`, including v0.3.2. If neither release provides a compatible binary, it runs `cargo install --locked` from the pinned action source. That requires Rust on the runner and can take several minutes.

## Run it locally

The same verification runs from a terminal:

```sh
airgap verify-pr --repo OWNER/REPO --pr 123 --no-comment --sarif-out airgap.sarif
```

Set `AIRGAP_SANDBOX_BACKEND=docker` to use local Docker without a cloud key.
