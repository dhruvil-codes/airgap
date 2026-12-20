# Release process

A maintainer prepares each release. A matching version tag builds six candidates, verifies their checksums and creates a draft GitHub release. Nothing publishes to npm or crates.io automatically.

## Prepare

1. Check the current [validation limits](validation.md), including the live patch-verification denial. Do not describe an untested platform or isolation property as verified.
2. Run `node scripts/bump-version.mjs X.Y.Z`, regenerate the root lock entry with Cargo and run `node scripts/bump-version.mjs --check --expected-tag vX.Y.Z`. Move the Unreleased changelog entries into a dated section.
3. Run the checks in [CONTRIBUTING.md](../CONTRIBUTING.md), the packaging self-check, and `cargo package --allow-dirty --locked --no-verify`. Inspect the package contents before publishing.
4. Merge or push the reviewed change to the default branch and wait for CI to pass.

## Build candidates

Create and push a version tag matching Cargo.toml, for example `v0.1.0`. The release-candidates workflow also supports manual runs from a selected ref.

It builds these targets:

| Target | Runner | Archive |
| --- | --- | --- |
| `x86_64-unknown-linux-musl` | Ubuntu | `.tar.gz` |
| `aarch64-unknown-linux-musl` | Ubuntu ARM64 | `.tar.gz` |
| `x86_64-pc-windows-msvc` | Windows | `.zip` |
| `aarch64-pc-windows-msvc` | Windows ARM64 | `.zip` |
| `aarch64-apple-darwin` | macOS | `.tar.gz` |
| `x86_64-apple-darwin` | macOS Intel | `.tar.gz` |

Each runner verifies its archive checksum and contents, then runs the extracted binary's version, self-test, setup and MCP checks in a temporary home before uploading. The MCP check initializes the server, lists tools and redacts a synthetic secret. Check the workflow results for the specific revision. These checks do not use provider credentials.

Windows candidates link the C runtime statically to avoid requiring a separate Visual C++ runtime installation. Linux candidates use musl. System libraries supplied by the operating system are still required.

For a local build, install the desired Rust target and linker, then run:

```powershell
cargo build --release --locked --target x86_64-pc-windows-msvc
./scripts/package-release.ps1 -Target x86_64-pc-windows-msvc -ExpectedTag v0.1.0
```

The script reads the version from Cargo metadata. It refuses a mismatched tag or an existing archive. Use an empty output directory for another candidate build. It requires Cargo and PowerShell, plus `tar` and `chmod` for Unix archives on Unix hosts.

## Verify and publish

The one-line installers use the latest published GitHub release. Workflow artifacts and draft releases alone do not enable installation. Check `--version`, `setup --yes`, and a stdio roundtrip on candidate binaries before publishing.

Download the candidate archives and checksum files from the workflow run. Verify checksums before extracting, and run a harmless MCP initialize/list/local-redaction check on each target machine you claim to support. A hash checks integrity; it is not a signature or an attestation.

On a Unix shell, with the checksum and archive in the same directory:

```sh
sha256sum -c airgap-v0.1.0-x86_64-unknown-linux-musl.tar.gz.sha256
```

macOS can use `shasum -a 256 -c`. On Windows, use `Get-FileHash -Algorithm SHA256` and compare it to the corresponding checksum file.

Review the draft and attach the release notes with upgrade guidance, tested platforms and known failures. Confirm all six archives, their checksums and `SHA256SUMS.txt` are present before publishing. Do not upload `.env` files, private logs or `.artifacts/`.

Publish the GitHub release first. The npm launcher downloads the matching public GitHub asset on its first run. Download the separate `npm-launcher` workflow artifact, inspect the tarball and check a clean install against those public assets. Publish only that tested tarball with lifecycle scripts disabled. A draft release is not enough.

Publishing to crates.io is a separate maintainer decision. Confirm crate-name ownership, licensing, repository metadata and package contents before running `cargo publish`. No registry credentials are stored in CI.

## Repository settings

After the first push, set `main` as the default branch. Enable private vulnerability reporting and require the CI checks before merging changes. Protect the branch against force pushes and deletion. Keep Actions token permissions read-only by default. Repository settings and publishing permissions are managed separately from these files.
