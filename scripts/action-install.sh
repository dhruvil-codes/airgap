#!/usr/bin/env bash
# Installs airgap for the GitHub Action. Order: the release matching the version in the
# action's own Cargo.toml, then the latest release, each verified against its .sha256 file;
# `cargo install` from the pinned action source if neither provides the required CLI.
# A checksum mismatch stops the job instead of falling back.
set -euo pipefail

AIRGAP_RELEASE_REPO="${AIRGAP_RELEASE_REPO:-dhruvil-codes/airgap}"

airgap_target() {
  case "${RUNNER_OS:-$(uname -s)}/${RUNNER_ARCH:-$(uname -m)}" in
    Linux/X64 | Linux/x86_64) echo "x86_64-unknown-linux-musl" ;;
    Linux/ARM64 | Linux/aarch64) echo "aarch64-unknown-linux-musl" ;;
    macOS/ARM64 | Darwin/arm64) echo "aarch64-apple-darwin" ;;
    macOS/X64 | Darwin/x86_64) echo "x86_64-apple-darwin" ;;
    Windows/X64) echo "x86_64-pc-windows-msvc" ;;
    Windows/ARM64) echo "aarch64-pc-windows-msvc" ;;
    *) return 1 ;;
  esac
}

airgap_asset() {
  local version="$1" target="$2" ext="tar.gz"
  case "$target" in *-windows-*) ext="zip" ;; esac
  echo "airgap-v${version}-${target}.${ext}"
}

valid_version() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]
}

# The version the action source itself was built from.
source_version() {
  sed -n 's/^version = "\([^"]*\)".*/\1/p' "$1/Cargo.toml" | head -n 1
}

latest_version() {
  local url
  url=$(curl -fsSLI --proto '=https' --tlsv1.2 --retry 3 -o /dev/null -w '%{url_effective}' \
    "https://github.com/${AIRGAP_RELEASE_REPO}/releases/latest") || return 1
  url="${url##*/tag/v}"
  valid_version "$url" && echo "$url"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

# Accepts the release format "<64 hex>  <asset name>" (an optional `*` marks binary mode).
verify_checksum() {
  local archive="$1" sums="$2" name="$3" line expected listed actual
  line=$(head -n 1 "$sums" | tr -d '\r')
  expected="${line%%[[:space:]]*}"
  listed="${line#"$expected"}"
  listed="${listed#"${listed%%[![:space:]]*}"}"
  listed="${listed#\*}"
  if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || [ "$listed" != "$name" ]; then
    echo "::error title=airgap install::invalid checksum file for ${name}" >&2
    return 2
  fi
  actual=$(sha256_of "$archive")
  if [ "$actual" != "$expected" ]; then
    echo "::error title=airgap install::SHA-256 mismatch for ${name} from github.com/${AIRGAP_RELEASE_REPO}; nothing was installed" >&2
    return 2
  fi
}

# Returns 1 for an unavailable or incompatible CLI, 2 for an integrity failure.
install_release() {
  local version="$1" target="$2" bin_dir="$3" name work url exe="airgap" got help
  name=$(airgap_asset "$version" "$target")
  url="https://github.com/${AIRGAP_RELEASE_REPO}/releases/download/v${version}/${name}"
  work=$(mktemp -d)
  if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$work/$name" "$url" ||
    ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$work/$name.sha256" "$url.sha256"; then
    echo "airgap: could not download ${name} from github.com/${AIRGAP_RELEASE_REPO}" >&2
    rm -rf "$work"
    return 1
  fi
  if ! verify_checksum "$work/$name" "$work/$name.sha256" "$name"; then
    rm -rf "$work"
    return 2
  fi
  case "$target" in
    *-windows-*)
      exe="airgap.exe"
      pwsh -NoProfile -Command "Expand-Archive -LiteralPath '$work/$name' -DestinationPath '$work/x' -Force"
      ;;
    *)
      mkdir -p "$work/x"
      tar -xzf "$work/$name" -C "$work/x" airgap
      ;;
  esac
  if [ ! -f "$work/x/$exe" ] || [ -L "$work/x/$exe" ]; then
    echo "::error title=airgap install::${name} does not contain a regular ${exe}" >&2
    rm -rf "$work"
    return 2
  fi
  chmod +x "$work/x/$exe"
  got=$("$work/x/$exe" --version 2>/dev/null || true)
  if [ "$got" != "airgap ${version}" ]; then
    echo "::error title=airgap install::${name} reports '${got}', expected 'airgap ${version}'" >&2
    rm -rf "$work"
    return 2
  fi
  if ! help=$("$work/x/$exe" verify-pr --help 2>/dev/null) ||
    [[ "$help" != *"verify-pr --repo"* || "$help" != *"--sarif-out"* ]]; then
    echo "airgap: v${version} lacks the required verify-pr CLI; skipping it" >&2
    rm -rf "$work"
    return 1
  fi
  mkdir -p "$bin_dir"
  mv "$work/x/$exe" "$bin_dir/$exe"
  rm -rf "$work"
  echo "airgap: installed release v${version} (${target}), SHA-256 verified"
}

main() {
  local action_path="${AIRGAP_ACTION_PATH:?AIRGAP_ACTION_PATH must point at the action source}"
  local root="${AIRGAP_INSTALL_ROOT:-${RUNNER_TEMP:?}/airgap}"
  local bin_dir="$root/bin" target version latest status=1
  if target=$(airgap_target); then
    for version in "$(source_version "$action_path")" latest; do
      if [ "$version" = latest ]; then
        latest=$(latest_version) || break
        [ "$latest" = "$(source_version "$action_path")" ] && break
        version="$latest"
        echo "airgap: falling back to the latest release v${version}" >&2
      fi
      valid_version "$version" || continue
      status=0
      install_release "$version" "$target" "$bin_dir" || status=$?
      [ "$status" -eq 0 ] && break
      [ "$status" -eq 2 ] && exit 1
    done
  else
    echo "airgap: no prebuilt binary for ${RUNNER_OS:-?}/${RUNNER_ARCH:-?}" >&2
  fi
  if [ "$status" -ne 0 ]; then
    echo "::warning title=airgap install::no compatible release binary; building from the action source with cargo (slow)"
    if ! command -v cargo >/dev/null 2>&1; then
      echo "::error title=airgap install::no release binary and no Rust toolchain (cargo) on this runner"
      exit 1
    fi
    cargo install --path "$action_path" --locked --root "$root"
  fi
  if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$bin_dir" >>"$GITHUB_PATH"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
