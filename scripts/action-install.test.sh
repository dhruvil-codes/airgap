#!/usr/bin/env bash
# Offline tests for scripts/action-install.sh. Set AIRGAP_LIVE_INSTALL=1 to also download
# and verify a real release from GitHub.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=action-install.sh
source "$here/action-install.sh"

failures=0
check() {
  if [ "$2" = "$3" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: got '$2', want '$3'"
    failures=$((failures + 1))
  fi
}

for case in "Linux X64 x86_64-unknown-linux-musl" "Linux ARM64 aarch64-unknown-linux-musl" \
  "macOS ARM64 aarch64-apple-darwin" "macOS X64 x86_64-apple-darwin" \
  "Windows X64 x86_64-pc-windows-msvc" "Windows ARM64 aarch64-pc-windows-msvc"; do
  set -- $case
  check "target $1/$2" "$(RUNNER_OS=$1 RUNNER_ARCH=$2 airgap_target)" "$3"
done
check "unsupported target" "$(RUNNER_OS=Linux RUNNER_ARCH=ARM airgap_target || echo none)" "none"
check "unix asset" "$(airgap_asset 0.4.0 x86_64-unknown-linux-musl)" "airgap-v0.4.0-x86_64-unknown-linux-musl.tar.gz"
check "windows asset" "$(airgap_asset 0.4.0 x86_64-pc-windows-msvc)" "airgap-v0.4.0-x86_64-pc-windows-msvc.zip"
check "valid version" "$(valid_version 0.4.0 && echo yes)" "yes"
check "invalid version" "$(valid_version 'v1; rm -rf /' || echo no)" "no"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '[package]\nname = "airgap"\nversion = "9.8.7"\n[dependencies]\nfoo = { version = "1.0.0" }\n' >"$work/Cargo.toml"
check "source version" "$(source_version "$work")" "9.8.7"

name="airgap-v9.8.7-x86_64-unknown-linux-musl.tar.gz"
printf 'archive bytes' >"$work/$name"
sum=$(sha256_of "$work/$name")
printf '%s  %s\n' "$sum" "$name" >"$work/good.sha256"
printf '%s *%s\r\n' "$sum" "$name" >"$work/binary.sha256"
printf '%s  %s\n' "$sum" "other.tar.gz" >"$work/wrong-name.sha256"
printf '%s  %s\n' "$(printf '0%.0s' $(seq 64))" "$name" >"$work/mismatch.sha256"
printf 'not a checksum\n' >"$work/garbage.sha256"
check "checksum ok" "$(verify_checksum "$work/$name" "$work/good.sha256" "$name" 2>/dev/null && echo ok)" "ok"
check "checksum binary marker and CRLF" "$(verify_checksum "$work/$name" "$work/binary.sha256" "$name" 2>/dev/null && echo ok)" "ok"
for bad in wrong-name mismatch garbage; do
  status=0
  verify_checksum "$work/$name" "$work/$bad.sha256" "$name" 2>/dev/null || status=$?
  check "checksum rejects $bad" "$status" "2"
done

if [ "${AIRGAP_LIVE_INSTALL:-}" = "1" ]; then
  version="${AIRGAP_LIVE_VERSION:-0.3.2}"
  RUNNER_OS=Linux RUNNER_ARCH="$(uname -m)" install_release "$version" "$(RUNNER_OS=Linux RUNNER_ARCH="$(uname -m)" airgap_target)" "$work/bin"
  check "live install" "$("$work/bin/airgap" --version)" "airgap $version"
  status=0
  install_release 0.0.0-missing "$(RUNNER_OS=Linux RUNNER_ARCH="$(uname -m)" airgap_target)" "$work/bin2" 2>/dev/null || status=$?
  check "missing release falls through" "$status" "1"
  latest=$(latest_version)
  check "latest version resolves" "$(valid_version "$latest" && echo yes)" "yes"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures failure(s)"
  exit 1
fi
echo "all action-install tests passed"
