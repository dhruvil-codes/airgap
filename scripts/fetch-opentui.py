"""Print OPENTUI_LIB_DIR for the requested Rust target, or the host by default."""

import hashlib
import io
from pathlib import Path
import subprocess
import sys
import urllib.request
import zipfile

VERSION = "0.9.19"
ARCHIVES = {
    "aarch64-apple-darwin": ("darwin-arm64", "101f670350c17bce1d6c286feb1ea6cc3ca537527bb0673b08755f272bebdf7b"),
    "x86_64-apple-darwin": ("darwin-x64", "5fccf3c7533cab4bf767ec4e581bac7a16d69668a495115737998c6212fc92eb"),
    "aarch64-unknown-linux-musl": ("linux-arm64-musl", "1d7402526c4202902f516414aa2403ddc9c2ec985e1edad9becbdca6aabf0f5e"),
    "aarch64-unknown-linux-gnu": ("linux-arm64", "947a01c6e9766e9754fffa0b200dac11f1f0646919c6c03aa0dd65d329c238d4"),
    "x86_64-unknown-linux-musl": ("linux-x64-musl", "99246c5c80504d0ae65e3a8af0d41870ecf452697152ac3cc83241a5c8907297"),
    "x86_64-unknown-linux-gnu": ("linux-x64", "0605fc5730ecfbd6a115ae339e1a149c03f6f65df0e3b47304d502f3110d90f3"),
    "aarch64-pc-windows-msvc": ("windows-arm64", "fc9c523f540d125b34532c6b1bc41c098f114856f05d9cea32b0061ec2c3ae0c"),
    "x86_64-pc-windows-msvc": ("windows-x64", "07b6d9e8dc90f798d020109f4588eb78dad4883f88020e159c0560580fa835b0"),
}


def fetch(target):
    if target not in ARCHIVES:
        sys.exit(f"No OpenTUI archive for {target}. Build without --features tui.")
    platform, digest = ARCHIVES[target]
    name = f"opentui-native-v{VERSION}-{platform}"
    url = f"https://github.com/anomalyco/opentui/releases/download/v{VERSION}/{name}.zip"
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"OpenTUI checksum mismatch for {name}")

    directory = Path(__file__).resolve().parents[1] / "target" / name
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        archive.extract("opentui.h", directory)
        archive.extract("opentui-static.lib" if "windows" in target else "libopentui.a", directory)
        # The launcher installs just the executable, so embed the native notices in it.
        notices = [
            f"{path}\n\n".encode() + archive.read(path)
            for path in sorted(archive.namelist())
            if path.startswith(("LICENSE", "PATENTS", "AUTHORS", "FFMPEG-SOURCE"))
        ]
        (directory / "NOTICES.txt").write_bytes(b"\n\n".join(notices))
    return directory


if __name__ == "__main__":
    host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
    # Git Bash command substitution on Windows must not include a trailing CR.
    print(fetch(sys.argv[1] if len(sys.argv) > 1 else host), end="")
