"""Create a new local Git fixture and a clean export. No network or sandbox calls."""

import argparse
import io
from pathlib import Path
import subprocess
import zipfile


CHECK = '''import json
from pathlib import Path
import platform
import sys


def state(name):
    try:
        with Path(name).open("rb") as f:
            f.read(1)
        return "present"
    except FileNotFoundError:
        return "absent"
    except PermissionError:
        return "denied"
    except OSError:
        return "error"


files = {key: state(name) for key, name in (
    ("control", "control.txt"), ("untracked", "scratch.txt"),
    ("ignored", "ignored.txt"), ("env", ".env"),
)}
revision = Path("revision.txt").read_text(encoding="ascii").strip()
valid = (files["control"] == "present" and revision in ("A", "B")
         and "error" not in files.values())
code = 2 if not valid else int(revision != "A")
print(json.dumps(dict(files, revision=revision if valid else "invalid",
                      python=platform.python_version(), os=platform.system(),
                      test=("pass", "fail", "invalid")[code])))
sys.exit(code)
'''


def create(root):
    root.mkdir()
    work = root / "work"
    work.mkdir()

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=work)

    def write(name, text):
        (work / name).write_bytes(text.encode("ascii"))

    git("init", "-q")
    if Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve() != work:
        raise RuntimeError("Expected a new repository in the fixture directory")
    base = {
        ".gitignore": ".env\nignored.txt\n",
        "check.py": CHECK,
        "revision.txt": "A\n",
        "control.txt": "SYNTHETIC control\n",
    }
    for name, content in base.items():
        write(name, content)
    git("add", "--", *base)
    if sorted(git("status", "--porcelain").decode().splitlines()) != sorted("A  " + f for f in base):
        raise RuntimeError("Unexpected staged files")
    for name, content in base.items():
        if git("show", ":" + name) != content.encode("ascii"):
            raise RuntimeError("Unexpected staged contents: " + name)
    git("commit", "-q", "-m", "Add synthetic workspace fixture",
        "-m", "Co-authored-by: factory-droid[bot] <138933559+factory-droid[bot]@users.noreply.github.com>")
    write("revision.txt", "B\n")
    write("scratch.txt", "SYNTHETIC untracked\n")
    write("ignored.txt", "SYNTHETIC ignored\n")
    write(".env", "DEMO=SYNTHETIC\n")
    with zipfile.ZipFile(io.BytesIO(git("archive", "--format=zip", "HEAD"))) as archive:
        if set(archive.namelist()) != set(base):
            raise RuntimeError("Unexpected exported files")
        archive.extractall(root / "export")
    print("HEAD", git("rev-parse", "HEAD").decode().strip())
    print("tree", git("rev-parse", "HEAD^{tree}").decode().strip())
    print(git("status", "--short", "--ignored").decode(), end="")
    print(git("diff", "--", "revision.txt").decode(), end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory, must not exist")
    create(parser.parse_args().directory.resolve())
