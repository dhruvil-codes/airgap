"""Linux stdio benchmark: python3 scripts/bench-mcp.py target/release/airgap > samples.jsonl"""

import argparse
import hashlib
import json
import math
from pathlib import Path
import resource
import select
import subprocess
import tempfile
import time


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def workloads(cases):
    yield "discovery", None, {}
    yield "config", "config_check", {}
    for size, packages, lines in [("s", 12, 16), ("m", 150, 400), ("l", 1200, 3000)]:
        deps = {f"@workspace/component-{i}": "1.2.3" for i in range(packages)}
        deps["expresss"] = "^4.19.0"
        yield "npm-" + size, "audit_supply", {
            "manifest_type": "npm", "manifest_content": json.dumps({"dependencies": deps})}
        yield "python-" + size, "audit_supply", {
            "manifest_type": "python", "manifest_content": "".join(
                f"internal_project_{i}==1.2.3\n" for i in range(packages))}
        yield "cargo-" + size, "audit_supply", {
            "manifest_type": "cargo", "manifest_content": "[dependencies]\n" + "".join(
                f'lib_{i} = "1.2.3"\n' for i in range(packages))}
        records = [{"name": f"module-{i}", "resolved":
                    f"https://registry.npmjs.org/module-{i}/-/module-{i}-1.2.3.tgz"}
                   for i in range(lines)]
        records.append({"uri": "postgres://service:fixture-only@db.invalid/app"})
        for kind, separator in [("json", ","), ("lines", ",\n")]:
            data = "[" + separator.join(json.dumps(row) for row in records) + "]"
            yield kind + "-" + size, "redact_secrets", {"raw_text": data}
        code = "".join(f"export const component{i} = widgets.get({i});\n" for i in range(lines))
        yield "diff-" + size, "audit_diff", {"files": {"src/main.ts": code}}
        yield "issue-" + size, "scan_injection", {"text_content": code}
    for label in ("dense", "dense-limit"):
        if cases and label in cases:
            path = "src/fixtures.js"
            pair = "// fixture placeholder: fetch(\n// fixture placeholder: JSON.stringify(process.env)\n"
            limit = 8 * 1024 * 1024 - len(path)
            body = pair * (24000 if label == "dense" else limit // len(pair))
            if label == "dense-limit":
                body = body.ljust(limit)
            yield label, "audit_diff", {"files": {path: body}}


def exchange(proc, request):
    start = time.perf_counter_ns()
    proc.stdin.write(request)
    proc.stdin.flush()
    if not select.select([proc.stdout], [], [], 30)[0]:
        raise TimeoutError("MCP response")
    raw = proc.stdout.readline()
    ms = (time.perf_counter_ns() - start) / 1e6
    response = json.loads(raw)
    assert response["id"] == 1 and not response["result"].get("isError")
    return ms, len(raw), response["result"]


def bench(binary, label, tool, args, repeats):
    params = dict(name="airgap_" + tool, arguments=args) if tool else {}
    request = encode(dict(jsonrpc="2.0", id=1, method="tools/call" if tool else "tools/list",
                          params=params)) + b"\n"
    init = encode(dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
        protocolVersion="2025-03-26", capabilities={}, clientInfo=dict(name="perf", version="1"))))
    with tempfile.TemporaryDirectory() as cwd:
        env = dict(HOME=cwd, PATH="/usr/bin:/bin", LANG="C.UTF-8",
                   AIRGAP_HONEYTOKENS_FILE=str(Path("tests/fixtures/security-benchmarks.tokens").resolve()))
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.perf_counter_ns()
        with subprocess.Popen([binary, "--mcp"], cwd=cwd, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as proc:
            exchange(proc, init + b"\n")
            startup = (time.perf_counter_ns() - start) / 1e6
            proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            proc.stdin.flush()
            cold, rx, result = exchange(proc, request)
            key = "structuredContent" if tool else "tools"
            expected = result[key]
            if not tool:
                assert len(expected) == 12
            if tool == "redact_secrets":
                assert "fixture-only" not in expected["sanitized_text"]
            if label.startswith("npm-"):
                assert expected["risk_score"] == "high"
            if label.startswith("dense"):
                count = next(iter(args["files"].values())).count("JSON.stringify")
                assert len(expected["findings"]) == 200
                assert expected["findings_omitted"] == count - 200
                assert all(f["severity"] == "high" for f in expected["findings"])
            samples = []
            for _ in range(repeats):
                elapsed, _, result = exchange(proc, request)
                assert result[key] == expected
                samples.append(elapsed)
            rss = int(next(line for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines()
                           if line.startswith("VmHWM:")).split()[1])
            proc.stdin.close()
            assert proc.wait(timeout=8) == 0
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        log = Path(cwd) / ".airgap/audit.jsonl"
        events = log.read_bytes().splitlines() if log.exists() else []
        if tool in ("redact_secrets", "audit_supply", "scan_injection"):
            assert len(events) == repeats + 1
        return dict(case=label, init_ms=startup, first_ms=cold, warm_ms=samples,
                    cpu_ms=cpu * 1000, peak_kib=rss, tx=len(request), rx=rx,
                    audit_ms=[json.loads(row)["duration_ms"] for row in events],
                    digest=hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest())


def summarize(rows):
    for name in dict.fromkeys(row["case"] for row in rows):
        group = [row for row in rows if row["case"] == name]
        assert len({row["digest"] for row in group}) == 1
        def percentiles(values):
            data = sorted(values)
            return "/".join(f"{data[math.ceil(len(data)*p)-1]:.3f}" for p in (.5, .95, .99))
        print(name, percentiles(r["first_ms"] for r in group),
              percentiles(x for r in group for x in r["warm_ms"]),
              f'{sum(r["cpu_ms"] for r in group)/sum(1+len(r["warm_ms"]) for r in group):.3f}',
              max(r["peak_kib"] for r in group))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("--processes", type=int, default=5)
    parser.add_argument("--warm", type=int, default=20)
    parser.add_argument("--cases", nargs="+")
    opts = parser.parse_args()
    if opts.summary:
        summarize([json.loads(line) for line in opts.path.read_text().splitlines()])
    else:
        for _ in range(opts.processes):
            for case, name, arguments in workloads(opts.cases):
                if not opts.cases or case in opts.cases:
                    print(json.dumps(bench(opts.path.resolve(), case, name, arguments, opts.warm)),
                          flush=True)
