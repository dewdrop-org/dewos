#!/usr/bin/env python3
"""Head-to-head benchmark suite: DewJQ (pure Dew AVX2+vpshufb+SWAR) vs /usr/bin/jq."""

from __future__ import annotations

import json
import pathlib
import random
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWJQ = ROOT / "build" / "dewjq" / "dewjq"
JQ = "/usr/bin/jq"


def make_json_corpus(dir_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """Create realistic multi-MB JSON array (~12 MiB) and NDJSON (~10 MiB) corpora."""
    rng = random.Random(20270101)
    records = []
    services = ["auth-api", "billing-svc", "search-engine", "telemetry-ingest", "edge-proxy", "storage-node"]
    regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1"]
    levels = ["INFO", "WARN", "ERROR", "DEBUG"]
    for i in range(45000):
        records.append({
            "id": i,
            "timestamp": f"2027-01-01T{i % 24:02d}:{i % 60:02d}:{(i * 7) % 60:02d}Z",
            "service": services[i % len(services)],
            "region": regions[(i * 3) % len(regions)],
            "level": levels[(i * 5) % len(levels)],
            "latency_ms": round(rng.uniform(0.5, 450.0), 2),
            "bytes": (i * 131) % 65536,
            "ok": (i % 11) != 0,
            "tags": ["prod", "v3", f"shard-{i % 16}"],
            "meta": {
                "zeta": i % 97,
                "alpha": f"req-{i:06d}-payload",
                "mid": (i * 17) % 1000,
            },
        })

    big_arr = dir_path / "events_big.json"
    big_arr.write_text(json.dumps(records, indent=2), encoding="utf-8")

    ndjson = dir_path / "events_ndjson.jsonl"
    with open(ndjson, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    return big_arr, ndjson


def bench_cmd(cmd: list[str], runs: int = 5) -> tuple[float, int, bytes]:
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p0.returncode != 0:
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}\nstderr={p0.stderr[:200]!r}")
    out_sample = p0.stdout
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        t1 = time.perf_counter()
        if p.returncode != 0:
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), len(out_sample), out_sample


def main() -> None:
    if not DEWJQ.exists():
        print(f"Missing binary: {DEWJQ}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        big_arr, ndjson = make_json_corpus(tdir)
        big_mb = big_arr.stat().st_size / (1024.0 * 1024.0)
        nd_mb = ndjson.stat().st_size / (1024.0 * 1024.0)
        print(f"Corpora: big_array={big_mb:.2f} MiB ({big_arr.stat().st_size:,} B), ndjson={nd_mb:.2f} MiB ({ndjson.stat().st_size:,} B)")
        print()

        cases = [
            ("1. Compact large JSON (-c '.')", big_mb,
             [str(DEWJQ), "-c", ".", str(big_arr)],
             [JQ, "-c", ".", str(big_arr)]),
            ("2. Pretty-print large JSON ('.')", big_mb,
             [str(DEWJQ), ".", str(big_arr)],
             [JQ, ".", str(big_arr)]),
            ("3. Sort keys + compact (-Sc '.')", big_mb,
             [str(DEWJQ), "-Sc", ".", str(big_arr)],
             [JQ, "-Sc", ".", str(big_arr)]),
            ("4. Filter & project (select+obj)", big_mb,
             [str(DEWJQ), "-c", '[.[] | select(.level == "ERROR" and .latency_ms > 200) | {id, service, latency_ms}]', str(big_arr)],
             [JQ, "-c", '[.[] | select(.level == "ERROR" and .latency_ms > 200) | {id, service, latency_ms}]', str(big_arr)]),
            ("5. Aggregate sum (map(.bytes)|add)", big_mb,
             [str(DEWJQ), "-c", "map(.bytes) | add", str(big_arr)],
             [JQ, "-c", "map(.bytes) | add", str(big_arr)]),
            ("6. Sort by numeric field (sort_by)", big_mb,
             [str(DEWJQ), "-c", "sort_by(.latency_ms) | map(.id)", str(big_arr)],
             [JQ, "-c", "sort_by(.latency_ms) | map(.id)", str(big_arr)]),
            ("7. NDJSON stream filter (-c)", nd_mb,
             [str(DEWJQ), "-c", 'select(.ok == false) | .meta.alpha', str(ndjson)],
             [JQ, "-c", 'select(.ok == false) | .meta.alpha', str(ndjson)]),
        ]

        header = f"{'Workload':<38} | {'DewJQ':>10} | {'/usr/bin/jq':>11} | {'Speedup':>9} | {'DewJQ MB/s':>10}"
        print(header)
        print("-" * len(header))

        speedups: list[float] = []
        for name, mb, d_cmd, j_cmd in cases:
            t_d, len_d, out_d = bench_cmd(d_cmd)
            t_j, len_j, out_j = bench_cmd(j_cmd)
            if out_d != out_j:
                print(f"ERROR: output mismatch on {name}: dewjq={len_d}B vs jq={len_j}B", file=sys.stderr)
                sys.exit(1)
            sp = t_j / t_d
            speedups.append(sp)
            mbps = mb / t_d
            print(f"{name:<38} | {t_d*1000:8.2f}ms | {t_j*1000:9.2f}ms | {sp:8.2f}x | {mbps:9.1f}")

        gm = 1.0
        for s in speedups:
            gm *= s
        gm **= 1.0 / len(speedups)
        print("-" * len(header))
        print(f"Geomean speedup vs /usr/bin/jq: {gm:.2f}x (100% byte-for-byte identical outputs verified!)")


if __name__ == "__main__":
    main()
