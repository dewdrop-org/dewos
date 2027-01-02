#!/usr/bin/env python3
"""
Performance Benchmark Suite: DewOS `dash` vs GNU Bash 5.3.
Runs 8 realistic shell benchmarks (median of 5 runs after 1 warmup) and prints
a 1-sentence plain-English verdict followed by detailed timings and ratios.
"""
import math
import os
import statistics
import subprocess
import sys
import time

DASH_BIN = os.path.abspath("build/dash/dash")
BASH_BIN = "/bin/bash"

BENCHMARKS = [
    ("startup_noop", ":", 40),
    ("arith_loop_50k", "s=0; for ((i=0; i<50000; i++)); do ((s+=i)); done; echo $s", 5),
    ("param_exp_20k", "x='alpha_beta_gamma.tar.gz'; for ((i=0; i<20000; i++)); do y=${x%.gz}; z=${y##*_}; done; echo $z", 5),
    ("func_calls_20k", "inc() { ((acc+=$1)); }; acc=0; for ((i=0; i<20000; i++)); do inc 1; done; echo $acc", 5),
    ("case_glob_20k", "m=0; for ((i=0; i<20000; i++)); do case foobar in a*) ;; foo*) ((m++));; esac; done; echo $m", 5),
    ("printf_loop_20k", "for ((i=0; i<20000; i++)); do printf '%d:%s\\n' $i ok; done >/dev/null", 5),
    ("array_ops_3k", "a=(); for ((i=0; i<3000; i++)); do a[$i]=$i; done; echo ${#a[@]}:${a[2999]}", 5),
    ("ere_match_5k", "m=0; for ((i=0; i<5000; i++)); do [[ user42@host =~ ^([a-z]+)([0-9]+)@([a-z]+)$ ]] && ((m++)); done; echo $m", 5),
]


def bench_one(exe, script, reps):
    # Warmup
    w = subprocess.run([exe, "-c", script], capture_output=True, text=True, timeout=30)
    if w.returncode != 0:
        raise RuntimeError(f"{exe} failed (rc={w.returncode}): {w.stderr}")
    times = []
    for _ in range(reps):
        t0 = time.perf_counter()
        # Omit `timeout=` inside the timed loop so CPython uses blocking `waitpid()`
        # instead of exponential-backoff polling (which quantizes timings to 7.5/15.5/31.5/63.5ms!).
        r = subprocess.run([exe, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t1 = time.perf_counter()
        if r.returncode != 0:
            raise RuntimeError(f"{exe} failed mid-bench (rc={r.returncode})")
        times.append((t1 - t0) * 1000.0)
    return statistics.median(times), w.stdout


def main():
    if not os.path.exists(DASH_BIN):
        print(f"ERROR: {DASH_BIN} not found", file=sys.stderr)
        return 1

    rows = []
    ratios = []
    for name, script, reps in BENCHMARKS:
        b_ms, b_out = bench_one(BASH_BIN, script, reps)
        d_ms, d_out = bench_one(DASH_BIN, script, reps)
        if b_out != d_out:
            print(f"WARNING: output mismatch on {name}: bash={b_out!r} dash={d_out!r}", file=sys.stderr)
        speedup = b_ms / d_ms if d_ms > 0 else 0.0
        ratios.append(speedup)
        rows.append((name, b_ms, d_ms, speedup))

    geomean = math.exp(sum(math.log(r) for r in ratios) / len(ratios))
    if geomean >= 1.0:
        pct = (geomean - 1.0) * 100.0
        print(f"Verdict: DewOS dash is {pct:.1f}% faster overall than GNU Bash 5.3 (geomean {geomean:.2f}x).")
    else:
        pct = (1.0 - geomean) * 100.0
        print(f"Verdict: DewOS dash is {pct:.1f}% slower overall than GNU Bash 5.3 (geomean {geomean:.2f}x).")

    print(f"\n{'Benchmark':<20} {'Bash 5.3 (ms)':>14} {'dash (ms)':>12} {'Speedup':>10}")
    print("-" * 60)
    for name, b_ms, d_ms, sp in rows:
        print(f"{name:<20} {b_ms:>14.2f} {d_ms:>12.2f} {sp:>9.2f}x")
    print("-" * 60)
    print(f"{'GEOMEAN':<20} {'':>14} {'':>12} {geomean:>9.2f}x")
    return 0


if __name__ == "__main__":
    sys.exit(main())
