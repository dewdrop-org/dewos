#!/usr/bin/env python3
"""32 MiB document engine, AVX2+SWAR search throughput, and 200x60 diffed ANSI redraw
benchmark suite for `dewedit` (`tools/bench_dewedit.py`).

Units & methodology:
- Throughputs use IEC GiB/s (size_bytes / 2^30 / seconds).
- End-to-end 32 MiB load+index+edit+atomic-save runs `os.fsync()` in Python to match
  DewEdit's crash-safe `fsync()` durability barrier. Note: DewEdit timings include full
  OS process startup + teardown, whereas Python runs in-process.
- `RENDER` timings measure syntax highlighting + 200x60 double-buffered cell composition +
  AVX2+SWAR row diffing + ANSI escape encoding (with output discarded, excluding PTY write)
  without mutating the real document or undo history.
"""

from __future__ import annotations

import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWEDIT = pathlib.Path(os.environ.get("DEWEDIT_BIN", str(ROOT / "build" / "dewedit" / "dewedit")))


def make_32mb_source(path: pathlib.Path, target_mb: int = 32) -> int:
    block = b"".join([
        b"// DewOS formally verified kernel source corpus for DewEdit benchmark\n",
        b"pub fn vmm_map_page_4k(pml4: U64, vaddr: U64, paddr: U64, flags: U64) -> I64 {\n",
        b"    requires pml4 != 0u64 && (vaddr & 4095u64) == 0u64 && (paddr & 4095u64) == 0u64\n",
        b"    returns(r => r <= 0i64)\n",
        b"    let idx4 = (vaddr >> 39u64) & 511u64;\n",
        b"    let idx3 = (vaddr >> 30u64) & 511u64;\n",
        b"    let idx2 = (vaddr >> 21u64) & 511u64;\n",
        b"    let idx1 = (vaddr >> 12u64) & 511u64;\n",
        b"    /* nested /* block */ comment for syntax highlighter stress */\n",
        b"    var acc = idx4 ^ idx3 ^ idx2 ^ idx1 ^ flags;\n",
        b"    if acc == 0xDEAD_BEEFu64 { return -22i64; }\n",
        b"    0i64\n",
        b"}\n\n",
    ])
    chunk = block * 256
    repeats = max(1, (target_mb * 1024 * 1024) // len(chunk))
    with open(path, "wb") as f:
        for _ in range(repeats):
            f.write(chunk)
        f.write(b"// UNIQUE_TAIL_NEEDLE_DEWEDIT_32MIB_BENCH\n")
    return path.stat().st_size


def bench_dewedit_load_edit_save(src: pathlib.Path, out: pathlib.Path, runs: int = 5) -> float:
    script = (
        b"GOTO 1 1\n"
        b"TYPE // edited_head\n"
        b"NL\n"
        b"GOTO 100000 1\n"
        b"TYPE // edited_mid\n"
        b"NL\n"
        + f"SAVE {out}\nQUIT\n".encode("ascii")
    )
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run([str(DEWEDIT), "--batch", str(src)], input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        t1 = time.perf_counter()
        if p.returncode != 0 or b"SAVED 0" not in p.stdout:
            raise RuntimeError(f"dewedit failed: rc={p.returncode} out={p.stdout!r} err={p.stderr!r}")
        times.append(t1 - t0)
    return statistics.median(times)


def bench_python_load_edit_save(src: pathlib.Path, out: pathlib.Path, runs: int = 5) -> float:
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        data = src.read_bytes()
        lines = data.splitlines(keepends=True)
        lines.insert(0, b"// edited_head\n")
        if len(lines) >= 100000:
            lines.insert(99999, b"// edited_mid\n")
        tmp = out.with_suffix(".pytmp")
        with open(tmp, "wb") as f:
            f.writelines(lines)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(out)
        t1 = time.perf_counter()
        times.append(t1 - t0)
    return statistics.median(times)


def bench_search_and_render(src: pathlib.Path, size_bytes: int) -> tuple[float, int, float, int, float, float, int, int]:
    rare = b"UNIQUE_TAIL_NEEDLE_DEWEDIT_32MIB_BENCH"
    common = b"vmm_map_page_4k"
    script = (
        f"BENCH_SEARCH {rare.hex()} 20\n"
        f"BENCH_SEARCH {common.hex()} 20\n"
        "GOTO 100000 1\n"
        "RENDER 60 200 250\n"
        "QUIT\n"
    ).encode("ascii")
    p = subprocess.run([str(DEWEDIT), "--batch", str(src)], input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if p.returncode != 0:
        raise RuntimeError(f"bench failed: rc={p.returncode} err={p.stderr!r}")
    lines = p.stdout.decode("ascii").splitlines()
    if len(lines) < 3:
        raise RuntimeError(f"Unexpected bench output: {lines}")
    m_rare = re.match(r"SEARCH_NS total=(\d+) iters=(\d+) count=(\d+)", lines[0])
    m_comm = re.match(r"SEARCH_NS total=(\d+) iters=(\d+) count=(\d+)", lines[1])
    m_rend = re.match(
        r"RENDER_NS full=(\d+) full_bytes=(\d+) diff_total=(\d+) diff_frames=(\d+) diff_bytes=(\d+)",
        lines[2],
    )
    if not (m_rare and m_comm and m_rend):
        raise RuntimeError(f"Unexpected bench output: {lines}")

    rare_ns = int(m_rare.group(1)) / int(m_rare.group(2))
    rare_cnt = int(m_rare.group(3))
    comm_ns = int(m_comm.group(1)) / int(m_comm.group(2))
    comm_cnt = int(m_comm.group(3))
    sz_gib = size_bytes / (1024.0 ** 3)
    rare_gibs = sz_gib / (rare_ns / 1e9)
    comm_gibs = sz_gib / (comm_ns / 1e9)

    full_us = int(m_rend.group(1)) / 1e3
    full_bytes = int(m_rend.group(2))
    diff_frames = int(m_rend.group(4))
    diff_us = (int(m_rend.group(3)) / diff_frames) / 1e3
    diff_bytes_per_frame = int(m_rend.group(5)) // diff_frames
    return rare_gibs, rare_cnt, comm_gibs, comm_cnt, full_us, diff_us, full_bytes, diff_bytes_per_frame


def bench_python_search(src: pathlib.Path, size_bytes: int) -> tuple[float, int, float, int]:
    data = src.read_bytes()
    rare = b"UNIQUE_TAIL_NEEDLE_DEWEDIT_32MIB_BENCH"
    common = b"vmm_map_page_4k"
    sz_gib = size_bytes / (1024.0 ** 3)

    # Never place timed calls inside `assert` so `python3 -O` cannot strip them!
    rare_cnt = 0
    t0 = time.perf_counter()
    for _ in range(20):
        rare_cnt = data.count(rare)
    t1 = time.perf_counter()
    if rare_cnt != 1:
        raise RuntimeError(f"Unexpected Python rare count: {rare_cnt}")
    py_rare_gibs = (sz_gib * 20) / (t1 - t0)

    comm_cnt = 0
    t2 = time.perf_counter()
    for _ in range(20):
        comm_cnt = data.count(common)
    t3 = time.perf_counter()
    if comm_cnt <= 0:
        raise RuntimeError(f"Unexpected Python common count: {comm_cnt}")
    py_comm_gibs = (sz_gib * 20) / (t3 - t2)
    return py_rare_gibs, rare_cnt, py_comm_gibs, comm_cnt


def main() -> None:
    if not DEWEDIT.exists():
        print(f"Missing binary: {DEWEDIT}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        src = tdir / "corpus_32mb.dew"
        out_de = tdir / "out_de.dew"
        out_py = tdir / "out_py.dew"
        sz = make_32mb_source(src, target_mb=32)

        t_de = bench_dewedit_load_edit_save(src, out_de)
        t_py = bench_python_load_edit_save(src, out_py)
        if out_de.read_bytes() != out_py.read_bytes():
            raise RuntimeError("32 MiB edit+save output mismatch!")

        rare_gibs, rare_cnt, comm_gibs, comm_cnt, full_us, diff_us, full_bytes, diff_bpf = bench_search_and_render(src, sz)
        py_rare_gibs, py_rare_cnt, py_comm_gibs, py_comm_cnt = bench_python_search(src, sz)

        if rare_cnt != py_rare_cnt:
            raise RuntimeError(f"Rare search count mismatch: DewEdit={rare_cnt} vs Python={py_rare_cnt}")
        if comm_cnt != py_comm_cnt:
            raise RuntimeError(f"Common search count mismatch: DewEdit={comm_cnt} vs Python={py_comm_cnt}")

        speedup_e2e = t_py / t_de
        speedup_rare = rare_gibs / py_rare_gibs
        speedup_comm = comm_gibs / py_comm_gibs
        elapsed_delta_pct = ((t_de - t_py) / t_py) * 100.0
        if speedup_e2e >= 1.0:
            verdict_e2e = f"{speedup_e2e:.2f}x faster ({-elapsed_delta_pct:.1f}% less elapsed time)"
        else:
            verdict_e2e = f"{1.0 / speedup_e2e:.2f}x slower (+{elapsed_delta_pct:.1f}% elapsed time)"

        print(
            f"Verdict: DewEdit is {verdict_e2e} end-to-end than Python 3 on 32 MiB load+index+edit+fsync-atomic-save "
            f"(including DewEdit process startup), scans at {rare_gibs:.2f} GiB/s ({speedup_rare:.2f}x vs Python), "
            f"and renders 200x60 diffed ANSI frames in {diff_us:.1f} us/frame ({diff_bpf} B/frame, discarded output)."
        )
        print()
        print(f"Corpus: {sz:,} bytes ({sz / (1024*1024):.2f} MiB Dew source; binary={DEWEDIT.name})")
        print("Scope: E2E matches fsync() durability (DewEdit includes process startup; Python is in-process).")
        print("       Render timings cover highlight + 200x60 diff + ANSI encoding (discarded output, no PTY write).")
        print("-" * 88)
        print(f"{'Benchmark':<46} | {'DewEdit':>14} | {'Python 3 / Ref':>14} | {'Ratio':>6}")
        print("-" * 88)
        print(f"{'32 MiB load+index+edit+fsync atomic save':<46} | {t_de*1000:11.2f} ms | {t_py*1000:11.2f} ms | {speedup_e2e:5.2f}x")
        print(f"{'32 MiB AVX2+SWAR rare-needle search (1 hit)':<46} | {rare_gibs:9.2f} GiB/s | {py_rare_gibs:9.2f} GiB/s | {speedup_rare:5.2f}x")
        print(f"{f'32 MiB AVX2+SWAR multi-hit ({comm_cnt} hits)':<46} | {comm_gibs:9.2f} GiB/s | {py_comm_gibs:9.2f} GiB/s | {speedup_comm:5.2f}x")
        print(f"{'200x60 full-screen ANSI render (cold line 100k)':<46} | {full_us:11.1f} us | {f'{full_bytes:,} B':>14} | {'full':>6}")
        print(f"{'200x60 single-edit diffed ANSI frame':<46} | {diff_us:11.1f} us | {f'{diff_bpf:,} B/fr':>14} | {full_bytes/max(1, diff_bpf):5.1f}x")
        print("-" * 88)


if __name__ == "__main__":
    main()
