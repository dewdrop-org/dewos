#!/usr/bin/env python3
"""Honest, SHA-256-verified equal-work benchmark suite: DewZip vs Info-ZIP zip 3.0 & unzip 6.00."""

from __future__ import annotations

import hashlib
import os
import pathlib
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWZIP = ROOT / "build" / "dewzip" / "dewzip"
ENV_C = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}


def sha256_dir(root: pathlib.Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).digest()
    return out


def make_corpus(root: pathlib.Path) -> int:
    """Create a realistic ~20 MiB multi-file corpus (source code, server logs, JSON, mixed binary)."""
    templates = [
        b"2027-01-02T03:00:01Z INFO  kernel::vmm: mapped page 0xffff800000100000 flags=RWX_NO\n",
        b"pub fn dz_crc32_update(init_crc: U32, ptr: USize, len: USize) -> U32 { returns(r => r == r) }\n",
        b"{\"ts\":1798858800,\"svc\":\"edge-proxy\",\"status\":200,\"bytes\":48192,\"lat_us\":312,\"region\":\"us-east\"}\n",
        b"    while off < len { invariant off <= len; decreases len - off; acc = acc ^ raw_read(p + off); }\n",
        b"struct VirtioRingDesc { addr: U64; len: U32; flags: U16; next: U16 } // split virtqueue entry\n",
    ]
    total = 0
    rng = random.Random(1337)
    for d_idx in range(8):
        sub = root / f"pkg_{d_idx:02d}"
        sub.mkdir(parents=True)
        for f_idx in range(5):
            p = sub / f"module_{f_idx:02d}.dat"
            if f_idx == 4:
                # Semi-compressible binary + structured blocks (~512 KiB)
                chunk = (b"\x00\x01\x02\x03\x04\x05\x06\x07" * 2048) + rng.randbytes(32768) + (b"DEWOS_BLOCK" * 2048)
                data = chunk * 7
            else:
                # Text / source / JSON (~512 KiB)
                lines = []
                for ln in range(6200):
                    lines.append(f"{d_idx:02d}:{f_idx:02d}:{ln:05d} ".encode() + templates[(ln + d_idx + f_idx) % len(templates)])
                data = b"".join(lines)
            p.write_bytes(data)
            total += len(data)
    return total


def bench_fn(fn, runs: int = 5, setup=None) -> float:
    if setup is not None:
        setup()
    fn()  # warmup
    times: list[float] = []
    for _ in range(runs):
        if setup is not None:
            setup()
        t0 = time.perf_counter()
        fn()
        t1 = time.perf_counter()
        times.append(t1 - t0)
    return statistics.median(times)


def parse_unzip_list_names(stdout: str) -> list[str]:
    """Extract member names from `unzip -l` table output."""
    names: list[str] = []
    in_body = False
    for line in stdout.splitlines():
        if line.startswith("---------"):
            if not in_body:
                in_body = True
                continue
            break
        if in_body:
            parts = line.split(None, 3)
            if len(parts) == 4:
                names.append(parts[3])
    return names


def verify_archive_sha256(
    zpath: pathlib.Path,
    ref_hashes: dict[str, bytes],
    tmp_dir: pathlib.Path,
    label: str,
) -> None:
    if subprocess.run(["unzip", "-t", "-q", str(zpath)], env=ENV_C).returncode != 0:
        raise RuntimeError(f"Info-ZIP unzip -t failed on {label}")
    vdir = tmp_dir / f"verify_{label}"
    if vdir.exists():
        shutil.rmtree(vdir)
    if subprocess.run(["unzip", "-o", "-q", "-d", str(vdir), str(zpath)], env=ENV_C).returncode != 0:
        raise RuntimeError(f"Info-ZIP extract failed on {label}")
    if sha256_dir(vdir) != ref_hashes:
        raise RuntimeError(f"SHA-256 mismatch on {label}!")
    shutil.rmtree(vdir)


def main() -> int:
    if not DEWZIP.exists():
        print(f"Missing binary: {DEWZIP}", file=sys.stderr)
        return 1

    dz = str(DEWZIP)
    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)
        corpus = d / "corpus"
        corpus.mkdir()
        total_bytes = make_corpus(corpus)
        total_mib = total_bytes / (1024.0 * 1024.0)
        ref_hashes = sha256_dir(corpus)

        results: list[tuple[str, float, float, str]] = []

        # 1. Create benchmarks (levels 0, 1, 6, 9) — unlink output OUTSIDE timing, SHA-256 verify BOTH tools!
        created_dz: dict[int, pathlib.Path] = {}
        created_iz: dict[int, pathlib.Path] = {}
        for lvl in (0, 1, 6, 9):
            z_dz = d / f"dz_L{lvl}.zip"
            z_iz = d / f"iz_L{lvl}.zip"

            def clean_dz(z=z_dz):
                if z.exists():
                    z.unlink()

            def clean_iz(z=z_iz):
                if z.exists():
                    z.unlink()

            def run_dz_create(lvl=lvl, z=z_dz):
                r = subprocess.run([dz, f"-{lvl}", "-r", "-q", str(z), "."], cwd=corpus, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV_C)
                if r.returncode != 0:
                    raise RuntimeError(f"dewzip create L{lvl} failed: {r.stderr}")

            def run_iz_create(lvl=lvl, z=z_iz):
                r = subprocess.run(["zip", f"-{lvl}", "-r", "-q", str(z), "."], cwd=corpus, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV_C)
                if r.returncode != 0:
                    raise RuntimeError(f"infozip create L{lvl} failed: {r.stderr}")

            runs = 5 if lvl <= 6 else 3
            t_dz = bench_fn(run_dz_create, runs=runs, setup=clean_dz)
            t_iz = bench_fn(run_iz_create, runs=runs, setup=clean_iz)
            created_dz[lvl] = z_dz
            created_iz[lvl] = z_iz

            # Symmetric verification outside timing: verify BOTH DewZip and Info-ZIP archives via SHA-256!
            verify_archive_sha256(z_dz, ref_hashes, d, f"dewzip_L{lvl}")
            verify_archive_sha256(z_iz, ref_hashes, d, f"infozip_L{lvl}")

            sz_dz = z_dz.stat().st_size / (1024.0 * 1024.0)
            sz_iz = z_iz.stat().st_size / (1024.0 * 1024.0)
            results.append((f"zip -{lvl} (create)", t_dz, t_iz, f"size {sz_dz:.2f} vs {sz_iz:.2f} MiB, both SHA256 OK"))

        # Use the EXACT SAME Info-ZIP L6 archive for fair equal-work unzip benchmarks (-l, -t, -o)!
        shared_zip = created_iz[6]

        # 2. List (-l) — verify entry count & exact name set on BOTH tools outside timing!
        dz_list_out: list[str] = [""]
        iz_list_out: list[str] = [""]

        def run_dz_list():
            r = subprocess.run([dz, "unzip", "-l", str(shared_zip)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV_C)
            if r.returncode != 0:
                raise RuntimeError("dewzip -l failed")
            dz_list_out[0] = r.stdout

        def run_iz_list():
            r = subprocess.run(["unzip", "-l", str(shared_zip)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV_C)
            if r.returncode != 0:
                raise RuntimeError("infozip -l failed")
            iz_list_out[0] = r.stdout

        t_dz_l = bench_fn(run_dz_list, runs=9)
        t_iz_l = bench_fn(run_iz_list, runs=9)
        dz_names = parse_unzip_list_names(dz_list_out[0])
        iz_names = parse_unzip_list_names(iz_list_out[0])
        if len(dz_names) != len(iz_names) or sorted(dz_names) != sorted(iz_names) or len(dz_names) < len(ref_hashes):
            raise RuntimeError(f"unzip -l parity mismatch: dewzip={len(dz_names)} infozip={len(iz_names)}")
        results.append(("unzip -l (list)", t_dz_l, t_iz_l, f"same L6 zip, {len(dz_names)} entries verified"))

        # 3. Integrity test (-t)
        def run_dz_test():
            r = subprocess.run([dz, "unzip", "-t", "-q", str(shared_zip)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV_C)
            if r.returncode != 0:
                raise RuntimeError(f"dewzip -t failed: {r.stderr}")

        def run_iz_test():
            r = subprocess.run(["unzip", "-t", "-q", str(shared_zip)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV_C)
            if r.returncode != 0:
                raise RuntimeError("infozip -t failed")

        t_dz_t = bench_fn(run_dz_test, runs=7)
        t_iz_t = bench_fn(run_iz_test, runs=7)
        results.append(("unzip -t (test)", t_dz_t, t_iz_t, "same L6 zip, CRC+inflate OK"))

        # 4. Extract (-o) — clean destination dir OUTSIDE timing, SHA-256 verify BOTH tools!
        ex_dz = d / "bench_ex_dz"
        ex_iz = d / "bench_ex_iz"

        def clean_ex_dz():
            if ex_dz.exists():
                shutil.rmtree(ex_dz)

        def clean_ex_iz():
            if ex_iz.exists():
                shutil.rmtree(ex_iz)

        def run_dz_extract():
            r = subprocess.run([dz, "unzip", "-o", "-q", "-d", str(ex_dz), str(shared_zip)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV_C)
            if r.returncode != 0:
                raise RuntimeError(f"dewzip -o failed: {r.stderr}")

        def run_iz_extract():
            r = subprocess.run(["unzip", "-o", "-q", "-d", str(ex_iz), str(shared_zip)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV_C)
            if r.returncode != 0:
                raise RuntimeError("infozip -o failed")

        t_dz_x = bench_fn(run_dz_extract, runs=5, setup=clean_ex_dz)
        t_iz_x = bench_fn(run_iz_extract, runs=5, setup=clean_ex_iz)
        # SHA-256 verify BOTH extracted trees against original corpus outside timing
        if sha256_dir(ex_dz) != ref_hashes or sha256_dir(ex_iz) != ref_hashes:
            raise RuntimeError("SHA-256 mismatch after extract benchmark!")
        results.append(("unzip -o (extract)", t_dz_x, t_iz_x, "same L6 zip, both SHA256 OK"))

        # Geometric mean speedup
        prod = 1.0
        for _, t_d, t_i, _ in results:
            prod *= (t_i / t_d) if t_d > 0 else 1.0
        geo = prod ** (1.0 / len(results))
        if geo >= 1.0:
            pct = (geo - 1.0) * 100.0
            verdict = f"DewZip is {pct:.1f}% faster overall (geomean {geo:.2f}x) than Info-ZIP zip 3.0 / unzip 6.00 across the {total_mib:.1f} MiB corpus."
        else:
            pct = (1.0 - geo) * 100.0
            verdict = f"DewZip is {pct:.1f}% slower overall (geomean {geo:.2f}x) than Info-ZIP zip 3.0 / unzip 6.00 across the {total_mib:.1f} MiB corpus."

        print(verdict)
        print()
        print(f"Corpus: {total_mib:.2f} MiB ({len(ref_hashes)} files across 8 dirs, 100% SHA-256 verified)")
        print(f"{'Workload':<22} {'DewZip (ms)':>12} {'Info-ZIP (ms)':>14} {'Speedup':>9}  Notes")
        print("-" * 92)
        for name, t_d, t_i, note in results:
            sp = t_i / t_d if t_d > 0 else 0.0
            print(f"{name:<22} {t_d*1000.0:>12.2f} {t_i*1000.0:>14.2f} {sp:>8.2f}x  {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
