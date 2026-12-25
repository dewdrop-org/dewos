#!/usr/bin/env python3
"""Multi-Kernel Linux-ABI Syscall & Peak RSS Benchmark Suite.

Runs the IDENTICAL static zero-libc ELF64 benchmark binary across isolated Linux-ABI
implementations (zero host-OS comparison by default):
  - DewOS (x86_64 QEMU-KVM -cpu host, SMEP+SMAP, live 4 KiB W^X PTEs + INVLPG)
  - Upstream Linux 5.4, 5.15, 6.1, 6.6, 6.12, 6.18 LTS (Alpine linux-virt, QEMU-KVM)
  - Upstream Linux 7.3.8 (full distro kernel, QEMU-KVM: default & mitigations=off nosmp)
  - Upstream Linux 7.3 UML (Debian ARCH=um User-Mode Linux)
  - Google gVisor 20261225.0 (Go application kernel: Systrap & KVM platforms)

Measures hardware cycles/op & ns/op (via lfence; rdtsc), Boot-to-Done wall time,
exact Guest-RAM Peak RSS (from /proc/<pid>/smaps 128M guest RAM slot), and total
process-tree Peak RSS.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BENCH_SRC = ROOT / "userspace" / "bench" / "bench.c"
BUILD_BENCH = ROOT / "build" / "bench"
BUILD_X86 = ROOT / "build" / "x86_64"
KERNELS_DIR = ROOT / "build" / "kernels"
MOTD_BYTES = b"DewOS initramfs ok\n"
GUEST_MEM_MB = 256
GUEST_MEM_KB = GUEST_MEM_MB * 1024


def cpio_newc_entry(name: str, data: bytes, mode: int, ino: int) -> bytes:
    name_b = name.encode("ascii") + b"\x00"
    hdr = (
        "070701"
        f"{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(name_b):08x}{0:08x}"
    ).encode("ascii")
    out = hdr + name_b
    pad_n = (-len(out)) & 3
    if pad_n:
        out += b"\x00" * pad_n
    out += data
    pad_d = (-len(out)) & 3
    if pad_d:
        out += b"\x00" * pad_d
    return out


def build_bench_artifacts() -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    BUILD_BENCH.mkdir(parents=True, exist_ok=True)
    bench_obj = BUILD_BENCH / "bench.o"
    bench_ld = BUILD_BENCH / "bench.ld"
    bench_elf = BUILD_BENCH / "bench_init.elf"
    cpio_path = BUILD_BENCH / "initramfs_bench.cpio"
    blob_asm = BUILD_BENCH / "initramfs_blob.S"
    blob_obj = BUILD_BENCH / "initramfs_blob.o"
    kern_elf = BUILD_BENCH / "dewos-x86_64-bench.elf"

    subprocess.run(
        [
            "clang",
            "--target=x86_64-linux-gnu",
            "-Os",
            "-ffreestanding",
            "-fno-pie",
            "-fno-pic",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-mno-red-zone",
            "-c",
            str(BENCH_SRC),
            "-o",
            str(bench_obj),
        ],
        check=True,
    )
    bench_ld.write_text(
        "ENTRY(_start)\n"
        "PHDRS {\n"
        "  text PT_LOAD FLAGS(5);\n"
        "  data PT_LOAD FLAGS(6);\n"
        "}\n"
        "SECTIONS {\n"
        "  . = 0x00401000;\n"
        "  .text : ALIGN(4096) { *(.text .text.*) *(.rodata .rodata.*) } :text\n"
        "  . = 0x00404000;\n"
        "  .data : ALIGN(4096) { *(.data .data.*) } :data\n"
        "  .bss : ALIGN(16) { *(.bss .bss.* COMMON) } :data\n"
        "  /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "ld.lld",
            "--nostdlib",
            "-static",
            "-T",
            str(bench_ld),
            str(bench_obj),
            "-o",
            str(bench_elf),
        ],
        check=True,
    )
    elf_bytes = bench_elf.read_bytes()
    if len(elf_bytes) > 16384:
        raise RuntimeError(f"bench_init.elf too large for DewOS tmpfs ({len(elf_bytes)} > 16384)")

    # Include standard directories so upstream Linux & UML populate_rootfs() unpack cleanly too
    cpio_bytes = (
        cpio_newc_entry("sbin", b"", 0o040755, 1)
        + cpio_newc_entry("etc", b"", 0o040755, 2)
        + cpio_newc_entry("dev", b"", 0o040755, 3)
        + cpio_newc_entry("sbin/init", elf_bytes, 0o100755, 4)
        + cpio_newc_entry("etc/motd", MOTD_BYTES, 0o100644, 5)
        + cpio_newc_entry("TRAILER!!!", b"", 0, 0)
    )
    cpio_path.write_bytes(cpio_bytes)

    blob_asm.write_text(
        '.section .rodata, "a"\n'
        ".balign 8\n"
        ".globl __initramfs_start\n"
        ".globl __initramfs_end\n"
        "__initramfs_start:\n"
        f'    .incbin "{cpio_path}"\n'
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-pic",
            "-mcmodel=kernel",
            "-c",
            str(blob_asm),
            "-o",
            str(blob_obj),
        ],
        check=True,
    )

    for req in ("boot.o", "trap.o", "uaccess.o", "kernel_dew.o"):
        if not (BUILD_X86 / req).exists():
            raise RuntimeError(f"missing {BUILD_X86 / req}; run `just build-x86_64` first")

    subprocess.run(
        [
            "ld.lld",
            "-T",
            str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
            "--nostdlib",
            "--gc-sections",
            str(BUILD_X86 / "boot.o"),
            str(BUILD_X86 / "trap.o"),
            str(BUILD_X86 / "uaccess.o"),
            str(blob_obj),
            str(BUILD_X86 / "kernel_dew.o"),
            "-o",
            str(kern_elf),
        ],
        check=True,
    )
    return bench_elf, cpio_path, kern_elf


def calibrate_tsc_ghz() -> float:
    probe_c = BUILD_BENCH / "tsc_cal.c"
    probe_bin = BUILD_BENCH / "tsc_cal"
    probe_c.write_text(
        "#include <stdio.h>\n"
        "#include <stdint.h>\n"
        "#include <time.h>\n"
        "static inline uint64_t rdtsc_ord(void) {\n"
        "  uint32_t lo, hi;\n"
        "  __asm__ volatile(\"lfence\\n\\trdtsc\" : \"=a\"(lo), \"=d\"(hi) :: \"memory\");\n"
        "  return ((uint64_t)hi << 32) | lo;\n"
        "}\n"
        "int main(void) {\n"
        "  struct timespec a, b, slp = {0, 100000000};\n"
        "  clock_gettime(CLOCK_MONOTONIC, &a);\n"
        "  uint64_t c0 = rdtsc_ord();\n"
        "  nanosleep(&slp, NULL);\n"
        "  uint64_t c1 = rdtsc_ord();\n"
        "  clock_gettime(CLOCK_MONOTONIC, &b);\n"
        "  double ns = (double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec);\n"
        "  printf(\"%.6f\\n\", (double)(c1 - c0) / ns);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(["clang", "-O2", str(probe_c), "-o", str(probe_bin)], check=True)
    return float(subprocess.check_output([str(probe_bin)], text=True).strip())


def get_descendant_pids(root_pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return [root_pid]
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            stat_txt = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="latin1")
            rp = stat_txt.rfind(")")
            if rp == -1:
                continue
            ppid = int(stat_txt[rp + 2 :].split()[1])
            children.setdefault(ppid, []).append(pid)
        except OSError:
            continue
    out: list[int] = []
    stack = [root_pid]
    seen = {root_pid}
    while stack:
        cur = stack.pop()
        out.append(cur)
        for ch in children.get(cur, ()):
            if ch not in seen:
                seen.add(ch)
                stack.append(ch)
    return out


def sample_pid_memory(root_pid: int, is_qemu: bool) -> tuple[int, int]:
    """Return (guest_ram_rss_kb, tree_rss_kb) across root_pid's process tree."""
    pids = get_descendant_pids(root_pid)
    tree_rss = 0
    guest_ram_rss = 0
    for pid in pids:
        try:
            status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="latin1")
            for line in status.splitlines():
                if line.startswith("VmRSS:"):
                    tree_rss += int(line.split()[1])
                    break
        except OSError:
            pass
        if is_qemu:
            try:
                smaps = pathlib.Path(f"/proc/{pid}/smaps").read_text(encoding="latin1")
                cur_size = 0
                for line in smaps.splitlines():
                    if line.startswith("Size:"):
                        cur_size = int(line.split()[1])
                    elif line.startswith("Rss:") and cur_size == GUEST_MEM_KB:
                        rss = int(line.split()[1])
                        if rss > guest_ram_rss:
                            guest_ram_rss = rss
            except OSError:
                pass
    return guest_ram_rss, tree_rss


def run_measured(
    cmd: list[str],
    *,
    is_qemu: bool,
    timeout_s: float = 45.0,
    ok_codes: set[int] = {0},
) -> tuple[str, float, int, int]:
    """Run command, sampling Peak Guest-RAM RSS and Peak Tree RSS every 4 ms."""
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    peak_guest_kb = 0
    peak_tree_kb = 0
    stop = threading.Event()

    def monitor() -> None:
        nonlocal peak_guest_kb, peak_tree_kb
        while not stop.is_set():
            g_kb, t_kb = sample_pid_memory(proc.pid, is_qemu)
            if g_kb > peak_guest_kb:
                peak_guest_kb = g_kb
            if t_kb > peak_tree_kb:
                peak_tree_kb = t_kb
            if proc.poll() is not None:
                break
            time.sleep(0.004)

    mon = threading.Thread(target=monitor, daemon=True)
    mon.start()
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        stop.set()
        mon.join(timeout=1.0)
        raise RuntimeError(f"TIMEOUT ({timeout_s}s):\n{stdout}\n{stderr}")
    finally:
        stop.set()
        mon.join(timeout=1.0)
    wall_ms = (time.monotonic() - t0) * 1000.0
    combined = (stdout or "") + "\n" + (stderr or "")
    if proc.returncode not in ok_codes:
        raise RuntimeError(f"rc={proc.returncode}:\n{combined[-1200:]}")
    return combined, wall_ms, peak_guest_kb, peak_tree_kb


def parse_bench(output: str) -> tuple[str, dict[str, list[float]]]:
    if "BENCH_FAIL" in output or "BENCH_DONE" not in output:
        raise RuntimeError(f"benchmark failed or incomplete:\n{output[-1200:]}")
    klabel = ""
    res: dict[str, list[float]] = {}
    for line in output.splitlines():
        s = line.strip()
        # Strip leading kernel console timestamps if present
        if "BENCH_KERNEL " in s:
            klabel = s.split("BENCH_KERNEL ", 1)[1].strip()
        elif "BENCH " in s:
            parts = s[s.index("BENCH ") :].split()
            if len(parts) == 4 and parts[0] == "BENCH":
                name, iters, cyc = parts[1], int(parts[2]), int(parts[3])
                res.setdefault(name, []).append(cyc / iters)
    return klabel, res


def prepare_gvisor_bundle(bench_elf: pathlib.Path) -> pathlib.Path:
    bundle = BUILD_BENCH / "gvisor_bundle"
    rootfs = bundle / "rootfs"
    if bundle.exists():
        shutil.rmtree(bundle)
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "proc").mkdir(parents=True)
    shutil.copy2(bench_elf, rootfs / "sbin" / "init")
    os.chmod(rootfs / "sbin" / "init", 0o755)
    (rootfs / "etc" / "motd").write_bytes(MOTD_BYTES)
    spec = {
        "ociVersion": "1.0.2",
        "process": {
            "terminal": False,
            "user": {"uid": 0, "gid": 0},
            "args": ["/sbin/init"],
            "env": ["PATH=/sbin:/bin"],
            "cwd": "/",
        },
        "root": {"path": "rootfs", "readonly": False},
        "hostname": "gvisor-bench",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
        ],
        "linux": {
            "namespaces": [
                {"type": "pid"},
                {"type": "ipc"},
                {"type": "uts"},
                {"type": "mount"},
            ]
        },
    }
    (bundle / "config.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
    return bundle


def qemu_base_cmd() -> list[str]:
    cmd = []
    if shutil.which("taskset"):
        cmd += ["taskset", "-c", "0"]
    cmd += [
        "qemu-system-x86_64",
        "-enable-kvm",
        "-machine", "q35",
        "-cpu", "host",
        "-smp", "1",
        "-m", f"{GUEST_MEM_MB}M",
        "-nographic",
        "-monitor", "none",
        "-serial", "stdio",
        "-no-reboot",
    ]
    return cmd


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--linux-kernel", action="append", default=[], help="Extra vmlinuz path(s) to benchmark in KVM")
    ap.add_argument("--only", default="", help="Comma-separated substring filter for targets")
    args = ap.parse_args()

    bench_elf, cpio_path, dewos_elf = build_bench_artifacts()
    tsc_ghz = calibrate_tsc_ghz()

    targets: list[tuple[str, str, list[str], bool, set[int]]] = []

    # 1. DewOS (KVM)
    targets.append((
        "DewOS (KVM)",
        "Dew (verified)",
        qemu_base_cmd()
        + ["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(dewos_elf)],
        True,
        {0, 33},
    ))

    # 2. Upstream Linux LTS (Alpine linux-virt 5.4, 5.15, 6.1, 6.6, 6.12, 6.18) in KVM
    linux_kvm_extra = [
        "-object", "rng-random,id=rng0,filename=/dev/urandom",
        "-device", "virtio-rng-pci,rng=rng0",
        "-initrd", str(cpio_path),
    ]
    for ver in ("5.4", "5.15", "6.1", "6.6", "6.12", "6.18"):
        kp = KERNELS_DIR / f"vmlinuz-{ver}"
        if kp.exists():
            targets.append((
                f"Linux {ver} virt",
                "C (KVM def)",
                qemu_base_cmd()
                + linux_kvm_extra
                + ["-kernel", str(kp), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on panic=-1 quiet"],
                True,
                {0},
            ))
    # Also run Linux 6.18 virt with mitigations=off nosmp for pure apples-to-apples
    if (KERNELS_DIR / "vmlinuz-6.18").exists():
        targets.append((
            "Linux 6.18 nomit",
            "C (KVM nomit)",
            qemu_base_cmd()
            + linux_kvm_extra
            + ["-kernel", str(KERNELS_DIR / "vmlinuz-6.18"), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on mitigations=off nosmp panic=-1 quiet"],
            True,
            {0},
        ))

    # 3. Puppy Linux (BookwormPup64 10.0.12, Linux 6.1.148 kernel-kit) in KVM
    puppy_kern = KERNELS_DIR / "vmlinuz-puppy"
    if puppy_kern.exists():
        targets.append((
            "Puppy 6.1.148 def",
            "C (KVM def)",
            qemu_base_cmd()
            + linux_kvm_extra
            + ["-kernel", str(puppy_kern), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on panic=-1 quiet"],
            True,
            {0},
        ))
        targets.append((
            "Puppy 6.1.148 nom",
            "C (KVM nomit)",
            qemu_base_cmd()
            + linux_kvm_extra
            + ["-kernel", str(puppy_kern), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on mitigations=off nosmp panic=-1 quiet"],
            True,
            {0},
        ))

    # 4. Full Linux 7.3.8 kernel in KVM (default & mitigations=off nosmp)
    omarchy_kern = pathlib.Path("/usr/lib/modules/7.3.8-4-omarchy/vmlinuz")
    if omarchy_kern.exists() and os.access(omarchy_kern, os.R_OK):
        targets.append((
            "Linux 7.3.8 def",
            "C (KVM def)",
            qemu_base_cmd()
            + linux_kvm_extra
            + ["-kernel", str(omarchy_kern), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on panic=-1 quiet"],
            True,
            {0},
        ))
        targets.append((
            "Linux 7.3.8 nomit",
            "C (KVM nomit)",
            qemu_base_cmd()
            + linux_kvm_extra
            + ["-kernel", str(omarchy_kern), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on mitigations=off nosmp panic=-1 quiet"],
            True,
            {0},
        ))

    # Extra user-supplied kernels
    for extra in args.linux_kernel:
        ep = pathlib.Path(extra)
        targets.append((
            ep.name[:17],
            "C (KVM)",
            qemu_base_cmd()
            + linux_kvm_extra
            + ["-kernel", str(ep), "-append", "rdinit=/sbin/init console=ttyS0 random.trust_cpu=on panic=-1 quiet"],
            True,
            {0},
        ))

    # 4. Linux 7.3 UML (ARCH=um)
    uml_bin = KERNELS_DIR / "linux.uml"
    if uml_bin.exists():
        uml_cmd = (["taskset", "-c", "0"] if shutil.which("taskset") else []) + [
            str(uml_bin),
            f"mem={GUEST_MEM_MB}M",
            f"initrd={cpio_path}",
            "rdinit=/sbin/init",
            "con=null",
            "con0=fd:0,fd:1",
            "panic=-1",
            "quiet",
        ]
        targets.append(("Linux 7.3 UML", "C (ARCH=um)", uml_cmd, False, {0}))

    # 5. Google gVisor (Systrap & KVM)
    runsc = KERNELS_DIR / "gvisor" / "runsc"
    if runsc.exists():
        bundle = prepare_gvisor_bundle(bench_elf)
        for plat, label in (("systrap", "gVisor systrap"), ("kvm", "gVisor KVM")):
            state_dir = BUILD_BENCH / f"gvisor_state_{plat}"
            if state_dir.exists():
                shutil.rmtree(state_dir)
            state_dir.mkdir(parents=True)
            gcmd = (["taskset", "-c", "0"] if shutil.which("taskset") else []) + [
                str(runsc),
                "--rootless",
                "--ignore-cgroups",
                f"--platform={plat}",
                "--network=none",
                f"--root={state_dir}",
                "run",
                "--bundle",
                str(bundle),
                f"bench_{plat}",
            ]
            targets.append((label, f"Go ({plat})", gcmd, False, {0}))

    if args.only:
        needles = [s.strip().lower() for s in args.only.split(",") if s.strip()]
        targets = [t for t in targets if any(n in t[0].lower() for n in needles)]

    results: list[dict[str, object]] = []
    bench_order = [
        "getpid",
        "uname",
        "clock_gettime",
        "getrandom_16",
        "pipe_64b_rt",
        "pipe2_close",
        "tmpfs_open_rd_cl",
        "brk_4k_touch",
        "mmap_munmap_4k",
    ]

    print(f"Running {len(targets)} Linux-ABI implementations ({bench_elf.stat().st_size} B identical ELF64, TSC={tsc_ghz:.3f} GHz)...\n", flush=True)
    for name, arch_desc, cmd, is_qemu, ok_codes in targets:
        print(f"==> [{name}] ({arch_desc}) ...", end=" ", flush=True)
        try:
            out, wall_ms, guest_kb, tree_kb = run_measured(cmd, is_qemu=is_qemu, timeout_s=60.0, ok_codes=ok_codes)
            klabel, data = parse_bench(out)
            meds = {k: statistics.median(data[k]) for k in bench_order}
            print(
                f"OK  wall={wall_ms:.0f}ms  guest_rss={guest_kb/1024:.1f}MiB  tree_rss={tree_kb/1024:.1f}MiB  getpid={meds['getpid']:.0f}cyc",
                flush=True,
            )
            results.append({
                "name": name,
                "arch": arch_desc,
                "klabel": klabel,
                "wall_ms": wall_ms,
                "guest_kb": guest_kb,
                "tree_kb": tree_kb,
                "is_qemu": is_qemu,
                "meds": meds,
            })
        except Exception as exc:
            print(f"FAILED: {exc}", flush=True)

    if not results:
        return 1

    # Save raw JSON for reproducibility
    (BUILD_BENCH / "results_all.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Summary Table 1: Footprint & Boot-to-Done
    print(f"\n=== Footprint, Peak RSS & Boot-to-Done ({GUEST_MEM_MB} MiB guest RAM, identical ELF64 PID 1) ===")
    h1 = f"{'Implementation':<18} {'Arch':<14} {'Guest RAM RSS':>14} {'Total Tree RSS':>15} {'Boot+Bench':>11} {'Kernel uname'}"
    print(h1)
    print("-" * (len(h1) + 18))
    for r in results:
        g_str = f"{r['guest_kb']/1024:10.1f} MiB" if r["is_qemu"] and r["guest_kb"] > 0 else "       (n/a)  "
        t_str = f"{r['tree_kb']/1024:11.1f} MiB"
        print(f"{r['name']:<18} {r['arch']:<14} {g_str:>14} {t_str:>15} {r['wall_ms']:8.0f} ms  {r['klabel']}")

    # Summary Table 2: Syscall Latency (median cycles/op)
    print("\n=== Syscall Latency (Median Hardware Cycles / op, lower is better) ===")
    short_names = [
        ("getpid", "getpid"),
        ("uname", "uname"),
        ("clock_gettime", "clock"),
        ("getrandom_16", "getrnd"),
        ("pipe_64b_rt", "pipeRW"),
        ("pipe2_close", "pipe2C"),
        ("tmpfs_open_rd_cl", "openRC"),
        ("brk_4k_touch", "brk4K"),
        ("mmap_munmap_4k", "mmap4K"),
    ]
    h2 = f"{'Implementation':<18} " + " ".join(f"{sn:>8}" for _, sn in short_names) + f" {'vs DewOS':>9}"
    print(h2)
    print("-" * len(h2))
    dew_meds = results[0]["meds"]
    for r in results:
        meds = r["meds"]
        gm = 1.0
        for k, _ in short_names:
            gm *= meds[k] / dew_meds[k]
        gm **= 1.0 / len(short_names)
        vals = " ".join(f"{meds[k]:8.0f}" for k, _ in short_names)
        print(f"{r['name']:<18} {vals} {gm:8.2f}x")

    # Summary Table 3: Syscall Latency in nanoseconds (cycles / TSC_GHz)
    print(f"\n=== Syscall Latency (Nanoseconds / op @ {tsc_ghz:.3f} GHz TSC) ===")
    h3 = f"{'Implementation':<18} " + " ".join(f"{sn:>8}" for _, sn in short_names)
    print(h3)
    print("-" * len(h3))
    for r in results:
        meds = r["meds"]
        vals = " ".join(f"{meds[k]/tsc_ghz:8.1f}" for k, _ in short_names)
        print(f"{r['name']:<18} {vals}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
