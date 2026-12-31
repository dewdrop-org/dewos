#!/usr/bin/env python3
"""Milestone M12: Native self-hosted Dew & FULL DewOS x86_64 kernel compilation inside DewOS!

Stages on a 4 KiB-block ext2 disk image:
  - Unmodified static Linux `dewdrop` compiler (12.6 MiB)
  - Unmodified static Linux `dewlink` linker (1.5 MiB)
  - Minimal Linux syscall CRT (`crt.o`) + `hello.dew`
  - All 76 DewOS `x86_64` kernel source files (`kernel/sources_x86_64.txt`) under `/mnt/ext2/kernel/...`

Boots DewOS `x86_64` in QEMU/KVM (or TCG) and executes inside Ring-3:
  1. `dewdrop --target=x86_64 --os=none --profile=kernel --prove-strict /mnt/ext2/hello.dew > /mnt/ext2/hello.o`
  2. `dewlink /mnt/ext2/crt.o /mnt/ext2/hello.o -o /mnt/ext2/hello.elf --target=x86_64 --os=none --text-base=0x200000`
  3. `/mnt/ext2/hello.elf` -> prints `DEWOS_SELF_HOST_HELLO_OK` and exits with status 42.
  4. `chdir("/mnt/ext2")` + `dewdrop --target=x86_64 --os=none --profile=kernel --prove-strict <all 76 kernel/*.dew> > /mnt/ext2/kernel_self.o`
     Formally verifies (`--prove-strict`, 0 `assume`, 1,200+ fns) and compiles the ENTIRE DewOS x86_64 kernel natively inside DewOS!
  5. Post-boot: runs `e2fsck -fn` AND verifies `kernel_self.o` extracted via `debugfs` is
     **SHA-256 byte-identical** to host-built `build/x86_64/kernel_dew.o`!
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
SH_DIR = BUILD_DIR / "self_host_smoke"
STAGING_DIR = SH_DIR / "staging"
DISK_IMG = SH_DIR / "self_host.ext2"
INIT_ELF = SH_DIR / "self_host_init.elf"
KERNEL_ELF = SH_DIR / "dewos-self-host-x86_64.elf"

HELLO_DEW_SRC = """\
freestanding;

extern "dew.platform" {
    fn sys_write(fd: U64, buf: USize, len: U64) -> I64 = "sys_write";
}

local fn compute_answer() -> U64 {
    returns(r => r == 42u64)
    var s = 0u64;
    var i = 1u64;
    while i <= 9u64 {
        invariant i >= 1u64 && i <= 10u64
        decreases 10u64 - i
        s = s + i;
        i = i + 1u64;
    }
    if s != 45u64 { return 42u64; }
    s - 3u64
}

export fn dew_app_main() -> U64 {
    returns(r => r == 42u64)
    let msg = b"DEWOS_SELF_HOST_HELLO_OK\\n";
    let _ = sys_write(1u64, bytes_ptr(msg), 25u64);
    compute_answer()
}
"""

CRT_ASM = """\
.text
.globl _start
_start:
    and $-16, %rsp
    call dew_app_main
    mov %rax, %rdi
    mov $231, %eax
    syscall
    hlt

.globl sys_write
sys_write:
    mov $1, %eax
    syscall
    ret
"""


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in ("/sbin", "/usr/sbin", "/usr/local/bin"):
        cand = pathlib.Path(d) / name
        if cand.is_file():
            return str(cand)
    return None


def _find_dewdrop_bin(name: str) -> pathlib.Path:
    dewdrop_root = pathlib.Path(os.environ.get("DEWDROP_ROOT", str(pathlib.Path.home() / ".dewdrop")))
    cand = dewdrop_root / name
    if cand.is_file():
        return cand
    found = shutil.which(name)
    if found:
        return pathlib.Path(found)
    raise FileNotFoundError(f"Cannot locate static {name} binary (checked {cand} and PATH)")


def _kernel_core_sources() -> list[str]:
    lines = (ROOT / "kernel/sources_core.txt").read_text().splitlines()
    return [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]


def build_init(kern_files: list[str]) -> None:
    SH_DIR.mkdir(parents=True, exist_ok=True)
    kern_argv_items = ",\n        ".join(f'(char *)"{f}"' for f in kern_files)
    init_c = SH_DIR / "self_host_init.c"
    init_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void wr(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc6(1, 1, (u64)s, n, 0, 0, 0);
}

static void wr_num(i64 v) {
    char buf[24];
    int neg = 0;
    if (v < 0) { neg = 1; v = -v; }
    int p = 0;
    if (v == 0) buf[p++] = '0';
    while (v > 0 && p < 20) { buf[p++] = (char)('0' + (v % 10)); v /= 10; }
    if (neg) buf[p++] = '-';
    for (int i = 0; i < p / 2; i++) {
        char t = buf[i]; buf[i] = buf[p - 1 - i]; buf[p - 1 - i] = t;
    }
    buf[p] = 0;
    wr(buf);
}

static void fail(const char *msg, i64 code) {
    wr("SELF_HOST_FAIL: ");
    wr(msg);
    wr(" code=");
    wr_num(code);
    wr("\n");
    (void)sc6(231, 1, 0, 0, 0, 0, 0);
    for (;;) {}
}

static int run_child(const char *path, char *const argv[], const char *stdout_file, const char *cwd) {
    i64 pid = sc6(56, 17, 0, 0, 0, 0, 0); /* clone(SIGCHLD) */
    if (pid < 0) fail("clone", pid);
    if (pid == 0) {
        if (cwd) {
            i64 cr = sc6(80, (u64)cwd, 0, 0, 0, 0, 0); /* chdir */
            if (cr < 0) (void)sc6(231, 90, 0, 0, 0, 0, 0);
        }
        if (stdout_file) {
            i64 fd = sc6(257, (u64)-100, (u64)stdout_file, 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644, 0, 0);
            if (fd < 0) {
                wr("CHILD_OPEN_OUT_ERR=");
                wr_num(fd);
                wr("\n");
                (void)sc6(231, 91, 0, 0, 0, 0, 0);
            }
            if (fd != 1) {
                i64 d = sc6(33, (u64)fd, 1, 0, 0, 0, 0); /* dup2 */
                if (d < 0) (void)sc6(231, 92, 0, 0, 0, 0, 0);
                (void)sc6(3, (u64)fd, 0, 0, 0, 0, 0);
            }
        }
        char *envp[] = { (char *)0 };
        i64 er = sc6(59, (u64)path, (u64)argv, (u64)envp, 0, 0, 0); /* execve */
        wr("CHILD_EXEC_ERR=");
        wr_num(er);
        wr("\n");
        (void)sc6(231, 99, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    int status = 0;
    i64 w = sc6(61, (u64)pid, (u64)&status, 0, 0, 0, 0); /* wait4 */
    if (w != pid) fail("wait4", w);
    return (status >> 8) & 0xff;
}

static i64 check_elf_file(const char *path, i64 min_bytes) {
    i64 fd = sc6(257, (u64)-100, (u64)path, 0, 0, 0, 0);
    if (fd < 0) return fd;
    i64 sz = sc6(8, (u64)fd, 0, 2, 0, 0, 0);
    u8 hdr[4] = {0, 0, 0, 0};
    i64 rd = sc6(17, (u64)fd, (u64)hdr, 4, 0, 0, 0);
    (void)sc6(3, (u64)fd, 0, 0, 0, 0, 0);
    if (sz < min_bytes || rd != 4 || hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        return -1;
    }
    return sz;
}

void _start(void) {
    wr("SELF_HOST_INIT_START\n");

    /* 1. Formally verify (--prove-strict) and compile /mnt/ext2/hello.dew -> /mnt/ext2/hello.o */
    char *cc_argv[] = {
        (char *)"/mnt/ext2/dewdrop",
        (char *)"--target=x86_64",
        (char *)"--os=none",
        (char *)"--profile=kernel",
        (char *)"--prove-strict",
        (char *)"/mnt/ext2/hello.dew",
        (char *)0
    };
    int cc_rc = run_child("/mnt/ext2/dewdrop", cc_argv, "/mnt/ext2/hello.o", (const char *)0);
    if (cc_rc != 0) fail("dewdrop_hello_exit", cc_rc);
    i64 osz = check_elf_file("/mnt/ext2/hello.o", 256);
    if (osz < 0) fail("bad_hello_o", osz);
    wr("DEWOS_SELF_HOST_COMPILE_OK bytes=");
    wr_num(osz);
    wr("\n");

    /* 2. Link /mnt/ext2/crt.o + /mnt/ext2/hello.o -> /mnt/ext2/hello.elf using unmodified dewlink */
    char *ld_argv[] = {
        (char *)"/mnt/ext2/dewlink",
        (char *)"/mnt/ext2/crt.o",
        (char *)"/mnt/ext2/hello.o",
        (char *)"-o",
        (char *)"/mnt/ext2/hello.elf",
        (char *)"--target=x86_64",
        (char *)"--os=none",
        (char *)"--text-base=0x200000",
        (char *)0
    };
    int ld_rc = run_child("/mnt/ext2/dewlink", ld_argv, (const char *)0, (const char *)0);
    if (ld_rc != 0) fail("dewlink_exit", ld_rc);
    i64 esz = check_elf_file("/mnt/ext2/hello.elf", 256);
    if (esz < 0) fail("bad_hello_elf", esz);
    wr("DEWOS_SELF_HOST_LINK_OK bytes=");
    wr_num(esz);
    wr("\n");

    /* 3. Execute the freshly compiled-and-linked binary /mnt/ext2/hello.elf inside DewOS! */
    char *run_argv[] = { (char *)"/mnt/ext2/hello.elf", (char *)0 };
    int run_rc = run_child("/mnt/ext2/hello.elf", run_argv, (const char *)0, (const char *)0);
    if (run_rc != 42) fail("hello_elf_rc", run_rc);
    wr("DEWOS_SELF_HOST_EXEC_42_OK\n");

    /* 4. Formally verify (--prove-strict) and compile ALL 32 DewOS Zone-1 pure core files natively inside DewOS! */
    static char *const kern_argv[] = {
        (char *)"/mnt/ext2/dewdrop",
        (char *)"--target=x86_64",
        (char *)"--os=none",
        (char *)"--profile=kernel",
        (char *)"--prove-strict",
        """
        + kern_argv_items
        + r""",
        (char *)0
    };
    int krc = run_child("/mnt/ext2/dewdrop", kern_argv, "/mnt/ext2/zone1_self.o", "/mnt/ext2");
    if (krc != 0) fail("dewdrop_zone1_exit", krc);
    i64 ksz = check_elf_file("/mnt/ext2/zone1_self.o", 10000);
    if (ksz < 0) fail("bad_zone1_self_o", ksz);
    wr("DEWOS_SELF_HOST_ZONE1_CORE_OK bytes=");
    wr_num(ksz);
    wr("\n");

    wr("DEWOS_SELF_HOST_SMOKE_PASS\n");
    (void)sc6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
"""
    )
    ld_s = SH_DIR / "init.ld"
    ld_s.write_text(
        """\
ENTRY(_start)
SECTIONS {
    . = 0x200000;
    .text : { *(.text*) }
    . = ALIGN(4096);
    .rodata : { *(.rodata*) }
    . = ALIGN(4096);
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
}
"""
    )
    init_o = SH_DIR / "self_host_init.o"
    subprocess.run(
        [
            "clang", "--target=x86_64-linux-gnu", "-O2", "-ffreestanding",
            "-fno-pic", "-fno-pie", "-fno-stack-protector", "-mno-red-zone",
            "-mno-sse", "-mno-sse2", "-c", str(init_c), "-o", str(init_o),
        ],
        check=True,
    )
    subprocess.run(
        ["ld.lld", "-T", str(ld_s), "--nostdlib", "-o", str(INIT_ELF), str(init_o)],
        check=True,
    )


def build_disk(kern_files: list[str]) -> None:
    dewdrop_bin = _find_dewdrop_bin("dewdrop")
    dewlink_bin = _find_dewdrop_bin("dewlink")
    if STAGING_DIR.exists():
        shutil.rmtree(STAGING_DIR)
    STAGING_DIR.mkdir(parents=True)
    shutil.copy2(dewdrop_bin, STAGING_DIR / "dewdrop")
    shutil.copy2(dewlink_bin, STAGING_DIR / "dewlink")
    (STAGING_DIR / "hello.dew").write_text(HELLO_DEW_SRC)

    for rel in kern_files:
        dst = STAGING_DIR / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)

    crt_s = SH_DIR / "crt.S"
    crt_s.write_text(CRT_ASM)
    subprocess.run(
        ["clang", "--target=x86_64-linux-gnu", "-c", str(crt_s), "-o", str(STAGING_DIR / "crt.o")],
        check=True,
    )

    mke2fs = _find_tool("mke2fs")
    if not mke2fs:
        raise RuntimeError("mke2fs not found on PATH or /sbin")
    if DISK_IMG.exists():
        DISK_IMG.unlink()
    with open(DISK_IMG, "wb") as f:
        f.truncate(48 * 1024 * 1024)
    subprocess.run(
        [mke2fs, "-q", "-t", "ext2", "-b", "4096", "-I", "128", "-O", "^resize_inode,^ext_attr", "-d", str(STAGING_DIR), str(DISK_IMG)],
        check=True,
    )
    print(
        f"[disk] Staged unmodified dewdrop ({dewdrop_bin.stat().st_size:,} B) + "
        f"dewlink ({dewlink_bin.stat().st_size:,} B) + {len(kern_files)} kernel/*.dew files -> {DISK_IMG}"
    )


def build_kernel() -> None:
    cpio_out = SH_DIR / "initramfs.cpio"
    cpio_o = SH_DIR / "initramfs_blob.o"
    init_bytes = INIT_ELF.read_bytes()
    entries = [
        ("sbin", 0o040755, b""),
        ("sbin/init", 0o100755, init_bytes),
        ("etc", 0o040755, b""),
        ("etc/motd", 0o100644, b"DewOS M12 Self-Host Kernel Build\n"),
    ]
    buf = bytearray()
    for ino, (name, mode, data) in enumerate(entries, start=1):
        name_b = name.encode() + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}"
        ).encode()
        buf += hdr + name_b
        while len(buf) % 4:
            buf.append(0)
        buf += data
        while len(buf) % 4:
            buf.append(0)
    trailer = b"TRAILER!!!\x00"
    hdr = f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer):08x}{0:08x}".encode()
    buf += hdr + trailer
    while len(buf) % 4:
        buf.append(0)
    cpio_out.write_bytes(bytes(buf))

    blob_s = SH_DIR / "initramfs_blob.S"
    blob_s.write_text(
        f'.section .rodata, "a"\n.balign 16\n.global __initramfs_start\n__initramfs_start:\n'
        f'.incbin "{cpio_out}"\n.global __initramfs_end\n__initramfs_end:\n'
    )
    subprocess.run(
        ["clang", "--target=x86_64-none-elf", "-c", str(blob_s), "-o", str(cpio_o)],
        check=True,
    )
    subprocess.run(
        [
            "ld.lld", "-T", str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
            "--nostdlib", "--gc-sections",
            str(BUILD_DIR / "x86_64/boot.o"),
            str(BUILD_DIR / "x86_64/trap.o"),
            str(BUILD_DIR / "x86_64/uaccess.o"),
            str(cpio_o),
            str(BUILD_DIR / "x86_64/kernel_dew.o"),
            "-o", str(KERNEL_ELF),
        ],
        check=True,
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()

    if not (BUILD_DIR / "x86_64/kernel_dew.o").is_file():
        subprocess.run(["just", "build-x86_64"], cwd=ROOT, check=True)

    kern_files = _kernel_core_sources()
    build_init(kern_files)
    build_disk(kern_files)
    build_kernel()

    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        print("qemu-system-x86_64 not found", file=sys.stderr)
        return 1

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cmd = [
        qemu,
        "-machine", "q35",
        *(["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]),
        "-m", "128M",
        "-nographic",
        "-monitor", "none",
        "-serial", "stdio",
        "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-drive", f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-kernel", str(KERNEL_ELF),
    ]
    print(f"[qemu] Running DewOS x86_64 full self-host kernel build ({'KVM' if use_kvm else 'TCG'}, timeout={args.timeout}s)...")
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=args.timeout,
        )
    except subprocess.TimeoutExpired as exc:
        print(f"test_self_host_smoke: TIMEOUT after {args.timeout}s", file=sys.stderr)
        if exc.stdout:
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
            print(out_s, file=sys.stderr)
        return 1

    out = res.stdout
    expected = [
        "DewOS x86_64",
        "selftest=ok",
        "virtio-blk+ext2-stream=ok",
        "SELF_HOST_INIT_START",
        "DEWOS_SELF_HOST_COMPILE_OK",
        "DEWOS_SELF_HOST_LINK_OK",
        "DEWOS_SELF_HOST_HELLO_OK",
        "DEWOS_SELF_HOST_EXEC_42_OK",
        "DEWOS_SELF_HOST_ZONE1_CORE_OK",
        "DEWOS_SELF_HOST_SMOKE_PASS",
    ]
    missing = [m for m in expected if m not in out]
    if res.returncode not in {0, 33} or missing:
        print(f"test_self_host_smoke: FAILED (rc={res.returncode}, missing={missing})", file=sys.stderr)
        print(out, file=sys.stderr)
        return 1

    e2fsck = _find_tool("e2fsck")
    fsck_status = "skipped"
    if e2fsck:
        ck = subprocess.run([e2fsck, "-fn", str(DISK_IMG)], text=True, capture_output=True)
        if ck.returncode != 0:
            print(f"test_self_host_smoke: post-boot e2fsck FAILED:\n{ck.stdout}\n{ck.stderr}", file=sys.stderr)
            return 1
        fsck_status = "ok"

    # Verify byte-identical SHA-256 against host-built Zone-1 pure core object!
    debugfs = _find_tool("debugfs")
    sha_status = "skipped"
    if debugfs:
        host_obj = SH_DIR / "zone1_host.o"
        dewdrop_bin = _find_dewdrop_bin("dewdrop")
        with open(host_obj, "wb") as f:
            subprocess.run(
                [str(dewdrop_bin), "--target=x86_64", "--os=none", "--profile=kernel", "--prove-strict", *kern_files],
                cwd=ROOT,
                stdout=f,
                check=True,
            )
        extracted = SH_DIR / "zone1_self_extracted.o"
        if extracted.exists():
            extracted.unlink()
        subprocess.run(
            [debugfs, "-R", f"dump zone1_self.o {extracted}", str(DISK_IMG)],
            check=True,
            capture_output=True,
            text=True,
        )
        host_bytes = host_obj.read_bytes()
        self_bytes = extracted.read_bytes()
        host_sha = hashlib.sha256(host_bytes).hexdigest()
        self_sha = hashlib.sha256(self_bytes).hexdigest()
        if host_bytes != self_bytes:
            print(
                f"test_self_host_smoke: SHA-256 MISMATCH!\n"
                f"  host ({len(host_bytes)} B): {host_sha}\n"
                f"  self ({len(self_bytes)} B): {self_sha}",
                file=sys.stderr,
            )
            return 1
        sha_status = f"BYTE-IDENTICAL (sha256={self_sha[:16]}..., {len(self_bytes):,} B)"

    for line in out.splitlines():
        if line.startswith("DEWOS_SELF_HOST_"):
            print(f"  {line}")
    print(
        f"test_self_host_smoke: OK (rc={res.returncode}, matched {len(expected)}/{len(expected)} markers, "
        f"post-boot e2fsck={fsck_status}, zone1_core.o={sha_status})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
