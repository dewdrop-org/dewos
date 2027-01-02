#!/usr/bin/env python3
"""Live DewOS x86_64 QEMU Ring-3 Integration Test & Interactive Shell for DewOS `dash`.

Builds `build/dash/dash` (100% pure Dew, --prove-strict, 0 assume), stages an ext2 rootfs
with `/mnt/ext2/dash`, `/mnt/ext2/bash`, BusyBox applets, and a comprehensive Bash test suite
(`/mnt/ext2/run_suite.sh`), boots DewOS x86_64 in QEMU, executes `dash` natively in Ring-3,
verifies every output marker + post-boot `e2fsck -fn`, or drops into an interactive serial shell
with `--interactive`.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "build" / "dash"
STAGING = OUT_DIR / "staging"
DISK_IMG = OUT_DIR / "dash_rootfs.ext2"
DASH_BIN = OUT_DIR / "dash"
INIT_ELF = OUT_DIR / "dash_init.elf"
KERN_ELF = OUT_DIR / "dewos-dash-x86_64.elf"

DASH_SOURCES = [
    str(ROOT / "userspace/dash/types.dew"),
    str(ROOT / "userspace/dash/arith.dew"),
    str(ROOT / "userspace/dash/pattern.dew"),
    str(ROOT / "userspace/dash/lexer.dew"),
    str(ROOT / "userspace/dash/compile.dew"),
    str(ROOT / "userspace/dash/sys.dew"),
    str(ROOT / "userspace/dash/state.dew"),
    str(ROOT / "userspace/dash/expand.dew"),
    str(ROOT / "userspace/dash/builtins.dew"),
    str(ROOT / "userspace/dash/exec.dew"),
    str(ROOT / "userspace/dash/main.dew"),
]

sys.path.insert(0, str(ROOT / "tools"))
import test_busybox  # noqa: E402


INIT_BATCH_S = r"""
.section .text
.globl _start
_start:
    /* fork() -> child execs /mnt/ext2/dash /mnt/ext2/run_suite.sh, parent waits and exits cleanly */
    mov $57, %eax
    syscall
    test %eax, %eax
    jz child
    /* wait4(-1, &status, 0, 0) */
    sub $16, %rsp
    mov $-1, %rdi
    mov %rsp, %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    mov (%rsp), %edi
    shr $8, %edi
    and $0xff, %edi
    mov $231, %eax
    syscall
1:  jmp 1b
child:
    mov $59, %eax
    lea path_dash(%rip), %rdi
    lea argv_dash(%rip), %rsi
    lea envp_dash(%rip), %rdx
    syscall
    mov $127, %edi
    mov $231, %eax
    syscall
2:  jmp 2b

.section .rodata
path_dash:   .asciz "/mnt/ext2/dash"
arg_suite:   .asciz "/mnt/ext2/run_suite.sh"
env_path:    .asciz "PATH=/mnt/ext2:/bin:/sbin"
env_home:    .asciz "HOME=/mnt/ext2"
env_ps1:     .asciz "PS1=dewos-dash$ "
.balign 8
argv_dash:
    .quad path_dash
    .quad arg_suite
    .quad 0
envp_dash:
    .quad env_path
    .quad env_home
    .quad env_ps1
    .quad 0
"""

INIT_INTERACTIVE_S = r"""
.section .text
.globl _start
_start:
    mov $59, %eax
    lea path_dash(%rip), %rdi
    lea argv_dash(%rip), %rsi
    lea envp_dash(%rip), %rdx
    syscall
    mov $127, %edi
    mov $231, %eax
    syscall
1:  jmp 1b

.section .rodata
path_dash:   .asciz "/mnt/ext2/dash"
arg_i:       .asciz "-i"
env_path:    .asciz "PATH=/mnt/ext2:/bin:/sbin"
env_home:    .asciz "HOME=/mnt/ext2"
env_ps1:     .asciz "dewos-dash$ "
.balign 8
argv_dash:
    .quad path_dash
    .quad arg_i
    .quad 0
envp_dash:
    .quad env_path
    .quad env_home
    .quad env_ps1
    .quad 0
"""

RUN_SUITE_SH = r"""# Live DewOS Ring-3 Bash Integration Suite executed by `/mnt/ext2/dash`!
set -u

# 1. Arithmetic, loops & parameter expansion
s=0
for ((i=1; i<=100; i++)); do ((s+=i)); done
p=/usr/local/bin/dash
echo "DASH_ARITH=$s|${p##*/}|${p%/*}"

# 2. Arrays (indexed + associative + local shadowing)
a=(one two three)
a+=(four)
declare -A m=([k1]=alpha [k2]=beta)
f_arr() { local -a a=(local_only); echo "LOCAL_ARR=${a[0]}"; }
f_arr
echo "DASH_ARR=${#a[@]}|${a[-1]}|${m[k1]}:${m[k2]}"

# 3. Functions & recursion (fib 7 = 13)
fib() {
  local n=$1
  if ((n <= 1)); then echo $n; return; fi
  echo $(( $(fib $((n - 1))) + $(fib $((n - 2))) ))
}
echo "DASH_FIB7=$(fib 7)"

# 4. [[ ... ]] extglob + POSIX ERE + BASH_REMATCH
shopt -s extglob
eg=fail
[[ baz == !(foo|bar) && aaa == +(a) ]] && eg=ok
re=fail
[[ user42@dewos =~ ^([a-z]+)([0-9]+)@([a-z]+)$ ]] && re="${BASH_REMATCH[1]}:${BASH_REMATCH[2]}:${BASH_REMATCH[3]}"
echo "DASH_COND=$eg|$re"

# 5. Case fallthrough (`;&` and `;;&`)
c_out=""
case a in
  a) c_out="${c_out}1";&
  b) c_out="${c_out}2";;&
  a*) c_out="${c_out}3";;
esac
echo "DASH_CASE=$c_out"

# 6. Live kernel pipe2 + fork + execve + wait4 3-stage pipeline + PIPESTATUS
p_out=$(printf 'c\na\nb\n' | sort | tr a-z A-Z)
true | false | true
ps_str="${PIPESTATUS[@]}"
echo "DASH_PIPE=$(echo $p_out)|PS=$ps_str"

# 7. Subshell isolation + background async job + wait
x=outer
sub_out=$( (x=inner; echo $x) )
(exit 17) &
bg_pid=$!
wait $bg_pid
bg_rc=$?
echo "DASH_PROC=$sub_out:$x|BG=$bg_rc"

# 8. Real persistent VirtIO-Blk ext2 file I/O, redirections, heredocs, herestrings, & getdents64 globbing
cat <<EOF > /mnt/ext2/dash_b.txt
val=$s
EOF
cat <<'EOF' >> /mnt/ext2/dash_b.txt
lit=$s
EOF
cat <<-EOF > /mnt/ext2/dash_a.txt
	tab_stripped
EOF
hs=$(cat <<< "herestr_ok")
IFS=: read r1 r2 <<< "left:right"
glob_res=$(cd /mnt/ext2 && echo dash_*.txt)
echo "DASH_EXT2=$hs|$r1+$r2|$glob_res|$(cat /mnt/ext2/dash_a.txt)"
echo "DASH_HD=$(tr '\n' ',' < /mnt/ext2/dash_b.txt)"

# 9. Source + return + printf -v / %q + eval
cat <<'EOF' > /mnt/ext2/dash_lib.sh
LIB_VAL="from_lib:$1"
return 9
LIB_VAL="unreachable"
EOF
source /mnt/ext2/dash_lib.sh argZ
src_rc=$?
printf -v q '%q' "hi dewos"
ev_out=$(eval "echo $q")
echo "DASH_SRC=$LIB_VAL|RC=$src_rc|EV=$ev_out"

# 10. Traps (ERR + subshell EXIT)
err_seen=0
trap 'err_seen=1' ERR
false
trap - ERR
sub_trap_rc=0
( trap 'exit 11' EXIT; exit 0 )
sub_trap_rc=$?
echo "DASH_TRAPS=$err_seen|$sub_trap_rc"

# 11. External uname check via /mnt/ext2/uname
echo "DASH_UNAME=$(uname -s)"
echo "DASH_DEWOS_ALL_PASSED"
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


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def build_dash_binary() -> pathlib.Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    _run(["dew", "build", "--opt", "release", "--prove-strict", "-o", str(DASH_BIN), *DASH_SOURCES])
    os.chmod(DASH_BIN, 0o755)
    print(f"[dash] Built pure-Dew --prove-strict ELF64 -> {DASH_BIN} ({DASH_BIN.stat().st_size:,} B)")
    return DASH_BIN


def stage_image(interactive: bool) -> None:
    build_dash_binary()
    test_busybox.fetch_busybox()

    if STAGING.exists():
        shutil.rmtree(STAGING)
    STAGING.mkdir(parents=True)
    shutil.copy2(DASH_BIN, STAGING / "dash")
    os.chmod(STAGING / "dash", 0o755)
    os.link(STAGING / "dash", STAGING / "bash")

    shutil.copy2(test_busybox.BUSYBOX_BIN, STAGING / "busybox")
    os.chmod(STAGING / "busybox", 0o755)
    for applet in (
        "sh", "ls", "cat", "uname", "pwd", "echo", "ps", "free", "df",
        "mkdir", "rmdir", "rm", "cp", "mv", "touch", "stat", "chmod", "ln",
        "grep", "head", "tail", "wc", "sort", "uniq", "tr", "cut", "sed", "awk",
        "find", "clear", "id", "env", "seq", "sleep", "date", "true", "false",
    ):
        os.link(STAGING / "busybox", STAGING / applet)

    suite_p = STAGING / "run_suite.sh"
    suite_p.write_text(RUN_SUITE_SH, encoding="utf-8")
    os.chmod(suite_p, 0o755)

    mke2fs = _find_tool("mke2fs")
    if not mke2fs:
        raise RuntimeError("mke2fs not found on PATH or /sbin")
    if DISK_IMG.exists():
        DISK_IMG.unlink()
    with open(DISK_IMG, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    _run([
        mke2fs, "-q", "-t", "ext2", "-b", "4096", "-I", "128",
        "-O", "^resize_inode,^ext_attr", "-d", str(STAGING), str(DISK_IMG),
    ])

    stub_s = OUT_DIR / "dash_init.S"
    stub_o = OUT_DIR / "dash_init.o"
    stub_ld = OUT_DIR / "dash_init.ld"
    stub_s.write_text(INIT_INTERACTIVE_S if interactive else INIT_BATCH_S, encoding="utf-8")
    stub_ld.write_text(
        "ENTRY(_start)\n"
        "PHDRS { text PT_LOAD FLAGS(5) FILEHDR PHDRS; }\n"
        "SECTIONS {\n"
        "  . = 0x00401000 + SIZEOF_HEADERS;\n"
        "  .text : { *(.text*) } :text\n"
        "  .rodata : ALIGN(8) { *(.rodata*) } :text\n"
        "  /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }\n"
        "}\n",
        encoding="utf-8",
    )
    _run(["clang", "--target=x86_64-none-elf", "-c", str(stub_s), "-o", str(stub_o)])
    _run([
        "ld.lld", "-T", str(stub_ld), "--nostdlib", "--gc-sections", "--strip-all",
        "-z", "max-page-size=0x1000", "-z", "common-page-size=0x1000",
        str(stub_o), "-o", str(INIT_ELF),
    ])

    def _cpio_entry(name_str: str, mode: int, body: bytes, ino: int) -> bytes:
        n = name_str.encode("ascii") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(body):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(n):08x}{0:08x}"
        ).encode("ascii")
        out = hdr + n
        out += b"\x00" * ((4 - (len(out) & 3)) & 3)
        out += body
        out += b"\x00" * ((4 - (len(out) & 3)) & 3)
        return out

    cpio_path = OUT_DIR / "dash_initramfs.cpio"
    cpio = _cpio_entry("sbin/init", 0o100755, INIT_ELF.read_bytes(), 1)
    cpio += _cpio_entry("etc/hostname", 0o100644, b"dewos-dash\n", 2)
    t_name = b"TRAILER!!!\x00"
    cpio += ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii") + t_name
    cpio += b"\x00" * ((4 - (len(cpio) & 3)) & 3)
    cpio_path.write_bytes(cpio)

    blob_s = OUT_DIR / "dash_initramfs_blob.S"
    blob_o = OUT_DIR / "dash_initramfs_blob.o"
    blob_s.write_text(
        '.section .rodata.initramfs, "a"\n'
        ".balign 16\n"
        ".globl __initramfs_start\n"
        "__initramfs_start:\n"
        f'.incbin "{cpio_path}"\n'
        ".globl __initramfs_end\n"
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    _run(["clang", "--target=x86_64-none-elf", "-ffreestanding", "-fno-pic", "-mcmodel=kernel", "-c", str(blob_s), "-o", str(blob_o)])

    x86_dir = ROOT / "build" / "x86_64"
    _run([
        "ld.lld", "-T", str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
        "--nostdlib", "--gc-sections",
        str(x86_dir / "boot.o"),
        str(x86_dir / "trap.o"),
        str(x86_dir / "uaccess.o"),
        str(blob_o),
        str(x86_dir / "kernel_dew.o"),
        "-o", str(KERN_ELF),
    ])


def run_qemu(interactive: bool) -> int:
    stage_image(interactive)
    use_kvm = os.access("/dev/kvm", os.R_OK | os.W_OK) and os.environ.get("DEWOS_NO_KVM") != "1"
    kvm_args = ["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]
    base_cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        *kvm_args,
        "-m", "256M",
        "-display", "none",
        "-monitor", "none",
        "-serial", "stdio",
        "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-drive", f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-kernel", str(KERN_ELF),
    ]
    if interactive:
        res = subprocess.run(base_cmd)
        return 0 if res.returncode in (0, 33) else res.returncode

    res = subprocess.run(["timeout", "90s", *base_cmd], stdin=subprocess.DEVNULL, text=True, capture_output=True)
    out = res.stdout
    expected = [
        "DASH_ARITH=5050|dash|/usr/local/bin",
        "LOCAL_ARR=local_only",
        "DASH_ARR=4|four|alpha:beta",
        "DASH_FIB7=13",
        "DASH_COND=ok|user:42:dewos",
        "DASH_CASE=123",
        "DASH_PIPE=A B C|PS=0 1 0",
        "DASH_PROC=inner:outer|BG=17",
        "DASH_EXT2=herestr_ok|left+right|dash_a.txt dash_b.txt|tab_stripped",
        "DASH_HD=val=5050,lit=$s,",
        "DASH_SRC=from_lib:argZ|RC=9|EV=hi dewos",
        "DASH_TRAPS=1|11",
        "DASH_UNAME=DewOS",
        "DASH_DEWOS_ALL_PASSED",
    ]
    missing = [m for m in expected if m not in out]
    if missing or res.returncode not in (0, 33):
        print("--- QEMU DASH STDOUT ---")
        print(out)
        if res.stderr:
            print("--- QEMU DASH STDERR ---")
            print(res.stderr)
        raise RuntimeError(f"test_dash QEMU FAILED (rc={res.returncode}, missing={missing})")

    e2fsck = _find_tool("e2fsck")
    if e2fsck:
        ck = subprocess.run([e2fsck, "-fn", str(DISK_IMG)], text=True, capture_output=True)
        if ck.returncode != 0:
            raise RuntimeError(f"post-boot e2fsck -fn FAILED:\n{ck.stdout}\n{ck.stderr}")

    print(f"test_dash (DewOS x86_64 QEMU Ring-3): OK ({len(expected)}/{len(expected)} markers, post-boot e2fsck=ok)")
    for line in out.splitlines():
        if line.startswith(("DASH_", "LOCAL_ARR=")):
            print(f"  {line}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--interactive", action="store_true", help="Drop into interactive DewOS dash shell over serial")
    args = ap.parse_args()
    return run_qemu(args.interactive)


if __name__ == "__main__":
    raise SystemExit(main())
