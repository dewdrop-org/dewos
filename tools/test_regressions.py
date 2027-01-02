"""Boot the syscall tests, then verify the ext2 namespace, bytes and metadata.

Run with `just test-regressions`, or after building use
`python3 tools/test_regressions.py x86_64` to select a single target.
"""

import os
import platform
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from run_qemu import ROOT, _find_tool, boot_command, ensure_ext2_disk

OUT = ROOT / "build" / "regressions"


def populate(root: Path) -> None:
    # A failed O_TRUNC must release each of the 64 distinct stream slots.
    for index in range(64):
        (root / f"dir{index:02d}").mkdir()
    (root / "dir00" / ("longname" * 7)).write_bytes(b"old")


def native() -> None:
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return
    OUT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=OUT) as tmp:
        root = Path(tmp)
        populate(root)
        exe = root / "native"
        subprocess.run([os.getenv("CLANG", "clang"), "-DHOST", "-nostdlib", "-static",
                        "-fno-builtin", "-fno-stack-protector", "-Oz",
                        "tests/upstream/syscall_regressions.c", "-o", exe], check=True)
        print("Checking syscall expectations on native Linux", flush=True)
        subprocess.run([exe], cwd=root, check=True, timeout=15)


def link(arch: str) -> Path:
    obj = ROOT / "build" / arch
    dest = OUT / arch
    subprocess.run([sys.executable, "userspace/init/build_initramfs.py", "--arch", arch,
                    "--init-src", "tests/upstream/syscall_regressions.c",
                    "--init-only", "--out-dir", dest], check=True)
    elf = dest / "kernel.elf"
    objs = [obj / "boot.o", obj / "uaccess.o", dest / "initramfs_blob.o", obj / "kernel_dew.o"]
    if arch == "riscv64":
        subprocess.run([os.getenv("DEWLINK", "dewlink"), *objs, "-o", elf, "--target", arch,
                        "--os", "none", "--text-base", "0x80200000"], check=True)
    else:
        if arch == "x86_64":
            objs.insert(1, obj / "trap.o")
        subprocess.run([os.getenv("LD_LLD", "ld.lld"), "-T", f"kernel/10_arch/{arch}/linker.ld",
                        "--nostdlib", "--gc-sections", *objs, "-o", elf], check=True)
    return elf


def check(arch: str, elf: Path, small: bool) -> bool:
    disk = elf.parent / ("small.img" if small else "large.img")
    if small:
        ensure_ext2_disk(disk)
    else:
        with disk.open("wb") as f:
            f.truncate(8 << 20)
        with TemporaryDirectory() as tmp:
            populate(Path(tmp))
            subprocess.run([_find_tool("mke2fs") or "mke2fs", "-q", "-F", "-t", "ext2",
                            "-b", "4096", "-d", tmp, "-O",
                            "^metadata_csum,^64bit,^dir_index,^extent", disk], check=True)
    cmd, codes, _, _ = boot_command(arch, disk, elf, 1, network=False)
    try:
        boot = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=30)
    except subprocess.TimeoutExpired as exc:
        print(f"{arch} {disk.name} timed out", (exc.stdout or b"").decode(errors="replace"))
        return False
    ok = boot.returncode in codes and "syscall regressions passed" in boot.stdout
    if not small:
        ok &= "stream cleanup exercised" in boot.stdout
    if not ok:
        print(f"{arch} {disk.name} exited with {boot.returncode}\n{boot.stdout}")
    debugfs = _find_tool("debugfs") or "debugfs"
    if small:
        # Keep the boundary test meaningful if the fixture or allocator changes.
        blocks = subprocess.run([debugfs, "-R", "blocks /item4", disk],
                                capture_output=True, text=True, timeout=10)
        if blocks.returncode or not any(b.isdecimal() and int(b) >= 16 for b in blocks.stdout.split()):
            print(f"{arch} {disk.name} /item4 did not reach block 16")
            ok = False
    # A consistent inode tree alone does not prove the data reached the device.
    expected = {f"item{i}": bytes([c]) for i, c in enumerate(b"ABCDEF")}
    expected.update(data=b"\0Z", same=b"S", source=b"X", target=b"Y", replaced=b"A", after=b"N", later=b"L")
    for name, payload in expected.items():
        r = subprocess.run([debugfs, "-R", f"cat /{name}", disk], capture_output=True, timeout=10)
        if r.returncode or r.stdout != payload:
            print(f"{arch} {disk.name} /{name} expected {payload!r}, got {r.stdout!r}")
            ok = False
    listing = subprocess.run([debugfs, "-R", "ls -p /", disk],
                             capture_output=True, text=True, timeout=10)
    names = {row.split("/")[5] for row in listing.stdout.splitlines() if row.count("/") >= 6}
    stale = {"before", "unlinked", "replacement", "probe"} & names
    if listing.returncode or stale or not expected.keys() <= names:
        print(f"{arch} {disk.name} unexpected directory listing\n{listing.stdout}")
        ok = False
    fsck = subprocess.run([_find_tool("e2fsck") or "e2fsck", "-fn", disk], capture_output=True, text=True, timeout=10)
    if fsck.returncode:
        print(fsck.stdout, fsck.stderr)
        ok = False
    print(f"{arch} {disk.name} regressions {'passed' if ok else 'FAILED'}", flush=True)
    return ok


if __name__ == "__main__":
    native()
    success = True
    for target in sys.argv[1:] or ["x86_64", "riscv64", "aarch64"]:
        kernel = link(target)
        for small_image in (True, False):
            try:
                success &= check(target, kernel, small_image)
            except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
                print(f"{target} {('small' if small_image else 'large')} image failed: {exc}")
                success = False
    sys.exit(0 if success else 1)
