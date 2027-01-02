set shell := ["bash", "-euo", "pipefail", "-c"]

DEWDROP := env("DEWDROP", "dewdrop")
DEW := env("DEW", "dew")
DEWLINK := env("DEWLINK", "dewlink")
DEWTEST := env("DEWTEST", "dewtest")
DEWFMT := env("DEWFMT", "dewfmt")
CLANG := env("CLANG", "clang")
LD_LLD := env("LD_LLD", "ld.lld")
OBJCOPY := env("OBJCOPY", "llvm-objcopy")
PYTHON := env("PYTHON", "python3")

DEWDROP_ROOT := env("DEWDROP_ROOT", env("HOME") + "/.dewdrop")

default:
    @just --list

# Verify kernel/00_uabi/*.dew constants and struct layouts match host Linux C headers.
check-uabi:
    {{PYTHON}} tools/check_uabi_parity.py

# Verify monotonic 00..90 layer DAG, zero cross-arch imports, zero Zone-1 unsafe, and zero assume.
check-layers:
    {{PYTHON}} tools/check_layers.py

# Formally verify 100% of kernel/ under --prove-strict (0 assume) with JSON proof report audit.
prove-strict:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> Proving Zone-1 pure core (host x86_64, --prove-strict --prove-report=json)"
    mapfile -t core_files < <(grep -v '^[[:space:]]*#' kernel/sources_core.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --prove-only --prove-strict --prove-report=json "${core_files[@]}" 2>&1 \
        | {{PYTHON}} tools/check_prove_report.py "Zone-1 pure core (${#core_files[@]} files)"

    echo "==> Proving full x86_64 kernel (--target=x86_64 --os=none --profile=kernel --prove-strict --prove-report=json)"
    mapfile -t x86_files < <(grep -v '^[[:space:]]*#' kernel/sources_x86_64.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --target=x86_64 --os=none --profile=kernel --prove-only --prove-strict --prove-report=json "${x86_files[@]}" 2>&1 \
        | {{PYTHON}} tools/check_prove_report.py "x86_64 kernel (${#x86_files[@]} files)"

    echo "==> Proving full riscv64 kernel (--target=riscv64 --os=none --profile=kernel --per-hart=tp --prove-strict --prove-report=json)"
    mapfile -t rv_files < <(grep -v '^[[:space:]]*#' kernel/sources_riscv64.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --target=riscv64 --os=none --profile=kernel --per-hart=tp --prove-only --prove-strict --prove-report=json \
        "${rv_files[@]}" "{{DEWDROP_ROOT}}/runtime/foundation/per_hart_scratch.dew" 2>&1 \
        | {{PYTHON}} tools/check_prove_report.py "riscv64 kernel (${#rv_files[@]} files)"

    echo "==> Proving full aarch64 kernel (--target=aarch64 --os=none --profile=kernel --prove-strict --prove-report=json)"
    mapfile -t arm_files < <(grep -v '^[[:space:]]*#' kernel/sources_aarch64.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --target=aarch64 --os=none --profile=kernel --prove-only --prove-strict --prove-report=json "${arm_files[@]}" 2>&1 \
        | {{PYTHON}} tools/check_prove_report.py "aarch64 kernel (${#arm_files[@]} files)"

# Enforce Proof Hardness Tiers (ban vacuous/checkbox proofs and unannotated Zone-1 loops).
audit-proofs:
    {{PYTHON}} tools/audit_proof_hardness.py

# Enforce 5-point // SAFETY: comments on every unsafe block/fn and zero Zone-1 unsafe.
audit-unsafe:
    {{PYTHON}} tools/audit_unsafe.py

# Static lock-rank ordering audit.
audit-locks:
    {{PYTHON}} tools/audit_lock_order.py

# Check Dew formatting across kernel/ and tests/.
fmt-check:
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t files < <(find kernel tests -name '*.dew' | sort)
    for f in "${files[@]}"; do
        {{DEWFMT}} --check "$f"
    done
    echo "  [ok] formatted (${#files[@]} files)"

# Tier 0: Host-native pure-core, property, and audit-script regression tests.
test-unit:
    #!/usr/bin/env bash
    set -euo pipefail
    {{PYTHON}} tests/unit/test_audit_scripts.py
    mapfile -t core_files < <(grep -v '^[[:space:]]*#' kernel/sources_core.txt | grep -v '^[[:space:]]*$')
    for t in tests/unit/*_test.dew; do
        echo "==> dewtest $t"
        {{DEWTEST}} "${core_files[@]}" "$t"
    done
    echo "==> dewtest tests/userspace/dewwm_dewui_core_test.dew"
    {{DEWTEST}} userspace/dewwm/wl_wire.dew userspace/dewwm/layout.dew userspace/dewui/flex.dew tests/userspace/dewwm_dewui_core_test.dew
    echo "==> dewtest tests/userspace/dewterm_fuzz_test.dew (1 MiB VT100/xterm chaos + oracle)"
    {{DEWTEST}} userspace/dewui/font.dew userspace/dewapps/vt_core.dew tests/userspace/dewterm_fuzz_test.dew
    echo "==> dewtest tests/userspace/dash_core_test.dew (dash scheduled-tape core + chaos fuzzer)"
    {{DEWTEST}} userspace/dash/types.dew userspace/dash/arith.dew userspace/dash/pattern.dew userspace/dash/lexer.dew userspace/dash/compile.dew tests/userspace/dash_core_test.dew
    echo "==> dewtest tests/userspace/dash_state_expand_test.dew (dash state + 8-stage expansion)"
    {{DEWTEST}} userspace/dash/types.dew userspace/dash/arith.dew userspace/dash/pattern.dew userspace/dash/lexer.dew userspace/dash/compile.dew userspace/dash/sys.dew userspace/dash/state.dew userspace/dash/expand.dew tests/userspace/dash_state_expand_test.dew

# Tier 1: Host-native simulated-hardware kernel tests via dewtest.
test-sim:
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t core_files < <(grep -v '^[[:space:]]*#' kernel/sources_core.txt | grep -v '^[[:space:]]*$')
    for t in tests/sim/*_test.dew; do
        echo "==> dewtest $t"
        {{DEWTEST}} "${core_files[@]}" "$t"
    done

# Build higher-half x86_64 PVH/Multiboot2 ELF64 kernel and audit binary invariants.
build-x86_64:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/x86_64
    {{PYTHON}} userspace/init/build_initramfs.py --arch x86_64
    mapfile -t x86_files < <(grep -v '^[[:space:]]*#' kernel/sources_x86_64.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --target=x86_64 --os=none --profile=kernel --prove-strict "${x86_files[@]}" > build/x86_64/kernel_dew.o
    {{CLANG}} --target=x86_64-none-elf -ffreestanding -fno-pic -mcmodel=kernel -c kernel/10_arch/x86_64/boot.S -o build/x86_64/boot.o
    {{CLANG}} --target=x86_64-none-elf -ffreestanding -fno-pic -mcmodel=kernel -c kernel/10_arch/x86_64/trap.S -o build/x86_64/trap.o
    {{CLANG}} --target=x86_64-none-elf -ffreestanding -fno-pic -mcmodel=kernel -c kernel/10_arch/x86_64/uaccess.S -o build/x86_64/uaccess.o
    {{LD_LLD}} -T kernel/10_arch/x86_64/linker.ld --nostdlib --gc-sections \
        build/x86_64/boot.o build/x86_64/trap.o build/x86_64/uaccess.o build/x86_64/initramfs_blob.o build/x86_64/kernel_dew.o \
        -o build/dewos-x86_64.elf
    {{PYTHON}} tools/check_elf_kernel.py --arch x86_64 --obj build/x86_64/kernel_dew.o --elf build/dewos-x86_64.elf

# Build RV64 OpenSBI Sv39 ELF64 + flat TFTP .bin kernel and audit binary invariants.
build-riscv64:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/riscv64
    {{PYTHON}} userspace/init/build_initramfs.py --arch riscv64
    mapfile -t rv_files < <(grep -v '^[[:space:]]*#' kernel/sources_riscv64.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --target=riscv64 --os=none --profile=kernel --per-hart=tp --prove-strict \
        "${rv_files[@]}" "{{DEWDROP_ROOT}}/runtime/foundation/per_hart_scratch.dew" > build/riscv64/kernel_dew.o
    {{CLANG}} --target=riscv64-linux-gnu -march=rv64imafd_zicsr_zifencei -mabi=lp64d \
        -c kernel/10_arch/riscv64/boot.S -o build/riscv64/boot.o
    {{CLANG}} --target=riscv64-linux-gnu -march=rv64imafd_zicsr_zifencei -mabi=lp64d \
        -c kernel/10_arch/riscv64/uaccess.S -o build/riscv64/uaccess.o
    {{DEWLINK}} build/riscv64/boot.o build/riscv64/uaccess.o build/riscv64/initramfs_blob.o build/riscv64/kernel_dew.o \
        -o build/dewos-riscv64.elf --target riscv64 --os none --text-base 0x80200000
    {{OBJCOPY}} -O binary build/dewos-riscv64.elf build/dewos-riscv64.bin
    {{PYTHON}} tools/check_elf_kernel.py --arch riscv64 --obj build/riscv64/kernel_dew.o --elf build/dewos-riscv64.elf

# Build AArch64 EL1 QEMU virt ELF64 kernel and audit binary invariants.
build-aarch64:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/aarch64
    {{PYTHON}} userspace/init/build_initramfs.py --arch aarch64
    mapfile -t arm_files < <(grep -v '^[[:space:]]*#' kernel/sources_aarch64.txt | grep -v '^[[:space:]]*$')
    {{DEWDROP}} --target=aarch64 --os=none --profile=kernel --prove-strict "${arm_files[@]}" > build/aarch64/kernel_dew.o
    {{CLANG}} --target=aarch64-none-elf -ffreestanding -c kernel/10_arch/aarch64/boot.S -o build/aarch64/boot.o
    {{CLANG}} --target=aarch64-none-elf -ffreestanding -c kernel/10_arch/aarch64/uaccess.S -o build/aarch64/uaccess.o
    {{LD_LLD}} -T kernel/10_arch/aarch64/linker.ld --nostdlib --gc-sections \
        build/aarch64/boot.o build/aarch64/uaccess.o build/aarch64/initramfs_blob.o build/aarch64/kernel_dew.o \
        -o build/dewos-aarch64.elf
    {{PYTHON}} tools/check_elf_kernel.py --arch aarch64 --obj build/aarch64/kernel_dew.o --elf build/dewos-aarch64.elf

build-all: build-x86_64 build-riscv64 build-aarch64

# Tier 2: Boot kernels in QEMU (requires qemu-system-x86_64 / qemu-system-riscv64).
test-qemu arch="all": build-all
    {{PYTHON}} tools/run_qemu.py --arch {{arch}}

# Exercise real syscalls and check persisted data on both ext2 geometries.
test-regressions: build-all
    {{PYTHON}} tools/test_regressions.py

# Run upstream Linux UABI conformance suite natively on host Linux AND inside DewOS x86_64 QEMU.
test-upstream: build-x86_64
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/upstream
    echo "==> Building and running upstream Linux UABI conformance suite on host Linux x86_64"
    {{CLANG}} -nostdlib -static -fno-builtin -fno-stack-protector -Os \
        tests/upstream/linux_uabi_conformance.c -o build/upstream/linux_uabi_conformance_host
    ./build/upstream/linux_uabi_conformance_host
    echo "==> Building temporary DewOS x86_64 image with upstream conformance /sbin/init"
    {{PYTHON}} userspace/init/build_initramfs.py --arch x86_64 \
        --init-src tests/upstream/linux_uabi_conformance.c \
        --out-dir build/upstream
    {{LD_LLD}} -T kernel/10_arch/x86_64/linker.ld --nostdlib --gc-sections \
        build/x86_64/boot.o build/x86_64/trap.o build/x86_64/uaccess.o \
        build/upstream/initramfs_blob.o build/x86_64/kernel_dew.o \
        -o build/upstream/dewos-upstream-x86_64.elf
    {{PYTHON}} tools/run_qemu.py --arch x86_64 --upstream --elf build/upstream/dewos-upstream-x86_64.elf

# Play 3D DOOM (E1M1 Hangar) interactively in your terminal over DewOS x86_64 + Bochs VGA `/dev/fb0`!
play-doom: build-x86_64
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/play_doom
    {{PYTHON}} tools/mk_ext2_disk.py --out build/test_disk.ext2
    cat <<'EOF' > build/play_doom/doom_launcher.c
    typedef unsigned long u64;
    typedef long i64;
    static inline i64 sc(u64 nr, u64 a0, u64 a1, u64 a2) {
        i64 ret;
        __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
        return ret;
    }
    void launcher_main(void) {
        const char *argv[3] = { "/bin/doom", "--ansi", 0 };
        (void)sc(59, (u64)"/bin/doom", (u64)argv, 0);
        (void)sc(231, 1, 0, 0);
        for (;;) {}
    }
    __asm__(".globl _start\n_start:\n  and $-16, %rsp\n  call launcher_main\n1: jmp 1b\n");
    EOF
    {{PYTHON}} userspace/init/build_initramfs.py --arch x86_64 \
        --init-src build/play_doom/doom_launcher.c \
        --out-dir build/play_doom
    {{LD_LLD}} -T kernel/10_arch/x86_64/linker.ld --nostdlib --gc-sections \
        build/x86_64/boot.o build/x86_64/trap.o build/x86_64/uaccess.o \
        build/play_doom/initramfs_blob.o build/x86_64/kernel_dew.o \
        -o build/play_doom/dewos-doom-x86_64.elf
    if [ -t 0 ]; then
        orig_stty="$(stty -g)"
        trap 'stty "$orig_stty" 2>/dev/null || stty sane' EXIT
        stty raw -echo
    fi
    set +e
    qemu-system-x86_64 \
        -machine q35 \
        -cpu qemu64,+smap,+smep \
        -m 128M \
        -display none \
        -vga std \
        -monitor none \
        -serial stdio \
        -no-reboot \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -drive if=none,file=build/test_disk.ext2,format=raw,id=hd0 \
        -device virtio-blk-pci,disable-legacy=off,drive=hd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,disable-legacy=off,netdev=net0 \
        -kernel build/play_doom/dewos-doom-x86_64.elf
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 33 ]; then
        exit "$rc"
    fi

# Fetch & build upstream ozkl/doomgeneric + Freedoom v0.13.0 ext2 image and smoke-test live on DewOS x86_64!
test-real-doom: build-x86_64
    {{PYTHON}} tools/build_real_doom.py --test-smoke

# Boot unmodified upstream static musl BusyBox 1.35.0 + static-PIE + PT_INTERP dynamic ELF + threads/futex/signals/PTY/ext2 on DewOS x86_64!
test-busybox: build-x86_64
    {{PYTHON}} tools/test_busybox.py

# Launch an interactive BusyBox ash shell inside DewOS x86_64 over serial console + writable /mnt/ext2!
play-shell: build-x86_64
    {{PYTHON}} tools/test_busybox.py --interactive

# Milestone M12: Self-hosted Dew + full DewOS Zone-1 pure core build (`--prove-strict`, SHA-256 byte-identical) inside DewOS x86_64!
test-self-host-smoke: build-x86_64
    {{PYTHON}} tools/test_self_host_smoke.py

# Milestone M12: Boot unmodified Alpine Linux 3.21 dynamic ld-musl-x86_64.so.1 + dynamic /bin/busybox + DT_NEEDED .so + vDSO/clone3/pidfd/AF_UNIX SCM_RIGHTS/accept4/unshare!
test-alpine-dyn: build-x86_64
    {{PYTHON}} tools/test_alpine_dyn.py

# Milestone M13: Live 1280x720 double-buffered WC /dev/fb0 + DRM KMS + renderD128 + Syncobj + VFIO + timerfd + Wayland wire + SO_PEERCRED + SSE2 signal FPU!
test-desktop: build-x86_64
    {{PYTHON}} tools/test_desktop.py

# Launch the live interactive 1280x720 DewOS desktop compositor in a QEMU window!
play-desktop: build-x86_64
    {{PYTHON}} tools/test_desktop.py --interactive

# Milestone M14: Pure-Dew Ring-3 DewWM (Wayland compositor + dwm WM) + DewUI + DewTerm (PTY /bin/sh) + DewMon!
test-dewwm: build-x86_64
    {{PYTHON}} tools/test_dewwm.py

# Build pure-Dew Bash shell (`dash`, zero-AST scheduled tape, --prove-strict, 0 assume).
build-dash:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/dash
    CORE="userspace/dash/types.dew userspace/dash/arith.dew userspace/dash/pattern.dew userspace/dash/lexer.dew userspace/dash/compile.dew"
    ALL="$CORE userspace/dash/sys.dew userspace/dash/state.dew userspace/dash/expand.dew userspace/dash/builtins.dew userspace/dash/exec.dew userspace/dash/main.dew"
    {{DEW}} --target=x86_64 --os=none --prove-only --prove-strict $CORE
    {{DEW}} build --opt release --prove-strict -o build/dash/dash $ALL

# Run full `dash` verification: host unit tests + GNU Bash 5.3 differential suite + live DewOS x86_64 QEMU Ring-3 test!
test-dash: build-x86_64 build-dash
    #!/usr/bin/env bash
    set -euo pipefail
    CORE="userspace/dash/types.dew userspace/dash/arith.dew userspace/dash/pattern.dew userspace/dash/lexer.dew userspace/dash/compile.dew"
    {{DEWTEST}} $CORE tests/userspace/dash_core_test.dew
    {{DEWTEST}} $CORE userspace/dash/sys.dew userspace/dash/state.dew userspace/dash/expand.dew tests/userspace/dash_state_expand_test.dew
    timeout 120s {{PYTHON}} tools/test_dash_differential.py --fuzz 400
    timeout 120s {{PYTHON}} tools/test_dash.py

# Launch an interactive DewOS `dash` Bash shell inside DewOS x86_64 over serial console!
play-dash: build-x86_64 build-dash
    {{PYTHON}} tools/test_dash.py --interactive

# Run 16-core native C in-process fuzzer (4M+ executions) + 1000-script randomized GNU Bash 5.3 differential fuzzer!
fuzz-dash: build-dash
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/dash
    CORE="userspace/dash/types.dew userspace/dash/arith.dew userspace/dash/pattern.dew userspace/dash/lexer.dew userspace/dash/compile.dew"
    {{DEW}} compile --target=x86_64 --os=none --opt release --prove-strict -o build/dash/dash_core.o $CORE
    cc -O2 -Wall -Wextra tools/fuzz_dash_core/fuzz_dash.c build/dash/dash_core.o -o build/dash/fuzz_dash
    timeout 120s build/dash/fuzz_dash 4000000
    timeout 120s {{PYTHON}} tools/test_dash_differential.py --fuzz 1000

# Benchmark DewOS `dash` vs GNU Bash 5.3 across 8 realistic shell workloads.
bench-dash: build-dash
    timeout 120s {{PYTHON}} tools/bench_dash.py

# Launch the live interactive 1280x720 pure-Dew DewWM + DewTerm (`dash`) desktop in QEMU!
play-dewwm: build-x86_64
    {{PYTHON}} tools/test_dewwm.py --interactive

# Milestone M15: Static CT machine-code audit + 16-core OpenSSL 4.1.1 & Zig std.crypto dual-oracle fuzzing + dudect timing tests.
test-crypto:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/fuzz_crypto
    {{DEW}} compile --target=x86_64 --os=none --cpu=x86-64-v3 --opt release --prove-strict --emit-obj \
        -o build/fuzz_crypto/dew_crypto.o \
        userspace/dewcrypto/ct.dew userspace/dewcrypto/sha256.dew userspace/dewcrypto/sha512.dew \
        userspace/dewcrypto/chacha20_poly1305.dew userspace/dewcrypto/x25519.dew userspace/dewcrypto/ed25519.dew \
        userspace/dewcrypto/accel_x86_v3.dew
    {{PYTHON}} tools/audit_ct_asm.py build/fuzz_crypto/dew_crypto.o
    ZIG15="${ZIG15:-/home/jtenner/.local/share/mise/installs/zig/0.15.2/zig}"
    (cd tools/fuzz_crypto_oracle && "$ZIG15" build -Doptimize=ReleaseFast && timeout 180s ./zig-out/bin/dewcrypto-oracle)

# Milestone M15: Pure-Dew TLS 1.3 (RFC 8446) vs live OpenSSL 4.1.1 libssl interop + exhaustive bit-flip/downgrade/DER fuzzer.
test-tls13-oracle:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/fuzz_tls13
    {{DEW}} compile --target=x86_64 --os=none --profile=kernel --opt release --prove-strict --emit-obj \
        -o build/fuzz_tls13/dew_tls13.o \
        userspace/dewcrypto/ct.dew userspace/dewcrypto/sha256.dew userspace/dewcrypto/sha512.dew \
        userspace/dewcrypto/chacha20_poly1305.dew userspace/dewcrypto/x25519.dew userspace/dewcrypto/ed25519.dew \
        userspace/dewtls/tls13.dew
    {{PYTHON}} tools/audit_ct_asm.py build/fuzz_tls13/dew_tls13.o
    gcc -O3 -Wall -Wextra -o build/fuzz_tls13/dewtls-oracle tools/fuzz_tls13_oracle/main.c build/fuzz_tls13/dew_tls13.o -lssl -lcrypto
    timeout 180s ./build/fuzz_tls13/dewtls-oracle

# Milestone M15: Live DewOS x86_64 QEMU VirtIO-Net end-to-end TLS 1.3 HTTPS client (dewfetch.elf) vs OpenSSL 4.1.1!
test-tls13: build-x86_64
    {{PYTHON}} tools/test_tls13.py

# Tier 2 SMP: Boot multi-core QEMU across x86_64 (-smp 4), riscv64 (-smp 2), and aarch64 (-smp 2).
test-smp: build-all
    {{PYTHON}} tools/run_qemu.py --arch x86_64 --smp 4
    {{PYTHON}} tools/run_qemu.py --arch riscv64 --smp 2
    {{PYTHON}} tools/run_qemu.py --arch aarch64 --smp 2

# Play ACTUAL upstream id Software DOOM (ozkl/doomgeneric + Freedoom Phase 1 WAD) live on DewOS x86_64!
play-real-doom: build-x86_64
    #!/usr/bin/env bash
    set -euo pipefail
    {{PYTHON}} tools/build_real_doom.py --extra-init-arg="-ansi" --build-kernel build/real_doom/dewos-real-doom-x86_64.elf
    if [ -t 0 ]; then
        orig_stty="$(stty -g)"
        trap 'stty "$orig_stty" 2>/dev/null || stty sane' EXIT
        stty raw -echo
    fi
    KVM_ARGS=(-cpu qemu64,+smap,+smep)
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        KVM_ARGS=(-enable-kvm -cpu host)
    fi
    set +e
    qemu-system-x86_64 \
        -machine q35 \
        "${KVM_ARGS[@]}" \
        -m 256M \
        -display none \
        -vga std \
        -monitor none \
        -serial stdio \
        -no-reboot \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -drive if=none,file=build/real_doom/doom_disk.ext2,format=raw,id=hd0 \
        -device virtio-blk-pci,disable-legacy=off,drive=hd0 \
        -kernel build/real_doom/dewos-real-doom-x86_64.elf
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 33 ]; then
        exit "$rc"
    fi

# Benchmark identical static ELF64 syscalls on DewOS (QEMU-KVM -cpu host) vs isolated Linux/UML/gVisor.
bench: build-x86_64
    {{PYTHON}} tools/run_bench.py

# Run host Zone-1 exhaustive + 2B-iter (20B checks) native fuzzer + 1B live Ring-3 QEMU-KVM syscall fuzzer.
fuzz: build-x86_64
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t core_files < <(grep -v '^[[:space:]]*#' kernel/sources_core.txt | grep -v '^[[:space:]]*$')
    echo "==> dewtest tests/fuzz/zone1_model_fuzzer_test.dew (5.46M+ exhaustive cases)"
    {{DEWTEST}} "${core_files[@]}" tests/fuzz/zone1_model_fuzzer_test.dew
    {{PYTHON}} tools/run_fuzz.py

# Run all host-available verification, proof, audit, unit/sim test, and ELF build gates.
check-all: check-uabi check-layers prove-strict audit-proofs audit-unsafe audit-locks test-unit test-sim build-all
    @echo "ALL DEWOS CHECKS PASSED"

# Run everything including Tier-2 live multi-arch QEMU Ring-3/U-mode/EL0 boot & syscall tests.
check-full: check-all test-qemu test-regressions
    @echo "ALL DEWOS CHECKS + TRI-ARCH QEMU USERSPACE BOOT PASSED"
