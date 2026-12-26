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
check-full: check-all test-qemu
    @echo "ALL DEWOS CHECKS + TRI-ARCH QEMU USERSPACE BOOT PASSED"
