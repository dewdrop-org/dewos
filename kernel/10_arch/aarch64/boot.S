/* Layer 10 (aarch64) — Zone 3 Minimal Trusted Assembly Boot & Privilege Shim.
 * Target: QEMU virt / EL1 kernel loaded at 0x40080000.
 * Zeroes .bss, sets 64 KiB EL1 stack, calls Dew `kmain(dtb_phys, 0)`,
 * and exposes minimal DAIF IRQ / TLBI / PSCI HVC shims.
 */

.section .text.boot, "ax"
.global _start
.type _start, @function
_start:
    /* Mask all async exceptions (DAIF) during early boot */
    msr daifset, #0xf
    mov x19, x0                 /* Preserve DTB physical address in x19 */

    /* Zero .bss */
    adrp x1, __bss_start
    add  x1, x1, :lo12:__bss_start
    adrp x2, __bss_end
    add  x2, x2, :lo12:__bss_end
1:
    cmp x1, x2
    b.hs 2f
    str xzr, [x1], #8
    b 1b
2:
    /* Select SP_EL1 (EL1h) and install 16-byte aligned 64 KiB boot stack */
    msr  spsel, #1
    adrp x3, __boot_stack_top
    add  x3, x3, :lo12:__boot_stack_top
    mov  sp, x3

    /* Install 2 KiB-aligned EL1 exception vector table */
    adrp x0, _arm64_vectors
    add  x0, x0, :lo12:_arm64_vectors
    msr  vbar_el1, x0
    /* Enable EL0/EL1 FP/ASIMD (CPACR_EL1.FPEN = 0b11) for Linux AArch64 EL0 ABI */
    mov  x0, #(3 << 20)
    msr  cpacr_el1, x0
    isb

    /* Jump to Dew kernel entry kmain(dtb_phys, 0) */
    mov x0, x19
    mov x1, xzr
    bl kmain

3:
    wfe
    b 3b

.section .text, "ax"
.global arch_arm64_tlbi_va
.type arch_arm64_tlbi_va, @function
arch_arm64_tlbi_va:
    ubfx x0, x0, #12, #44
    dsb ishst
    tlbi vaae1is, x0
    dsb ish
    isb
    ret

.global arch_arm64_enable_mmu
.type arch_arm64_enable_mmu, @function
arch_arm64_enable_mmu:
    movz x1, #0xff00; movk x1, #0x0044, lsl #16
    msr  mair_el1, x1
    movz x1, #0x3519
    movk x1, #0x0080, lsl #16
    movk x1, #0x0002, lsl #32
    msr  tcr_el1, x1
    msr  ttbr0_el1, x0
    isb
    tlbi vmalle1is
    dsb  ish
    isb
    mrs  x1, sctlr_el1
    movz x2, #0x1005
    orr  x1, x1, x2
    bic  x1, x1, #0x2
    bic  x1, x1, #(1 << 19)
    msr  sctlr_el1, x1
    isb
    ret

.global arch_arm64_write_ttbr0
.type arch_arm64_write_ttbr0, @function
arch_arm64_write_ttbr0:
    dsb  ishst
    msr  ttbr0_el1, x0
    isb
    tlbi vmalle1is
    dsb  ish
    isb
    ret

.global arch_arm64_psci_off
.type arch_arm64_psci_off, @function
arch_arm64_psci_off:
    msr daifset, #0xf
    movz x0, #0x0008
    movk x0, #0x8400, lsl #16   /* PSCI_0_2_FN_SYSTEM_OFF = 0x84000008 */
    hvc #0
1:
    wfe
    b 1b

/* 2 KiB-aligned EL1 exception vector table (16 entries x 128 bytes) */
.balign 2048
.global _arm64_vectors
_arm64_vectors:
    /* 0x000..0x180: Current EL with SP0 */
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    /* 0x200..0x380: Current EL with SPx (EL1h) */
    .balign 128
    b _arm64_el1h_sync
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    /* 0x400..0x580: Lower EL using AArch64 */
    .balign 128
    b _arm64_el0_sync
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    /* 0x600..0x780: Lower EL using AArch32 */
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128
    b _arm64_trap_unhandled
    .balign 128

_arm64_el1h_sync:
    sub sp, sp, #176
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    str x18,      [sp, #144]
    mrs x3,  spsr_el1
    str x3,       [sp, #152]
    stp x29, x30, [sp, #160]

    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    bl  k_arm64_trap_handler
    msr elr_el1, x0

    ldp x29, x30, [sp, #160]
    ldr x3,       [sp, #152]
    msr spsr_el1, x3
    ldr x18,      [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #176
    eret

_arm64_el0_sync:
    sub sp, sp, #288
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    str x18,      [sp, #144]
    mrs x9,  spsr_el1
    str x9,       [sp, #152]
    mrs x10, elr_el1
    str x10,      [sp, #160]
    stp x29, x30, [sp, #176]
    stp x19, x20, [sp, #192]
    stp x21, x22, [sp, #208]
    stp x23, x24, [sp, #224]
    stp x25, x26, [sp, #240]
    stp x27, x28, [sp, #256]
    mrs x9,  sp_el0
    str x9,       [sp, #272]

    /* Dispatch EL0 SVC (EC == 0x15) or EL0 Data Abort (EC == 0x24 -> CoW handler) */
    mrs x9, esr_el1
    lsr x9, x9, #26
    cmp x9, #0x15
    b.eq .Larm64_el0_svc
    cmp x9, #0x24
    b.ne _arm64_trap_unhandled
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    bl  k_arm64_trap_handler
    str x0, [sp, #160]
    b   .Larm64_el0_ret

.Larm64_el0_svc:
    /* Save user x5 (a5) and live syscall frame ptr, then marshal (x8=nr, x0..x4=a0..a4) -> k_syscall_entry */
    adrp x9, saved_arm64_a5
    add  x9, x9, :lo12:saved_arm64_a5
    str  x5, [x9]
    adrp x9, saved_arm64_syscall_frame
    add  x9, x9, :lo12:saved_arm64_syscall_frame
    mov  x10, sp
    str  x10, [x9]
    mov x5, x4
    mov x4, x3
    mov x3, x2
    mov x2, x1
    mov x1, x0
    mov x0, x8
    bl  k_syscall_entry
    str x0, [sp, #0]

.Larm64_el0_ret:
    ldr x9,       [sp, #272]
    msr sp_el0,   x9
    ldp x27, x28, [sp, #256]
    ldp x25, x26, [sp, #240]
    ldp x23, x24, [sp, #224]
    ldp x21, x22, [sp, #208]
    ldp x19, x20, [sp, #192]
    ldp x29, x30, [sp, #176]
    ldr x10,      [sp, #160]
    msr elr_el1,  x10
    ldr x9,       [sp, #152]
    msr spsr_el1, x9
    ldr x18,      [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #288
    eret

/* Drop EL1 -> EL0 via eret: arch_arm64_enter_userspace(entry: x0, user_sp: x1) */
.global arch_arm64_enter_userspace
.type arch_arm64_enter_userspace, @function
arch_arm64_enter_userspace:
    msr sp_el0, x1
    msr elr_el1, x0
    mov x2, #0x3c0                  /* EL0t with DAIF masked */
    msr spsr_el1, x2
    /* Reset SP_EL1 to __boot_stack_top so kmain/execve never leak kernel stack frames */
    adrp x2, __boot_stack_top
    add  x2, x2, :lo12:__boot_stack_top
    mov  sp, x2
    ic  iallu
    dsb ish
    isb
    /* Scrub ALL 31 GPRs before EL0 entry to prevent kernel register leaks */
    mov x0,  xzr; mov x1,  xzr; mov x2,  xzr; mov x3,  xzr; mov x4,  xzr; mov x5,  xzr
    mov x6,  xzr; mov x7,  xzr; mov x8,  xzr; mov x9,  xzr; mov x10, xzr; mov x11, xzr
    mov x12, xzr; mov x13, xzr; mov x14, xzr; mov x15, xzr; mov x16, xzr; mov x17, xzr
    mov x18, xzr; mov x19, xzr; mov x20, xzr; mov x21, xzr; mov x22, xzr; mov x23, xzr
    mov x24, xzr; mov x25, xzr; mov x26, xzr; mov x27, xzr; mov x28, xzr; mov x29, xzr
    mov x30, xzr
    eret

.global arch_arm64_syscall_arg5
.type arch_arm64_syscall_arg5, @function
arch_arm64_syscall_arg5:
    adrp x0, saved_arm64_a5
    add  x0, x0, :lo12:saved_arm64_a5
    ldr  x0, [x0]
    ret

.globl arch_arm64_set_tls
arch_arm64_set_tls:
    msr tpidr_el0, x0
    ret

.globl arch_arm64_get_tls
arch_arm64_get_tls:
    mrs x0, tpidr_el0
    ret

.global arch_arm64_syscall_frame_ptr
.type arch_arm64_syscall_frame_ptr, @function
arch_arm64_syscall_frame_ptr:
    adrp x0, saved_arm64_syscall_frame
    add  x0, x0, :lo12:saved_arm64_syscall_frame
    ldr  x0, [x0]
    ret

.global arch_arm64_icache_sync
.type arch_arm64_icache_sync, @function
arch_arm64_icache_sync:
    dsb ish
    ic  iallu
    dsb ish
    isb
    ret

/* PSCI_0_2_FN64_CPU_ON(target_mpidr=x0, entry_pa=x1, ctx_id=x2) -> I64 */
.global arch_arm64_psci_cpu_on
.type arch_arm64_psci_cpu_on, @function
arch_arm64_psci_cpu_on:
    mov x3, x2
    mov x2, x1
    mov x1, x0
    movz x0, #0x0003
    movk x0, #0xC400, lsl #16
    hvc #0
    ret

.global _arm64_ap_entry
.type _arm64_ap_entry, @function
_arm64_ap_entry:
    msr daifset, #0xf
    msr spsel, #1
    and x1, x0, #15
    lsl x1, x1, #12
    adrp x2, __arm64_ap_stacks
    add  x2, x2, :lo12:__arm64_ap_stacks
    add  x2, x2, x1
    add  sp, x2, #4096
    adrp x1, _arm64_vectors
    add  x1, x1, :lo12:_arm64_vectors
    msr  vbar_el1, x1
    mov  x1, #(3 << 20)
    msr  cpacr_el1, x1
    isb
    bl k_arm64_ap_main
1:  wfe
    b 1b

_arm64_trap_unhandled:
    b arch_arm64_psci_off

.global arch_arm64_fpu_save
arch_arm64_fpu_save:
    stp q0, q1, [x0, #0]; stp q2, q3, [x0, #32]; stp q4, q5, [x0, #64]; stp q6, q7, [x0, #96]
    stp q8, q9, [x0, #128]; stp q10, q11, [x0, #160]; stp q12, q13, [x0, #192]; stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]; stp q18, q19, [x0, #288]; stp q20, q21, [x0, #320]; stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]; stp q26, q27, [x0, #416]; stp q28, q29, [x0, #448]; stp q30, q31, [x0, #480]
    mrs x1, fpcr; str w1, [x0, #512]; mrs x2, fpsr; str w2, [x0, #516]; ret

.global arch_arm64_fpu_restore
arch_arm64_fpu_restore:
    ldp q0, q1, [x0, #0]; ldp q2, q3, [x0, #32]; ldp q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    ldp q8, q9, [x0, #128]; ldp q10, q11, [x0, #160]; ldp q12, q13, [x0, #192]; ldp q14, q15, [x0, #224]
    ldp q16, q17, [x0, #256]; ldp q18, q19, [x0, #288]; ldp q20, q21, [x0, #320]; ldp q22, q23, [x0, #352]
    ldp q24, q25, [x0, #384]; ldp q26, q27, [x0, #416]; ldp q28, q29, [x0, #448]; ldp q30, q31, [x0, #480]
    ldr w1, [x0, #512]; msr fpcr, x1; ldr w2, [x0, #516]; msr fpsr, x2; ret

.section .bss.stack, "aw", @nobits
.balign 8
saved_arm64_a5:
    .space 8
.balign 8
saved_arm64_syscall_frame:
    .space 8
.balign 16
__boot_stack:
    .space 65536
__boot_stack_top:
.balign 16
__arm64_ap_stacks:
    .space 65536
