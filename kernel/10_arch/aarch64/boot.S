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
    /* Install 16-byte aligned 64 KiB boot stack */
    adrp x3, __boot_stack_top
    add  x3, x3, :lo12:__boot_stack_top
    mov  sp, x3

    /* Install 2 KiB-aligned EL1 exception vector table */
    adrp x0, _arm64_vectors
    add  x0, x0, :lo12:_arm64_vectors
    msr  vbar_el1, x0
    isb

    /* Jump to Dew kernel entry kmain(dtb_phys, 0) */
    mov x0, x19
    mov x1, xzr
    bl kmain

3:
    wfe
    b 3b

.section .text, "ax"
.global arch_arm64_irq_save
.type arch_arm64_irq_save, @function
arch_arm64_irq_save:
    mrs x0, daif
    msr daifset, #2             /* Mask IRQ (bit 1 of daifset) */
    ret

.global arch_arm64_irq_restore
.type arch_arm64_irq_restore, @function
arch_arm64_irq_restore:
    msr daif, x0
    ret

.global arch_arm64_tlbi_va
.type arch_arm64_tlbi_va, @function
arch_arm64_tlbi_va:
    ubfx x0, x0, #12, #44
    dsb ishst
    tlbi vaae1is, x0
    dsb ish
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
    b _arm64_trap_unhandled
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

_arm64_trap_unhandled:
    b arch_arm64_psci_off

.section .bss.stack, "aw", @nobits
.balign 16
__boot_stack:
    .space 65536
__boot_stack_top:
