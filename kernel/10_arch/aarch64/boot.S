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
    lsr x0, x0, #12
    dsb ishst
    tlbi vaae1is, x0
    dsb ish
    isb
    ret

.global arch_arm64_psci_off
.type arch_arm64_psci_off, @function
arch_arm64_psci_off:
    movz x0, #0x0008
    movk x0, #0x8400, lsl #16   /* PSCI_0_2_FN_SYSTEM_OFF = 0x84000008 */
    hvc #0
    wfe
    ret

.section .bss.stack, "aw", @nobits
.balign 16
__boot_stack:
    .space 65536
__boot_stack_top:
