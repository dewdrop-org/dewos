/* Layer 10 (aarch64) — Zone 3 Fast 64-Bit Fault-Guarded Userspace Copy with `.dew_extable`.
 * Implements `__uaccess_copy_in`, `__uaccess_copy_out`, and `__uaccess_zero`.
 * Checks 8-byte pointer alignment before using 64-bit ldr/str so early MMU-off (Device-nGnRnE)
 * copies never trigger alignment faults. Returns 0 on success or -14 (-EFAULT) on Data Abort.
 */

.section .text, "ax"

/* I64 __uaccess_copy_in(dst_kern: x0, src_user: x1, len: x2) */
.global __uaccess_copy_in
.type __uaccess_copy_in, @function
__uaccess_copy_in:
    cbz x2, 4f
    orr x4, x0, x1
    tst x4, #7
    b.ne 2f
1:
    cmp x2, #8
    b.lo 2f
.Larm_copy_in_qfault:
    ldr x3, [x1], #8
    str x3, [x0], #8
    sub x2, x2, #8
    b 1b
2:
    cbz x2, 4f
.Larm_copy_in_bfault:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne .Larm_copy_in_bfault
4:
    mov x0, #0
    ret
.Larm_copy_in_fixup:
    mov x0, #-14
    ret

/* I64 __uaccess_copy_out(dst_user: x0, src_kern: x1, len: x2) */
.global __uaccess_copy_out
.type __uaccess_copy_out, @function
__uaccess_copy_out:
    cbz x2, 4f
    orr x4, x0, x1
    tst x4, #7
    b.ne 2f
1:
    cmp x2, #8
    b.lo 2f
    ldr x3, [x1], #8
.Larm_copy_out_qfault:
    str x3, [x0], #8
    sub x2, x2, #8
    b 1b
2:
    cbz x2, 4f
3:
    ldrb w3, [x1], #1
.Larm_copy_out_bfault:
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne 3b
4:
    mov x0, #0
    ret
.Larm_copy_out_fixup:
    mov x0, #-14
    ret

/* I64 __uaccess_zero(dst_user: x0, len: x1) */
.global __uaccess_zero
.type __uaccess_zero, @function
__uaccess_zero:
    cbz x1, 4f
    tst x0, #7
    b.ne 2f
1:
    cmp x1, #8
    b.lo 2f
.Larm_zero_qfault:
    str xzr, [x0], #8
    sub x1, x1, #8
    b 1b
2:
    cbz x1, 4f
.Larm_zero_bfault:
    strb wzr, [x0], #1
    subs x1, x1, #1
    b.ne .Larm_zero_bfault
4:
    mov x0, #0
    ret
.Larm_zero_fixup:
    mov x0, #-14
    ret

.section .dew_extable, "a"
.balign 8
    .quad .Larm_copy_in_qfault,  .Larm_copy_in_fixup
    .quad .Larm_copy_in_bfault,  .Larm_copy_in_fixup
    .quad .Larm_copy_out_qfault, .Larm_copy_out_fixup
    .quad .Larm_copy_out_bfault, .Larm_copy_out_fixup
    .quad .Larm_zero_qfault,     .Larm_zero_fixup
    .quad .Larm_zero_bfault,     .Larm_zero_fixup
