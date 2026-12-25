/* Layer 10 (aarch64) — Zone 3 Fault-Guarded Userspace Copy with `.dew_extable`.
 * Implements `__uaccess_copy_in`, `__uaccess_copy_out`, and `__uaccess_zero`.
 * Returns 0 on success or -14 (-EFAULT) when a Data Abort redirects to fixup.
 */

.section .text, "ax"

/* I64 __uaccess_copy_in(dst_kern: x0, src_user: x1, len: x2) */
.global __uaccess_copy_in
.type __uaccess_copy_in, @function
__uaccess_copy_in:
    cbz x2, 2f
1:
.Larm_copy_in_fault:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne 1b
2:
    mov x0, #0
    ret
.Larm_copy_in_fixup:
    mov x0, #-14
    ret

/* I64 __uaccess_copy_out(dst_user: x0, src_kern: x1, len: x2) */
.global __uaccess_copy_out
.type __uaccess_copy_out, @function
__uaccess_copy_out:
    cbz x2, 2f
1:
    ldrb w3, [x1], #1
.Larm_copy_out_fault:
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne 1b
2:
    mov x0, #0
    ret
.Larm_copy_out_fixup:
    mov x0, #-14
    ret

/* I64 __uaccess_zero(dst_user: x0, len: x1) */
.global __uaccess_zero
.type __uaccess_zero, @function
__uaccess_zero:
    cbz x1, 2f
1:
.Larm_zero_fault:
    strb wzr, [x0], #1
    subs x1, x1, #1
    b.ne 1b
2:
    mov x0, #0
    ret
.Larm_zero_fixup:
    mov x0, #-14
    ret

.section .dew_extable, "a"
.balign 8
    .quad .Larm_copy_in_fault,  .Larm_copy_in_fixup
    .quad .Larm_copy_out_fault, .Larm_copy_out_fixup
    .quad .Larm_zero_fault,     .Larm_zero_fixup
