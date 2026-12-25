/* DewOS x86_64 Fault-Guarded Usercopy with .dew_extable Entries
 * Zone 3: Minimal Trusted Assembly TCB.
 * Every user memory access instruction is paired in `.dew_extable` with a fixup
 * label returning -EFAULT (-14).
 */

.set NEG_EFAULT, -14

.section .text, "ax"
.code64

/* I64 __uaccess_copy_in(dst_kern: USize, src_user: USize, len: U64)
 * Caller MUST have already verified `cm_access_ok_strict_u64(src_user, len, USER_VA_MAX_X86_64)`.
 * Returns 0 on success, -EFAULT (-14) if a page fault hits any user read.
 */
.global __uaccess_copy_in
__uaccess_copy_in:
    testq %rdx, %rdx
    jz 2f
1:
.Lcopy_in_fault:
    movb (%rsi), %al
    movb %al, (%rdi)
    incq %rsi
    incq %rdi
    decq %rdx
    jnz 1b
2:
    xorq %rax, %rax
    ret
.Lcopy_in_fixup:
    movq $NEG_EFAULT, %rax
    ret

/* I64 __uaccess_copy_out(dst_user: USize, src_kern: USize, len: U64) */
.global __uaccess_copy_out
__uaccess_copy_out:
    testq %rdx, %rdx
    jz 2f
1:
    movb (%rsi), %al
.Lcopy_out_fault:
    movb %al, (%rdi)
    incq %rsi
    incq %rdi
    decq %rdx
    jnz 1b
2:
    xorq %rax, %rax
    ret
.Lcopy_out_fixup:
    movq $NEG_EFAULT, %rax
    ret

/* I64 __uaccess_zero(dst_user: USize, len: U64) */
.global __uaccess_zero
__uaccess_zero:
    testq %rsi, %rsi
    jz 2f
    xorb %al, %al
1:
.Lzero_fault:
    movb %al, (%rdi)
    incq %rdi
    decq %rsi
    jnz 1b
2:
    xorq %rax, %rax
    ret
.Lzero_fixup:
    movq $NEG_EFAULT, %rax
    ret

/* Exception fixup table: pairs of (fault_ip: U64, fixup_ip: U64) */
.section .dew_extable, "a"
.align 8
    .quad .Lcopy_in_fault,  .Lcopy_in_fixup
    .quad .Lcopy_out_fault, .Lcopy_out_fixup
    .quad .Lzero_fault,     .Lzero_fixup
