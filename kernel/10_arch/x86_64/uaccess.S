/* DewOS x86_64 Fast 64-Bit Fault-Guarded Usercopy with SMAP (stac/clac) & .dew_extable
 * Zone 3: Minimal Trusted Assembly TCB.
 * Every user memory access instruction (both 8-byte qword and 1-byte tail) is paired in
 * `.dew_extable` with a fixup label that clears RFLAGS.AC (`clac`) and returns -EFAULT (-14).
 */

.set NEG_EFAULT, -14

.section .text, "ax"
.code64

/* I64 __uaccess_copy_in(dst_kern: USize, src_user: USize, len: U64) */
.global __uaccess_copy_in
__uaccess_copy_in:
    testq %rdx, %rdx
    jz .Lcopy_in_zero
    cmpb $0, x86_has_smap(%rip)
    jz .Lcopy_in_qloop
    stac
.Lcopy_in_qloop:
    cmpq $8, %rdx
    jb .Lcopy_in_bloop_chk
.Lcopy_in_qfault:
    movq (%rsi), %rax
    movq %rax, (%rdi)
    addq $8, %rsi
    addq $8, %rdi
    subq $8, %rdx
    jmp .Lcopy_in_qloop
.Lcopy_in_bloop_chk:
    testq %rdx, %rdx
    jz .Lcopy_in_done
.Lcopy_in_bfault:
    movb (%rsi), %al
    movb %al, (%rdi)
    incq %rsi
    incq %rdi
    decq %rdx
    jnz .Lcopy_in_bfault
.Lcopy_in_done:
    cmpb $0, x86_has_smap(%rip)
    jz .Lcopy_in_zero
    clac
.Lcopy_in_zero:
    xorq %rax, %rax
    ret
.Lcopy_in_fixup:
    cmpb $0, x86_has_smap(%rip)
    jz 1f
    clac
1:
    movq $NEG_EFAULT, %rax
    ret

/* I64 __uaccess_copy_out(dst_user: USize, src_kern: USize, len: U64) */
.global __uaccess_copy_out
__uaccess_copy_out:
    testq %rdx, %rdx
    jz .Lcopy_out_zero
    cmpb $0, x86_has_smap(%rip)
    jz .Lcopy_out_qloop
    stac
.Lcopy_out_qloop:
    cmpq $8, %rdx
    jb .Lcopy_out_bloop_chk
    movq (%rsi), %rax
.Lcopy_out_qfault:
    movq %rax, (%rdi)
    addq $8, %rsi
    addq $8, %rdi
    subq $8, %rdx
    jmp .Lcopy_out_qloop
.Lcopy_out_bloop_chk:
    testq %rdx, %rdx
    jz .Lcopy_out_done
.Lcopy_out_bloop:
    movb (%rsi), %al
.Lcopy_out_bfault:
    movb %al, (%rdi)
    incq %rsi
    incq %rdi
    decq %rdx
    jnz .Lcopy_out_bloop
.Lcopy_out_done:
    cmpb $0, x86_has_smap(%rip)
    jz .Lcopy_out_zero
    clac
.Lcopy_out_zero:
    xorq %rax, %rax
    ret
.Lcopy_out_fixup:
    cmpb $0, x86_has_smap(%rip)
    jz 1f
    clac
1:
    movq $NEG_EFAULT, %rax
    ret

/* I64 __uaccess_zero(dst_user: USize, len: U64) */
.global __uaccess_zero
__uaccess_zero:
    testq %rsi, %rsi
    jz .Lzero_ret_ok
    cmpb $0, x86_has_smap(%rip)
    jz .Lzero_prep
    stac
.Lzero_prep:
    xorq %rax, %rax
.Lzero_qloop:
    cmpq $8, %rsi
    jb .Lzero_bloop_chk
.Lzero_qfault:
    movq %rax, (%rdi)
    addq $8, %rdi
    subq $8, %rsi
    jmp .Lzero_qloop
.Lzero_bloop_chk:
    testq %rsi, %rsi
    jz .Lzero_done
.Lzero_bfault:
    movb %al, (%rdi)
    incq %rdi
    decq %rsi
    jnz .Lzero_bfault
.Lzero_done:
    cmpb $0, x86_has_smap(%rip)
    jz .Lzero_ret_ok
    clac
.Lzero_ret_ok:
    xorq %rax, %rax
    ret
.Lzero_fixup:
    cmpb $0, x86_has_smap(%rip)
    jz 1f
    clac
1:
    movq $NEG_EFAULT, %rax
    ret

/* Exception fixup table: pairs of (fault_ip: U64, fixup_ip: U64) */
.section .dew_extable, "a"
.align 8
    .quad .Lcopy_in_qfault,  .Lcopy_in_fixup
    .quad .Lcopy_in_bfault,  .Lcopy_in_fixup
    .quad .Lcopy_out_qfault, .Lcopy_out_fixup
    .quad .Lcopy_out_bfault, .Lcopy_out_fixup
    .quad .Lzero_qfault,     .Lzero_fixup
    .quad .Lzero_bfault,     .Lzero_fixup
