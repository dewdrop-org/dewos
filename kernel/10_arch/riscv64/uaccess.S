/* DewOS RV64 Fast 64-Bit Fault-Guarded Usercopy (sstatus.SUM bracketed)
 * Zone 3: Minimal Trusted Assembly TCB.
 */

.set SSTATUS_SUM, (1 << 18)
.set NEG_EFAULT, -14

.section .text, "ax"

/* I64 __uaccess_copy_in(dst_kern: USize, src_user: USize, len: U64) */
.globl __uaccess_copy_in
.type __uaccess_copy_in, @function
__uaccess_copy_in:
    beqz a2, 4f
    li t1, SSTATUS_SUM
    csrs sstatus, t1
    or t2, a0, a1
    andi t2, t2, 7
    bnez t2, 2f
1:
    li t3, 8
    bltu a2, t3, 2f
.Lrv_copy_in_qfault:
    ld t0, 0(a1)
    sd t0, 0(a0)
    addi a1, a1, 8
    addi a0, a0, 8
    addi a2, a2, -8
    j 1b
2:
    beqz a2, 3f
.Lrv_copy_in_bfault:
    lbu t0, 0(a1)
    sb t0, 0(a0)
    addi a1, a1, 1
    addi a0, a0, 1
    addi a2, a2, -1
    bnez a2, .Lrv_copy_in_bfault
3:
    csrc sstatus, t1
4:
    li a0, 0
    ret
.Lrv_copy_in_fixup:
    li t1, SSTATUS_SUM
    csrc sstatus, t1
    li a0, NEG_EFAULT
    ret

/* I64 __uaccess_copy_out(dst_user: USize, src_kern: USize, len: U64) */
.globl __uaccess_copy_out
.type __uaccess_copy_out, @function
__uaccess_copy_out:
    beqz a2, 4f
    li t1, SSTATUS_SUM
    csrs sstatus, t1
    or t2, a0, a1
    andi t2, t2, 7
    bnez t2, 2f
1:
    li t3, 8
    bltu a2, t3, 2f
    ld t0, 0(a1)
.Lrv_copy_out_qfault:
    sd t0, 0(a0)
    addi a1, a1, 8
    addi a0, a0, 8
    addi a2, a2, -8
    j 1b
2:
    beqz a2, 3f
.Lrv_copy_out_bloop:
    lbu t0, 0(a1)
.Lrv_copy_out_bfault:
    sb t0, 0(a0)
    addi a1, a1, 1
    addi a0, a0, 1
    addi a2, a2, -1
    bnez a2, .Lrv_copy_out_bloop
3:
    csrc sstatus, t1
4:
    li a0, 0
    ret
.Lrv_copy_out_fixup:
    li t1, SSTATUS_SUM
    csrc sstatus, t1
    li a0, NEG_EFAULT
    ret

/* I64 __uaccess_zero(dst_user: USize, len: U64) */
.globl __uaccess_zero
.type __uaccess_zero, @function
__uaccess_zero:
    beqz a1, 4f
    li t1, SSTATUS_SUM
    csrs sstatus, t1
    andi t2, a0, 7
    bnez t2, 2f
1:
    li t3, 8
    bltu a1, t3, 2f
.Lrv_zero_qfault:
    sd zero, 0(a0)
    addi a0, a0, 8
    addi a1, a1, -8
    j 1b
2:
    beqz a1, 3f
.Lrv_zero_bfault:
    sb zero, 0(a0)
    addi a0, a0, 1
    addi a1, a1, -1
    bnez a1, .Lrv_zero_bfault
3:
    csrc sstatus, t1
4:
    li a0, 0
    ret
.Lrv_zero_fixup:
    li t1, SSTATUS_SUM
    csrc sstatus, t1
    li a0, NEG_EFAULT
    ret

/* Exception fixup table: pairs of (fault_ip: U64, fixup_ip: U64) */
.section .dew_extable, "a"
.balign 8
.globl __start_dew_extable
__start_dew_extable:
    .quad .Lrv_copy_in_qfault,  .Lrv_copy_in_fixup
    .quad .Lrv_copy_in_bfault,  .Lrv_copy_in_fixup
    .quad .Lrv_copy_out_qfault, .Lrv_copy_out_fixup
    .quad .Lrv_copy_out_bfault, .Lrv_copy_out_fixup
    .quad .Lrv_zero_qfault,     .Lrv_zero_fixup
    .quad .Lrv_zero_bfault,     .Lrv_zero_fixup
.globl __stop_dew_extable
__stop_dew_extable:
