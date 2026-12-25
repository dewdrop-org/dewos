/* DewOS RV64 OpenSBI S-Mode Boot Shim & Trap Entry (0x80200000)
 * Zone 3: Minimal Trusted Assembly TCB (QEMU virt & StarFive VisionFive 2 compatible).
 */

.section .text.boot, "ax"
.globl _start
.type _start, @function
_start:
    /* Mask S-mode interrupts (sstatus.SIE = 0, sie = 0) and clear tp before per-hart bind */
    csrci sstatus, 2
    csrw sie, zero
    mv tp, zero

    /* Preserve OpenSBI entry args: s0 = hartid (a0), s1 = dtb_addr (a1) */
    mv s0, a0
    mv s1, a1

    /* Zero [__bss_start, __bss_end) */
    la t0, __bss_start
    la t1, __bss_end
    bgeu t0, t1, .Lbss_done
    or t2, t0, t1
    andi t2, t2, 7
    bnez t2, .Lbss_byte
.Lbss_word:
    sd zero, 0(t0)
    addi t0, t0, 8
    bltu t0, t1, .Lbss_word
    j .Lbss_done
.Lbss_byte:
    sb zero, 0(t0)
    addi t0, t0, 1
    bltu t0, t1, .Lbss_byte
.Lbss_done:

    /* Initialize 16-byte-aligned stack from dewlink's __stack_top */
    la sp, __stack_top
    andi sp, sp, -16

    /* Install direct-mode (MODE = 0) trap vector */
    la t0, _rv64_trap_entry
    csrw stvec, t0

    /* Call Dew kernel entry: kmain(hartid: U64, dtb_addr: U64) */
    mv a0, s0
    mv a1, s1
    call kmain

.globl _rv64_halt
.type _rv64_halt, @function
_rv64_halt:
    csrci sstatus, 2
1:
    wfi
    j 1b

.section .text, "ax"
.balign 4
.globl _rv64_trap_entry
.type _rv64_trap_entry, @function
_rv64_trap_entry:
    /* Swap sp with sscratch if trapping from U-mode (sscratch != 0); stay on kernel sp if S-mode */
    csrrw sp, sscratch, sp
    bnez sp, .Lrv_trap_kstack
    csrrw sp, sscratch, sp
.Lrv_trap_kstack:
    addi sp, sp, -160
    sd ra,   0(sp)
    sd t0,   8(sp)
    sd t1,  16(sp)
    sd t2,  24(sp)
    sd t3,  32(sp)
    sd t4,  40(sp)
    sd t5,  48(sp)
    sd t6,  56(sp)
    sd a0,  64(sp)
    sd a1,  72(sp)
    sd a2,  80(sp)
    sd a3,  88(sp)
    sd a4,  96(sp)
    sd a5, 104(sp)
    sd a6, 112(sp)
    sd a7, 120(sp)
    csrr t0, sstatus
    sd t0, 128(sp)
    csrr t1, sscratch
    sd t1, 136(sp)
    csrw sscratch, zero
    /* Clear sstatus.SUM (bit 18) immediately so trap handlers cannot touch user pages */
    li t0, (1 << 18)
    csrc sstatus, t0

    /* Check scause == 8 (ECALL from U-mode -> Linux RV64 syscall) */
    csrr t0, scause
    li t1, 8
    bne t0, t1, .Lrv_non_syscall

    ld a0, 120(sp)                  /* nr = user a7 */
    ld a1,  64(sp)                  /* a0 */
    ld a2,  72(sp)                  /* a1 */
    ld a3,  80(sp)                  /* a2 */
    ld a4,  88(sp)                  /* a3 */
    call k_syscall_entry
    sd a0,  64(sp)                  /* return value in user a0 */
    csrr t0, sepc
    addi t0, t0, 4                  /* advance past 4-byte ecall */
    csrw sepc, t0
    j .Lrv_trap_ret

.Lrv_non_syscall:
    mv a0, t0
    csrr a1, sepc
    csrr a2, stval
    call k_rv64_trap_handler
    csrw sepc, a0

.Lrv_trap_ret:
    ld t0, 128(sp)
    csrw sstatus, t0
    andi t1, t0, (1 << 8)           /* sstatus.SPP: 0 = returning to U-mode */
    bnez t1, .Lrv_ret_smode

    /* Re-arm sscratch with kernel trap stack top and restore user sp */
    addi t2, sp, 160
    csrw sscratch, t2
    ld ra,   0(sp)
    ld t0,   8(sp)
    ld t1,  16(sp)
    ld t2,  24(sp)
    ld t3,  32(sp)
    ld t4,  40(sp)
    ld t5,  48(sp)
    ld t6,  56(sp)
    ld a0,  64(sp)
    ld a1,  72(sp)
    ld a2,  80(sp)
    ld a3,  88(sp)
    ld a4,  96(sp)
    ld a5, 104(sp)
    ld a6, 112(sp)
    ld a7, 120(sp)
    ld sp, 136(sp)
    sret

.Lrv_ret_smode:
    ld ra,   0(sp)
    ld t0,   8(sp)
    ld t1,  16(sp)
    ld t2,  24(sp)
    ld t3,  32(sp)
    ld t4,  40(sp)
    ld t5,  48(sp)
    ld t6,  56(sp)
    ld a0,  64(sp)
    ld a1,  72(sp)
    ld a2,  80(sp)
    ld a3,  88(sp)
    ld a4,  96(sp)
    ld a5, 104(sp)
    ld a6, 112(sp)
    ld a7, 120(sp)
    addi sp, sp, 160
    sret

/* Drop S-mode -> U-mode via sret: arch_rv64_enter_userspace(entry: a0, user_sp: a1) */
.globl arch_rv64_enter_userspace
.type arch_rv64_enter_userspace, @function
arch_rv64_enter_userspace:
    la t0, __rv64_trap_stack_top
    csrw sscratch, t0
    csrw sepc, a0
    li t1, ((1 << 8) | (1 << 5))    /* clear SPP (U-mode) and SPIE (IRQs masked) */
    csrc sstatus, t1
    mv sp, a1
    fence.i
    sret

/* I64 sbi_ecall(arg0: U64, arg1: U64, arg2: U64, fid: U64, eid: U64) */
.globl sbi_ecall
.type sbi_ecall, @function
sbi_ecall:
    mv a6, a3
    mv a7, a4
    ecall
    ret

/* Embedded position-independent Linux RV64 userspace /sbin/init payload */
.section .rodata, "a"
.balign 8
.globl _rv64_user_init_start
.globl _rv64_user_init_end
_rv64_user_init_start:
    li a7, 64                       /* SYS_write */
    li a0, 1                        /* fd = 1 */
    auipc a1, 0
    addi a1, a1, 32
    li a2, 17
    ecall
    li a7, 94                       /* SYS_exit_group */
    li a0, 0
    ecall
1:  j 1b
    .ascii "hello from umode\n"
_rv64_user_init_end:

.section .bss, "aw", @nobits
.balign 16
__rv64_trap_stack:
    .space 16384
__rv64_trap_stack_top:
