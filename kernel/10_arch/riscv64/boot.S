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
    addi sp, sp, -144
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
    /* Clear sstatus.SUM (bit 18) immediately so trap handlers cannot touch user pages */
    li t0, (1 << 18)
    csrc sstatus, t0

    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    call k_rv64_trap_handler
    csrw sepc, a0

    ld t0, 128(sp)
    csrw sstatus, t0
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
    addi sp, sp, 144
    sret

/* I64 sbi_ecall(arg0: U64, arg1: U64, arg2: U64, fid: U64, eid: U64) */
.globl sbi_ecall
.type sbi_ecall, @function
sbi_ecall:
    mv a6, a3
    mv a7, a4
    ecall
    ret
