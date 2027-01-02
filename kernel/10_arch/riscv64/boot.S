/* DewOS RV64 OpenSBI S-Mode Boot Shim & Trap Entry (0x80200000)
 * Zone 3: Minimal Trusted Assembly TCB (QEMU virt & StarFive VisionFive 2 compatible).
 */

.section .text.boot, "ax"
.globl _start
.type _start, @function
_start:
    /* Mask S-mode interrupts (sstatus.SIE = 0, sie = 0), clear sscratch, and bind kernel per-hart tp */
    csrci sstatus, 2
    csrw sie, zero
    csrw sscratch, zero
    la tp, __rv64_per_hart_scratch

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
    /* 272-byte 16-byte-aligned trap frame (34 U64 words):
     * [0..120]=ra,t0..t6,a0..a7; [128]=saved sscratch (user sp);
     * [144]=saved sepc; [152]=saved sstatus; [160]=saved tp; [168..256]=s0..s11 */
    addi sp, sp, -272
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
    csrr t1, sscratch
    sd t1, 128(sp)
    csrr t0, sepc
    sd t0, 144(sp)
    csrr t0, sstatus
    sd t0, 152(sp)
    sd tp, 160(sp)
    sd s0,  168(sp)
    sd s1,  176(sp)
    sd s2,  184(sp)
    sd s3,  192(sp)
    sd s4,  200(sp)
    sd s5,  208(sp)
    sd s6,  216(sp)
    sd s7,  224(sp)
    sd s8,  232(sp)
    sd s9,  240(sp)
    sd s10, 248(sp)
    sd s11, 256(sp)
    csrw sscratch, zero
    la tp, __rv64_per_hart_scratch
    /* Clear sstatus.SUM (bit 18) immediately so trap handlers cannot touch user pages */
    li t0, (1 << 18)
    csrc sstatus, t0

    /* Check scause == 8 (ECALL from U-mode -> Linux RV64 syscall) */
    csrr t0, scause
    li t1, 8
    bne t0, t1, .Lrv_non_syscall

    ld t2, 104(sp)                  /* user a5 */
    la t3, saved_rv64_a5
    sd t2, 0(t3)

    /* Advance saved U-mode sepc past 4-byte ecall BEFORE syscall so fork() captures post-ecall sepc */
    ld t0, 144(sp)
    addi t0, t0, 4
    sd t0, 144(sp)
    la t3, saved_rv64_syscall_frame
    sd sp, 0(t3)

    ld a0, 120(sp)                  /* nr = user a7 */
    ld a1,  64(sp)                  /* a0 */
    ld a2,  72(sp)                  /* a1 */
    ld a3,  80(sp)                  /* a2 */
    ld a4,  88(sp)                  /* a3 */
    ld a5,  96(sp)                  /* a4 */
    call k_syscall_entry
    sd a0,  64(sp)                  /* return value in user a0 */
    j .Lrv_trap_ret

.Lrv_non_syscall:
    mv a0, t0
    ld a1, 144(sp)                  /* saved sepc */
    csrr a2, stval
    ld a3, 152(sp)                  /* saved sstatus (for SPP S-mode origin check) */
    call k_rv64_trap_handler
    beqz a0, .Lrv_trap_ret          /* 0 => keep original sepc (e.g., timer IRQ) */
    sd a0, 144(sp)                  /* store fixup sepc back into frame */

.Lrv_trap_ret:
    ld t0, 144(sp)
    csrw sepc, t0
    ld t0, 152(sp)
    andi t1, t0, (1 << 8)           /* sstatus.SPP: 0 = returning to U-mode */
    bnez t1, .Lrv_ret_smode_sstatus
    li t2, (3 << 13); and t2, t0, t2; bnez t2, 1f; li t2, (1 << 13); or t0, t0, t2
1:  csrw sstatus, t0

    /* Re-arm sscratch with kernel trap stack top and restore user tp/s0..s11/GPRs/sp */
    addi t2, sp, 272
    csrw sscratch, t2
    ld s11, 256(sp)
    ld s10, 248(sp)
    ld s9,  240(sp)
    ld s8,  232(sp)
    ld s7,  224(sp)
    ld s6,  216(sp)
    ld s5,  208(sp)
    ld s4,  200(sp)
    ld s3,  192(sp)
    ld s2,  184(sp)
    ld s1,  176(sp)
    ld s0,  168(sp)
    ld tp,  160(sp)
    ld ra,    0(sp)
    ld t0,    8(sp)
    ld t1,   16(sp)
    ld t2,   24(sp)
    ld t3,   32(sp)
    ld t4,   40(sp)
    ld t5,   48(sp)
    ld t6,   56(sp)
    ld a0,   64(sp)
    ld a1,   72(sp)
    ld a2,   80(sp)
    ld a3,   88(sp)
    ld a4,   96(sp)
    ld a5,  104(sp)
    ld a6,  112(sp)
    ld a7,  120(sp)
    ld sp,  128(sp)
    sret

.Lrv_ret_smode_sstatus:
    csrw sstatus, t0
.Lrv_ret_smode:
    ld s11, 256(sp)
    ld s10, 248(sp)
    ld s9,  240(sp)
    ld s8,  232(sp)
    ld s7,  224(sp)
    ld s6,  216(sp)
    ld s5,  208(sp)
    ld s4,  200(sp)
    ld s3,  192(sp)
    ld s2,  184(sp)
    ld s1,  176(sp)
    ld s0,  168(sp)
    ld tp,  160(sp)
    ld ra,    0(sp)
    ld t0,    8(sp)
    ld t1,   16(sp)
    ld t2,   24(sp)
    ld t3,   32(sp)
    ld t4,   40(sp)
    ld t5,   48(sp)
    ld t6,   56(sp)
    ld a0,   64(sp)
    ld a1,   72(sp)
    ld a2,   80(sp)
    ld a3,   88(sp)
    ld a4,   96(sp)
    ld a5,  104(sp)
    ld a6,  112(sp)
    ld a7,  120(sp)
    addi sp, sp, 272
    sret

/* Drop S-mode -> U-mode via sret: arch_rv64_enter_userspace(entry: a0, user_sp: a1) */
.globl arch_rv64_enter_userspace
.type arch_rv64_enter_userspace, @function
arch_rv64_enter_userspace:
    la t0, __rv64_trap_stack_top
    csrw sscratch, t0
    csrw sepc, a0
    li t1, ((1 << 8) | (1 << 5) | (3 << 13)) /* clear SPP (U-mode), SPIE (IRQs masked), FS */
    csrc sstatus, t1
    li t1, (1 << 13); csrs sstatus, t1       /* set FS = Initial (01) for U-mode FP */
    mv sp, a1
    fence.i
    /* Scrub ALL 30 non-SP GPRs before U-mode entry to prevent kernel register leaks */
    mv ra, zero; mv gp, zero; mv tp, zero
    mv t0, zero; mv t1, zero; mv t2, zero; mv t3, zero; mv t4, zero; mv t5, zero; mv t6, zero
    mv s0, zero; mv s1, zero; mv s2, zero; mv s3, zero; mv s4, zero; mv s5, zero
    mv s6, zero; mv s7, zero; mv s8, zero; mv s9, zero; mv s10, zero; mv s11, zero
    mv a0, zero; mv a1, zero; mv a2, zero; mv a3, zero; mv a4, zero; mv a5, zero; mv a6, zero; mv a7, zero
    sret

.globl arch_rv64_syscall_arg5
.type arch_rv64_syscall_arg5, @function
arch_rv64_syscall_arg5:
    la t0, saved_rv64_a5
    ld a0, 0(t0)
    ret

/* Only access the saved U-mode tp, never the kernel per-hart register. */
.globl arch_rv64_set_tls
arch_rv64_set_tls:
    la t0, saved_rv64_syscall_frame
    ld t0, 0(t0)
    beqz t0, 1f
    sd a0, 160(t0)
1:  ret

.globl arch_rv64_get_tls
arch_rv64_get_tls:
    la t0, saved_rv64_syscall_frame
    ld a0, 0(t0)
    beqz a0, 1f
    ld a0, 160(a0)
1:  ret

.globl arch_rv64_syscall_frame_ptr
.type arch_rv64_syscall_frame_ptr, @function
arch_rv64_syscall_frame_ptr:
    la t0, saved_rv64_syscall_frame
    ld a0, 0(t0)
    ret

.globl arch_rv64_fence_i
.type arch_rv64_fence_i, @function
arch_rv64_fence_i:
    fence.i
    ret

.globl arch_rv64_rdtime
.type arch_rv64_rdtime, @function
arch_rv64_rdtime:
    rdtime a0
    ret

.globl arch_rv64_write_satp
.type arch_rv64_write_satp, @function
arch_rv64_write_satp:
    sfence.vma zero, zero
    csrw satp, a0
    sfence.vma zero, zero
    ret

.globl arch_rv64_read_satp
.type arch_rv64_read_satp, @function
arch_rv64_read_satp:
    csrr a0, satp
    ret

/* I64 sbi_ecall(arg0: U64, arg1: U64, arg2: U64, fid: U64, eid: U64) */
.globl sbi_ecall
.type sbi_ecall, @function
sbi_ecall:
    mv a6, a3
    mv a7, a4
    ecall
    ret

/* Secondary hart entry via OpenSBI HSM hart_start(hartid, _rv64_ap_entry, target_cpu) */
.globl _rv64_ap_entry
.type _rv64_ap_entry, @function
_rv64_ap_entry:
    csrci sstatus, 2
    csrw sie, zero
    csrw sscratch, zero
    la tp, __rv64_per_hart_scratch
    la sp, __rv64_ap_stacks
    andi t0, a1, 15
    addi t0, t0, 1
    slli t0, t0, 12
    add sp, sp, t0
    la t0, _rv64_trap_entry
    csrw stvec, t0
    mv a0, a1
    call k_rv64_ap_main
    j _rv64_halt

.globl arch_rv64_fpu_save
arch_rv64_fpu_save:
    csrr t2, sstatus; li t0, (1 << 13); csrs sstatus, t0
    fsd f0, 0(a0); fsd f1, 8(a0); fsd f2, 16(a0); fsd f3, 24(a0); fsd f4, 32(a0); fsd f5, 40(a0); fsd f6, 48(a0); fsd f7, 56(a0)
    fsd f8, 64(a0); fsd f9, 72(a0); fsd f10, 80(a0); fsd f11, 88(a0); fsd f12, 96(a0); fsd f13, 104(a0); fsd f14, 112(a0); fsd f15, 120(a0)
    fsd f16, 128(a0); fsd f17, 136(a0); fsd f18, 144(a0); fsd f19, 152(a0); fsd f20, 160(a0); fsd f21, 168(a0); fsd f22, 176(a0); fsd f23, 184(a0)
    fsd f24, 192(a0); fsd f25, 200(a0); fsd f26, 208(a0); fsd f27, 216(a0); fsd f28, 224(a0); fsd f29, 232(a0); fsd f30, 240(a0); fsd f31, 248(a0)
    frcsr t1; sw t1, 256(a0); csrw sstatus, t2; ret

.globl arch_rv64_fpu_restore
arch_rv64_fpu_restore:
    csrr t2, sstatus; li t0, (1 << 13); csrs sstatus, t0
    fld f0, 0(a0); fld f1, 8(a0); fld f2, 16(a0); fld f3, 24(a0); fld f4, 32(a0); fld f5, 40(a0); fld f6, 48(a0); fld f7, 56(a0)
    fld f8, 64(a0); fld f9, 72(a0); fld f10, 80(a0); fld f11, 88(a0); fld f12, 96(a0); fld f13, 104(a0); fld f14, 112(a0); fld f15, 120(a0)
    fld f16, 128(a0); fld f17, 136(a0); fld f18, 144(a0); fld f19, 152(a0); fld f20, 160(a0); fld f21, 168(a0); fld f22, 176(a0); fld f23, 184(a0)
    fld f24, 192(a0); fld f25, 200(a0); fld f26, 208(a0); fld f27, 216(a0); fld f28, 224(a0); fld f29, 232(a0); fld f30, 240(a0); fld f31, 248(a0)
    lw t1, 256(a0); fscsr t1; csrw sstatus, t2; ret

.globl arch_rv64_mmio_fence_hw
arch_rv64_mmio_fence_hw:
    fence iorw, iorw; ret

.section .bss, "aw", @nobits
.balign 16
__rv64_per_hart_scratch:
    .space 64
.balign 8
saved_rv64_a5:
    .space 8
.balign 8
saved_rv64_syscall_frame:
    .space 8
.balign 16
__rv64_trap_stack:
    .space 16384
__rv64_trap_stack_top:
.balign 16
__rv64_ap_stacks:
    .space 65536
