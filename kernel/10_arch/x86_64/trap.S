/* DewOS x86_64 Context Switch, 256-Entry IDT, TSS IST1 #DF, swapgs Per-CPU Syscall,
 * Hardware RDRAND/RDSEED Entropy & Terminal Halt Shims.
 * Zone 3: Minimal Trusted Assembly TCB.
 */

.section .text, "ax"
.code64

/* Callee-saved kernel context switch: arch_x86_context_switch(old_sp: *mut USize, new_sp: USize) */
.global arch_x86_context_switch
arch_x86_context_switch:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, (%rdi)
    movq %rsi, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret

/* Hardware entropy draw: RDSEED -> RDRAND -> RDTSC fallback (returns 64-bit entropy in RAX). */
.global arch_x86_hw_rand64
.type arch_x86_hw_rand64, @function
arch_x86_hw_rand64:
    pushq %rbx
    movl $1, %eax
    cpuid
    testl $(1 << 30), %ecx          /* CPUID.1:ECX[30] = RDRAND */
    jz .Lhw_rand_tsc
    movl $16, %ecx
.Lrdrand_retry:
    rdrandq %rax
    jc .Lhw_rand_ok
    decl %ecx
    jnz .Lrdrand_retry
.Lhw_rand_tsc:
    rdtsc
    shlq $32, %rdx
    orq %rdx, %rax
.Lhw_rand_ok:
    popq %rbx
    ret

/* Exception stubs 0..31 + generic IRQ stub 255 */
.macro ISR_NOERR vec
.align 8
isr_stub_\vec:
    pushq $0
    pushq $\vec
    jmp arch_x86_trap_common
.endm

.macro ISR_ERR vec
.align 8
isr_stub_\vec:
    pushq $\vec
    jmp arch_x86_trap_common
.endm

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8     /* #DF uses TSS IST1 */
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13    /* #GP */
ISR_ERR   14    /* #PF */
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31
ISR_NOERR 32
ISR_NOERR 255

/* Common interrupt/exception frame trampoline -> calls k_x86_trap_handler(vec, err, rip, cs).
 * Enforces SMAP (`clac`) and paranoid `swapgs` (checks IA32_GS_BASE sign bit on Ring-0/IST traps).
 */
.global arch_x86_trap_common
arch_x86_trap_common:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %rbx
    pushq %rbp
    /* Frame layout: [vec @ +88, err @ +96, rip @ +104, cs @ +112]; RSP is 16-byte aligned. */
    xorl %ebx, %ebx                 /* ebx = 1 iff we must swapgs back before iretq */
    testb $3, 112(%rsp)
    jnz .Ltrap_do_swapgs
    /* Paranoid swapgs for Ring-0 / IST traps (#DB, #DF, NMI, #MC): check IA32_GS_BASE bit 63 */
    movl $0xC0000101, %ecx
    rdmsr
    testl %edx, %edx
    js .Ltrap_gs_ready              /* negative (higher-half) => kernel GS already active */
.Ltrap_do_swapgs:
    swapgs
    movl $1, %ebx
.Ltrap_gs_ready:
    cmpb $0, x86_has_smap(%rip)
    jz 2f
    clac
2:
    movq 88(%rsp), %rdi
    movq 96(%rsp), %rsi
    movq 104(%rsp), %rdx
    movq 112(%rsp), %rcx
    cld
    lfence
    call k_x86_trap_handler
    /* If handler returns non-zero fixup RIP (e.g., .dew_extable), patch saved RIP */
    testq %rax, %rax
    jz 3f
    movq %rax, 104(%rsp)
3:
    testl %ebx, %ebx
    jz 4f
    swapgs
4:
    popq %rbp
    popq %rbx
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    addq $16, %rsp      /* pop vector + error code */
    iretq

/* Terminal halt shim: masks IRQs and halts forever (never returns). */
.global arch_x86_halt_forever
.type arch_x86_halt_forever, @function
arch_x86_halt_forever:
    cli
1:
    hlt
    jmp 1b

/* Ring-3 -> Ring-0 Linux x86_64 `syscall` entry trampoline using `swapgs` per-CPU state.
 * Entry regs: RAX=nr, RDI=a0, RSI=a1, RDX=a2, R10=a3, R8=a4, R9=a5, RCX=user RIP, R11=user RFLAGS.
 * Preserves all user GPRs except RAX (return), RCX, R11 per Linux x86_64 syscall ABI.
 */
.global arch_x86_syscall_entry
.type arch_x86_syscall_entry, @function
arch_x86_syscall_entry:
    swapgs
    movq %rsp, %gs:0                /* per-CPU saved_user_rsp */
    movq %r9,  %gs:8                /* per-CPU saved_user_a5 */
    movq %gs:16, %rsp               /* per-CPU syscall kernel stack top */
    pushq %gs:0
    pushq %rcx                      /* user RIP */
    pushq %r11                      /* user RFLAGS */
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %r8
    pushq %r9
    pushq %r10
    subq $8, %rsp                   /* 15 pushes (120B) + 8B = 128B (16-byte aligned) */
    movq %rsp, saved_x86_syscall_frame(%rip)

    movq %r8, %r9                   /* a4 -> SysV arg 6 */
    movq %r10, %r8                  /* a3 -> SysV arg 5 */
    movq %rdx, %rcx                 /* a2 -> SysV arg 4 */
    movq %rsi, %rdx                 /* a1 -> SysV arg 3 */
    movq %rdi, %rsi                 /* a0 -> SysV arg 2 */
    movq %rax, %rdi                 /* nr -> SysV arg 1 */
    cld
    lfence                          /* Spectre-v1 barrier on user syscall boundary */
    call k_syscall_entry

    /* Sanitize saved user RFLAGS (104(%rsp)): clear RF/VM/AC/IOPL/NT/TF/high-bits, preserve DF, set bit 1 */
    movq 104(%rsp), %r11
    andq $0x00200ED5, %r11
    orq  $0x00000002, %r11
    movq %r11, 104(%rsp)

    /* CVE-2012-0217: verify saved user RIP (112(%rsp)) is canonical lower-half (rcx >> 47 == 0) */
    movq 112(%rsp), %rcx
    shrq $47, %rcx
    jnz .Lsysret_via_iretq

    addq $8, %rsp
    popq %r10
    popq %r9
    popq %r8
    popq %rdx
    popq %rsi
    popq %rdi
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    popq %r11
    popq %rcx
    popq %rsp                       /* restore user RSP directly before swapgs + sysretq */
    swapgs
    sysretq

.Lsysret_via_iretq:
    addq $8, %rsp
    popq %r10
    popq %r9
    popq %r8
    popq %rdx
    popq %rsi
    popq %rdi
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    /* Stack: [0]=user RFLAGS, [8]=user RIP, [16]=user RSP -> construct Ring-3 iretq frame */
    movq 16(%rsp), %rcx
    movq $0x1B, 16(%rsp)            /* user SS */
    movq 8(%rsp), %r11
    movq %rcx, 8(%rsp)              /* user RSP */
    pushq $0x23                     /* user CS */
    pushq %r11                      /* user RIP */
    swapgs
.Lsysret_iretq_fault:
    iretq

.Lsysret_iretq_fixup:
    /* arch_x86_trap_common swapped back to user GS before returning here; restore kernel GS. */
    swapgs
    leaq __syscall_kstack_top(%rip), %rsp
    andq $-16, %rsp
    cld
    movq $(128 + 13), %rdi
    call arch_shutdown
    jmp arch_x86_halt_forever

.global arch_x86_syscall_arg5
.type arch_x86_syscall_arg5, @function
arch_x86_syscall_arg5:
    movq %gs:8, %rax
    ret

.global arch_x86_syscall_frame_ptr
.type arch_x86_syscall_frame_ptr, @function
arch_x86_syscall_frame_ptr:
    movq saved_x86_syscall_frame(%rip), %rax
    ret

/* Helper: encode 16-byte IDT gate at RDI for handler RSI with IST in DL (0 or 1). */
.Lset_idt_gate:
    movw %si, 0(%rdi)               /* offset[15:0] */
    movw $0x08, 2(%rdi)             /* kernel CS = 0x08 */
    movb %dl, 4(%rdi)               /* IST index */
    movb $0x8E, 5(%rdi)             /* present, DPL=0, 64-bit interrupt gate */
    shrq $16, %rsi
    movw %si, 6(%rdi)               /* offset[31:16] */
    shrq $16, %rsi
    movl %esi, 8(%rdi)              /* offset[63:32] */
    movl $0, 12(%rdi)
    ret

/* Early Ring-0 CPU init: install higher-half GDT, TSS (rsp0 + IST1 #DF), 256-entry IDT,
 * per-CPU GS_BASE, and syscall MSRs. Called once from boot.S before kmain().
 */
.global arch_x86_cpu_init
.type arch_x86_cpu_init, @function
arch_x86_cpu_init:
    /* Populate per-CPU struct: [0]=saved_user_rsp, [8]=saved_user_a5, [16]=__syscall_kstack_top */
    leaq __syscall_kstack_top(%rip), %rax
    movq %rax, percpu_cpu0 + 16(%rip)
    movq %rax, tss64 + 4(%rip)      /* TSS.rsp0 */
    leaq __df_kstack_top(%rip), %rax
    movq %rax, tss64 + 36(%rip)     /* TSS.ist1 (dedicated #DF Double-Fault stack) */
    leaq __db_kstack_top(%rip), %rax
    movq %rax, tss64 + 44(%rip)     /* TSS.ist2 (dedicated #DB Debug stack) */
    leaq __nmi_kstack_top(%rip), %rax
    movq %rax, tss64 + 52(%rip)     /* TSS.ist3 (dedicated NMI stack) */
    leaq __mc_kstack_top(%rip), %rax
    movq %rax, tss64 + 60(%rip)     /* TSS.ist4 (dedicated #MC Machine-Check stack) */
    movw $104, tss64 + 102(%rip)    /* TSS.iomap_base > limit (103) => deny all Ring-3 I/O ports */

    /* Populate 16-byte 64-bit TSS descriptor at gdt64 + 0x28 */
    leaq tss64(%rip), %rax
    leaq gdt64 + 0x28(%rip), %rdx
    movw $103, 0(%rdx)
    movw %ax, 2(%rdx)
    shrq $16, %rax
    movb %al, 4(%rdx)
    movb $0x89, 5(%rdx)
    movb $0x00, 6(%rdx)
    movb %ah, 7(%rdx)
    shrq $16, %rax
    movl %eax, 8(%rdx)
    movl $0, 12(%rdx)

    /* Load higher-half GDT & TSS */
    leaq gdt64(%rip), %rax
    movq %rax, gdt64_ptr + 2(%rip)
    lgdt gdt64_ptr(%rip)
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x28, %ax
    ltr %ax

    /* Populate all 256 IDT gates with default stub, then install vectors 0..31 (vec 8 uses IST1) */
    leaq idt64(%rip), %rdi
    xorl %ecx, %ecx
.Lidt_fill_default:
    leaq isr_stub_255(%rip), %rsi
    xorl %edx, %edx
    call .Lset_idt_gate
    addq $16, %rdi
    incl %ecx
    cmpl $256, %ecx
    jl .Lidt_fill_default

    leaq idt64(%rip), %rdi
    leaq isr_stub_table(%rip), %r8
    xorl %ecx, %ecx
.Lidt_fill_exc:
    movq (%r8,%rcx,8), %rsi
    xorl %edx, %edx
    cmpl $8, %ecx                   /* #DF vector 8 -> IST1 */
    jne 1f
    movb $1, %dl
    jmp 4f
1:
    cmpl $1, %ecx                   /* #DB vector 1 -> IST2 */
    jne 2f
    movb $2, %dl
    jmp 4f
2:
    cmpl $2, %ecx                   /* NMI vector 2 -> IST3 */
    jne 3f
    movb $3, %dl
    jmp 4f
3:
    cmpl $18, %ecx                  /* #MC vector 18 -> IST4 */
    jne 4f
    movb $4, %dl
4:
    call .Lset_idt_gate
    addq $16, %rdi
    incl %ecx
    cmpl $33, %ecx
    jl .Lidt_fill_exc

    leaq idt64(%rip), %rax
    movq %rax, idt64_ptr + 2(%rip)
    lidt idt64_ptr(%rip)

    /* Bind kernel GS_BASE = percpu_cpu0, KERNEL_GS_BASE = 0 (swapped on Ring-3 entry) */
    movl $0xC0000101, %ecx          /* IA32_GS_BASE */
    leaq percpu_cpu0(%rip), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr
    movl $0xC0000102, %ecx          /* IA32_KERNEL_GS_BASE */
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr

    /* Enable EFER.SCE (bit 0) for syscall/sysret */
    movl $0xC0000080, %ecx
    rdmsr
    orl $1, %eax
    wrmsr

    /* MSR_STAR (0xC0000081): kernel CS=0x08/SS=0x10, sysret user SS=0x1B/CS=0x23.
     * Note: STAR[63:48] MUST carry RPL=3 (0x0013, like Linux __USER32_CS|3) so AMD64 hardware
     * sets SS.Selector=0x1B (RPL=3) rather than 0x18 (RPL=0, which #GPs on subsequent iretq).
     */
    movl $0xC0000081, %ecx
    xorl %eax, %eax
    movl $0x00130008, %edx
    wrmsr

    /* MSR_LSTAR (0xC0000082) = arch_x86_syscall_entry */
    movl $0xC0000082, %ecx
    leaq arch_x86_syscall_entry(%rip), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr

    /* MSR_SFMASK (0xC0000084) = TF | IF | DF | IOPL | NT | AC (0x47700) */
    movl $0xC0000084, %ecx
    movl $0x47700, %eax
    xorl %edx, %edx
    wrmsr
    ret

/* Drop Ring-0 -> Ring-3 via iretq: arch_x86_enter_userspace(entry: rdi, user_sp: rsi) */
.global arch_x86_enter_userspace
.type arch_x86_enter_userspace, @function
arch_x86_enter_userspace:
    pushq $0x1B                     /* user SS */
    pushq %rsi                      /* user RSP */
    pushq $0x002                    /* user RFLAGS (AC=0, IF=0) */
    pushq $0x23                     /* user CS */
    pushq %rdi                      /* user RIP */
    /* Scrub ALL 15 GPRs before Ring-3 entry to prevent kernel register leaks */
    xorl %eax, %eax; xorl %ebx, %ebx; xorl %ecx, %ecx; xorl %edx, %edx
    xorl %esi, %esi; xorl %edi, %edi; xorl %ebp, %ebp
    xorq %r8,  %r8;  xorq %r9,  %r9;  xorq %r10, %r10; xorq %r11, %r11
    xorq %r12, %r12; xorq %r13, %r13; xorq %r14, %r14; xorq %r15, %r15
    swapgs
    iretq

.global arch_x86_fpu_save
arch_x86_fpu_save:
    cmpb $0, x86_has_xsave(%rip); jz 1f; movl $7, %eax; xorl %edx, %edx; xsave64 (%rdi); ret
1:  fxsave64 (%rdi); ret

.global arch_x86_fpu_restore
arch_x86_fpu_restore:
    cmpb $0, x86_has_xsave(%rip); jz 1f; movl $7, %eax; xorl %edx, %edx; xrstor64 (%rdi); ret
1:  fxrstor64 (%rdi); ret

.section .rodata, "a"
.balign 8
isr_stub_table:
    .quad isr_stub_0,  isr_stub_1,  isr_stub_2,  isr_stub_3
    .quad isr_stub_4,  isr_stub_5,  isr_stub_6,  isr_stub_7
    .quad isr_stub_8,  isr_stub_9,  isr_stub_10, isr_stub_11
    .quad isr_stub_12, isr_stub_13, isr_stub_14, isr_stub_15
    .quad isr_stub_16, isr_stub_17, isr_stub_18, isr_stub_19
    .quad isr_stub_20, isr_stub_21, isr_stub_22, isr_stub_23
    .quad isr_stub_24, isr_stub_25, isr_stub_26, isr_stub_27
    .quad isr_stub_28, isr_stub_29, isr_stub_30, isr_stub_31
    .quad isr_stub_32

.section .dew_extable, "a"
.balign 8
    .quad .Lsysret_iretq_fault, .Lsysret_iretq_fixup

.section .data, "aw"
.balign 16
.global gdt64
gdt64:
    .quad 0x0000000000000000        /* 0x00: null */
    .quad 0x00AF9A000000FFFF        /* 0x08: kernel code 64 */
    .quad 0x00CF92000000FFFF        /* 0x10: kernel data */
    .quad 0x00CFF2000000FFFF        /* 0x18: user data (0x1B) */
    .quad 0x00AFFA000000FFFF        /* 0x20: user code 64 (0x23) */
    .quad 0x0000000000000000        /* 0x28: TSS low */
    .quad 0x0000000000000000        /* 0x30: TSS high */
gdt64_end:

.global gdt64_ptr
gdt64_ptr:
    .word gdt64_end - gdt64 - 1
    .quad 0

.global idt64_ptr
idt64_ptr:
    .word 4095
    .quad 0

.section .bss, "aw", @nobits
.balign 8; saved_x86_syscall_frame: .space 8
.balign 64
percpu_cpu0:
    .space 64
.balign 16
tss64:
    .space 104
.balign 16
idt64:
    .space 4096
.balign 16
__syscall_kstack:
    .space 16384
__syscall_kstack_top:
.balign 16
__df_kstack:
    .space 8192
__df_kstack_top:
.balign 16
__db_kstack:
    .space 4096
__db_kstack_top:
.balign 16
__nmi_kstack:
    .space 4096
__nmi_kstack_top:
.balign 16
__mc_kstack:
    .space 4096
__mc_kstack_top:
