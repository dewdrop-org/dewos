/* DewOS x86_64 Minimal Context Switch, Trap Stub & Terminal Halt Shims
 * Zone 3: Minimal Trusted Assembly TCB (RFLAGS/RDTSC/LGDT/LIDT/LTR use native OP_CPU_PRIV).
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

/* Common interrupt/exception frame trampoline -> calls k_x86_trap_handler(vec, err, rip) */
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
    /* Frame layout at entry: [vec @ +72, err @ +80, rip @ +88] */
    movq 72(%rsp), %rdi
    movq 80(%rsp), %rsi
    movq 88(%rsp), %rdx
    cld
    call k_x86_trap_handler
    /* If handler returns non-zero fixup RIP (e.g., .dew_extable), patch saved RIP */
    testq %rax, %rax
    jz 1f
    movq %rax, 88(%rsp)
1:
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

/* Ring-3 -> Ring-0 Linux x86_64 `syscall` entry trampoline.
 * Entry regs: RAX=nr, RDI=a0, RSI=a1, RDX=a2, R10=a3, R8=a4, R9=a5, RCX=user RIP, R11=user RFLAGS.
 * Preserves all user GPRs except RAX (return), RCX, R11 per Linux x86_64 syscall ABI.
 */
.global arch_x86_syscall_entry
.type arch_x86_syscall_entry, @function
arch_x86_syscall_entry:
    movq %rsp, saved_user_rsp(%rip)
    movq %r9, saved_user_a5(%rip)
    leaq __syscall_kstack_top(%rip), %rsp
    pushq saved_user_rsp(%rip)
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

    movq %r8, %r9                   /* a4 -> SysV arg 6 */
    movq %r10, %r8                  /* a3 -> SysV arg 5 */
    movq %rdx, %rcx                 /* a2 -> SysV arg 4 */
    movq %rsi, %rdx                 /* a1 -> SysV arg 3 */
    movq %rdi, %rsi                 /* a0 -> SysV arg 2 */
    movq %rax, %rdi                 /* nr -> SysV arg 1 */
    cld
    call k_syscall_entry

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
    popq %rsp                       /* restore user RSP directly before sysretq */
    sysretq

.global arch_x86_syscall_arg5
.type arch_x86_syscall_arg5, @function
arch_x86_syscall_arg5:
    movq saved_user_a5(%rip), %rax
    ret

/* Configure higher-half GDT + 64-bit TSS + MSR_STAR/LSTAR/SFMASK and drop to Ring 3 via iretq.
 * Signature: arch_x86_enter_userspace(entry: rdi, user_sp: rsi)
 */
.global arch_x86_enter_userspace
.type arch_x86_enter_userspace, @function
arch_x86_enter_userspace:
    movq %rdi, %r12                 /* save user entry RIP */
    movq %rsi, %r13                 /* save user RSP */

    /* Populate TSS.rsp0 = __syscall_kstack_top */
    leaq __syscall_kstack_top(%rip), %rax
    movq %rax, tss64 + 4(%rip)

    /* Populate 16-byte 64-bit TSS descriptor at gdt64 + 0x28 */
    leaq tss64(%rip), %rax
    leaq gdt64 + 0x28(%rip), %rdx
    movw $103, 0(%rdx)              /* limit[15:0] */
    movw %ax, 2(%rdx)               /* base[15:0] */
    shrq $16, %rax
    movb %al, 4(%rdx)               /* base[23:16] */
    movb $0x89, 5(%rdx)             /* present, available 64-bit TSS */
    movb $0x00, 6(%rdx)
    movb %ah, 7(%rdx)               /* base[31:24] */
    shrq $16, %rax
    movl %eax, 8(%rdx)              /* base[63:32] */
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

    /* Enable EFER.SCE (bit 0) for syscall/sysret */
    movl $0xC0000080, %ecx
    rdmsr
    orl $1, %eax
    wrmsr

    /* MSR_STAR (0xC0000081): kernel CS=0x08/SS=0x10, sysret user SS=0x1B/CS=0x23 */
    movl $0xC0000081, %ecx
    xorl %eax, %eax
    movl $0x00100008, %edx
    wrmsr

    /* MSR_LSTAR (0xC0000082) = arch_x86_syscall_entry */
    movl $0xC0000082, %ecx
    leaq arch_x86_syscall_entry(%rip), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr

    /* MSR_SFMASK (0xC0000084) = RFLAGS.IF (0x200) | RFLAGS.AC (0x40000) to enforce SMAP on syscall */
    movl $0xC0000084, %ecx
    movl $0x40200, %eax
    xorl %edx, %edx
    wrmsr

    /* Drop to Ring 3 via iretq (SS=0x1B, RSP=r13, RFLAGS=0x002, CS=0x23, RIP=r12) */
    pushq $0x1B
    pushq %r13
    pushq $0x002
    pushq $0x23
    pushq %r12
    iretq

.section .data, "aw"
.balign 16
gdt64:
    .quad 0x0000000000000000        /* 0x00: null */
    .quad 0x00AF9A000000FFFF        /* 0x08: kernel code 64 */
    .quad 0x00CF92000000FFFF        /* 0x10: kernel data */
    .quad 0x00CFF2000000FFFF        /* 0x18: user data (0x1B) */
    .quad 0x00AFFA000000FFFF        /* 0x20: user code 64 (0x23) */
    .quad 0x0000000000000000        /* 0x28: TSS low */
    .quad 0x0000000000000000        /* 0x30: TSS high */
gdt64_end:

gdt64_ptr:
    .word gdt64_end - gdt64 - 1
    .quad 0

.section .bss, "aw", @nobits
.balign 16
tss64:
    .space 104
saved_user_rsp:
    .space 8
saved_user_a5:
    .space 8
.balign 16
__syscall_kstack:
    .space 16384
__syscall_kstack_top:
