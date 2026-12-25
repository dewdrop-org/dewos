/* DewOS x86_64 Low-Level CPU, Trap Stub, and Context Switch Shims
 * Zone 3: Minimal Trusted Assembly TCB (only ops not yet in Dewdrop OP_CPU_PRIV).
 */

.section .text, "ax"
.code64

/* Read RFLAGS -> RAX (for irq_save spinlocks) */
.global arch_x86_read_rflags
arch_x86_read_rflags:
    pushfq
    popq %rax
    ret

/* Write RFLAGS <- RDI (for irq_restore spinlocks) */
.global arch_x86_write_rflags
arch_x86_write_rflags:
    pushq %rdi
    popfq
    ret

/* Read TSC -> RAX (64-bit monotonic cycle counter) */
.global arch_x86_rdtsc
arch_x86_rdtsc:
    rdtsc
    shlq $32, %rdx
    orq %rdx, %rax
    ret

/* Load GDT from pointer in RDI */
.global arch_x86_lgdt
arch_x86_lgdt:
    lgdt (%rdi)
    ret

/* Load IDT from pointer in RDI */
.global arch_x86_lidt
arch_x86_lidt:
    lidt (%rdi)
    ret

/* Load TSS selector in DI */
.global arch_x86_ltr
arch_x86_ltr:
    ltr %di
    ret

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
