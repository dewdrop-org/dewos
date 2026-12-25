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
