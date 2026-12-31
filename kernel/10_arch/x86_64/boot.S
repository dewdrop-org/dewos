/* DewOS x86_64 Boot Trampoline (PVH ELF Note + Multiboot2 -> Higher-Half 64-bit Long Mode)
 * Zone 3: Minimal Trusted Assembly TCB.
 */

.set KERNEL_VMA, 0xFFFFFFFF80000000
.set XEN_ELFNOTE_PHYS32_ENTRY, 18
.set MB2_MAGIC, 0xE85250D6
.set MB2_ARCH_I386, 0

/* PVH ELF note for direct QEMU `-kernel build/dewos-x86_64.elf` boot */
.section .note.Xen, "a", @note
.align 4
    .long 4                         /* namesz: "Xen\0" */
    .long 4                         /* descsz: 32-bit phys entry */
    .long XEN_ELFNOTE_PHYS32_ENTRY  /* type = 18 */
    .asciz "Xen"
    .align 4
    .long _start                    /* physical 32-bit entry point */
    .align 4

/* Multiboot2 header for GRUB/Limine compatibility */
.section .multiboot2, "a"
.align 8
mb2_start:
    .long MB2_MAGIC
    .long MB2_ARCH_I386
    .long mb2_end - mb2_start
    .long -(MB2_MAGIC + MB2_ARCH_I386 + (mb2_end - mb2_start))
    /* End tag */
    .word 0
    .word 0
    .long 8
mb2_end:

/* Early 4 KiB-aligned page tables in physical boot BSS */
.section .bss.boot_pt, "aw", @nobits
.align 4096
.global boot_pml4
boot_pml4:
    .space 4096
boot_pdpt_low:
    .space 4096
boot_pdpt_high:
    .space 4096
.global boot_pd_user
boot_pd_user:
    .space 4096
.global boot_pd_high
boot_pd_high:
    .space 4096
.global boot_pt_user
boot_pt_user:
    .space 131072
boot_pt_kern:
    .space 4096

.section .text.boot, "ax"
.code32
.global _start
.type _start, @function
_start:
    cli
    /* Save boot registers: EAX/EBX (PVH passes EBX=hvm_start_info; MB2 passes EAX=magic, EBX=mbi) */
    movl %eax, %esi
    movl %ebx, %edi

    /* Zero early boot page tables (38 * 4096 bytes = 38912 dwords) */
    movl $boot_pml4, %edx
    movl $38912, %ecx
    xorl %eax, %eax
1:
    movl %eax, (%edx)
    addl $4, %edx
    decl %ecx
    jnz 1b

    /* PML4[0] -> boot_pdpt_low (U=1 so user window [0x400000, 0x600000) is Ring-3 accessible) */
    movl $boot_pdpt_low, %eax
    orl $0x07, %eax                 /* P | RW | U */
    movl %eax, boot_pml4

    /* PML4[511] -> boot_pdpt_high (0xFFFFFFFF80000000 higher-half kernel, U=0 supervisor-only) */
    movl $boot_pdpt_high, %eax
    orl $0x03, %eax
    movl %eax, boot_pml4 + 511 * 8

    /* Separate low/high page directories:
     * PDPT_low[0] -> boot_pd_user (U=1); PDPT_high[510] -> boot_pd_high (U=0, supervisor-only) */
    movl $boot_pd_user, %eax
    orl $0x07, %eax
    movl %eax, boot_pdpt_low
    movl $boot_pd_high, %eax
    orl $0x03, %eax
    movl %eax, boot_pdpt_high + 510 * 8

    /* Higher-half boot_pd_high[0..63]: map physical [0, 128 MiB) supervisor-only (U=0, NO boot_pt_user alias).
     * All non-kernel slots ([0], [2..63]) are marked NX; slot [1] ([2 MiB, 4 MiB)) is replaced with
     * 4 KiB W^X page table boot_pt_kern immediately upon entering _start64_high. */
    xorl %ecx, %ecx
2:
    movl %ecx, %eax
    shll $21, %eax                  /* ecx * 2 MiB */
    orl $0x83, %eax                 /* P | RW | PS (U=0) */
    movl %eax, boot_pd_high(,%ecx,8)
    movl $0x80000000, %edx          /* NX for all non-kernel huge pages */
    cmpl $1, %ecx
    jne 3f
    xorl %edx, %edx                 /* temporary X for kernel slot [2 MiB, 4 MiB) during trampoline */
3:
    movl %edx, boot_pd_high + 4(,%ecx,8)
    incl %ecx
    cmpl $64, %ecx
    jl 2b

    /* Low-half boot_pd_user: temporarily identity-map [0, 4 MiB) for the 32->64-bit trampoline,
     * and map PD[2..32] ([0x0040_0000, 0x0420_0000)) via boot_pt_user[1..31];
     * upon entering _start64_high, PD[0] is unmapped and PD[1] switches to boot_pt_user[0] ([0x0020_0000, 0x0040_0000)). */
    movl $0x00000083, boot_pd_user
    movl $0x00200083, boot_pd_user + 1 * 8
    movl $1, %ecx
.Lmap_upt:
    movl %ecx, %eax
    shll $12, %eax
    addl $boot_pt_user, %eax
    orl $0x07, %eax
    movl %eax, boot_pd_user + 8(,%ecx,8)
    incl %ecx
    cmpl $32, %ecx
    jl .Lmap_upt

    /* Load CR3 = boot_pml4 */
    movl $boot_pml4, %eax
    movl %eax, %cr3

    /* Enable PAE (CR4.PAE = bit 5) */
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    /* Enable Long Mode (EFER.LME = bit 8) + No-Execute (EFER.NXE = bit 11) */
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16) */
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16)), %eax
    movl %eax, %cr0

    /* Load temporary 64-bit GDT and far jump to 64-bit code */
    lgdt boot_gdt_ptr
    ljmp $0x08, $_start64_low

.align 8
boot_gdt:
    .quad 0x0000000000000000        /* 0x00: null */
    .quad 0x00AF9A000000FFFF        /* 0x08: 64-bit kernel code (L=1, DPL=0) */
    .quad 0x00CF92000000FFFF        /* 0x10: 64-bit kernel data (DPL=0, L=0) */
boot_gdt_end:

boot_gdt_ptr:
    .word boot_gdt_end - boot_gdt - 1
    .long boot_gdt

.code64
_start64_low:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %fs
    movw %ax, %gs

    /* Jump to higher-half virtual address */
    movabs $_start64_high, %rax
    jmp *%rax

.section .text, "ax"
.code64
.global _start64_high
_start64_high:
    /* Preserve boot arguments (RDI = boot_info_phys, RSI = magic) */
    movl %edi, %r12d
    movl %esi, %r13d

    /* Switch GDTR to higher-half gdt64 BEFORE unmapping low-half identity [0, 4 MiB) */
    leaq gdt64(%rip), %rax
    movq %rax, gdt64_ptr + 2(%rip)
    lgdt gdt64_ptr(%rip)

    /* Populate 4 KiB W^X page table boot_pt_kern for boot_pd_high[1] ([2 MiB, 4 MiB)):
     *   [__text_start, __text_end)     -> RO + X  (P)
     *   [__rodata_start, __rodata_end) -> RO + NX (P | NX)
     *   .boot.text (< __boot_bss_start)-> RO + NX (P | NX)
     *   .boot.bss, .data, .bss, rest   -> RW + NX (P | RW | NX) */
    movabs $(KERNEL_VMA + boot_pt_kern), %rdi
    leaq __text_start(%rip), %r8
    leaq __text_end(%rip), %r9
    leaq __rodata_start(%rip), %r10
    leaq __rodata_end(%rip), %r11
    movabs $(KERNEL_VMA + __boot_bss_start), %rsi
    movabs $0x8000000000000000, %rbx
    xorl %ecx, %ecx
.Lptk_loop:
    movq %rcx, %rax
    shlq $12, %rax
    addq $0x00200000, %rax          /* phys = 2 MiB + rcx * 4 KiB */
    movabs $KERNEL_VMA, %rdx
    addq %rax, %rdx                 /* vaddr = KERNEL_VMA + phys */
    cmpq %r8, %rdx
    jb .Lptk_below_text
    cmpq %r9, %rdx
    jae .Lptk_above_text
    orq $0x01, %rax                 /* .text: RO + X */
    jmp .Lptk_store
.Lptk_below_text:
    cmpq %rsi, %rdx
    jae .Lptk_rw_nx                 /* .boot.bss: RW + NX (includes live boot_pt_user) */
    orq %rbx, %rax
    orq $0x01, %rax                 /* dead .boot.text: RO + NX */
    jmp .Lptk_store
.Lptk_above_text:
    cmpq %r10, %rdx
    jb .Lptk_rw_nx
    cmpq %r11, %rdx
    jae .Lptk_rw_nx
    orq %rbx, %rax
    orq $0x01, %rax                 /* .rodata + .dew_extable: RO + NX */
    jmp .Lptk_store
.Lptk_rw_nx:
    orq %rbx, %rax
    orq $0x03, %rax                 /* .data, .bss, stacks, unused: RW + NX */
.Lptk_store:
    movq %rax, (%rdi,%rcx,8)
    incq %rcx
    cmpq $512, %rcx
    jb .Lptk_loop

    /* Install 4 KiB W^X boot_pt_kern into boot_pd_high[1] (P | RW, U=0, NX=0 at PD level) */
    movabs $(KERNEL_VMA + boot_pd_high), %rax
    movabs $boot_pt_kern, %rdx
    orq $0x03, %rdx
    movq %rdx, 8(%rax)

    /* Unmap low-half identity PD[0] ([0, 2 MiB)) and bind PD[1] ([0x0020_0000, 0x0040_0000))
     * to boot_pt_user[0] so the 64 MiB hardware user window spans [0x0020_0000, 0x0420_0000). */
    movabs $(KERNEL_VMA + boot_pd_user), %rax
    movq $0, 0(%rax)
    movabs $boot_pt_user, %rdx
    orq $0x07, %rdx
    movq %rdx, 8(%rax)
    movq %cr3, %rax
    movq %rax, %cr3

    /* Zero higher-half .bss [__bss_start, __bss_end) */
    leaq __bss_start(%rip), %rdi
    leaq __bss_end(%rip), %rcx
    subq %rdi, %rcx
    shrq $3, %rcx
    xorq %rax, %rax
    cld
    rep stosq

    /* Install 16-byte-aligned higher-half boot stack */
    leaq __stack_top(%rip), %rsp
    andq $-16, %rsp

    /* Enable hardware SSE/SSE2 for Ring-3 Linux x86_64 ABI (kernel stays --no-simd) */
    movq %cr0, %rax; andq $~((1 << 2) | (1 << 3)), %rax; orq $(1 << 1), %rax; movq %rax, %cr0
    movq %cr4, %rax; orq $((1 << 9) | (1 << 10)), %rax; movq %rax, %cr4

    /* Program IA32_PAT PA1=WC (0x01) & enable AVX/OSXSAVE (CR4.18 + XCR0=7) */
    movl $1, %eax; cpuid
    testl $(1 << 16), %edx; jz .Lno_pat
    pushq %rcx; movl $0x277, %ecx; movl $0x00070106, %eax; movl $0x00070406, %edx; wrmsr; popq %rcx
.Lno_pat:
    testl $(1 << 26), %ecx; jz .Lno_avx
    testl $(1 << 28), %ecx; jz .Lno_avx
    movq %cr4, %rax; orq $(1 << 18), %rax; movq %rax, %cr4
    xorl %ecx, %ecx; xgetbv; orl $7, %eax; xsetbv; movb $1, x86_has_xsave(%rip)
.Lno_avx:

    /* Detect & enable hardware SMEP (CR4.20) and SMAP (CR4.21) via CPUID leaf 7 */
    xorl %eax, %eax
    cpuid
    cmpl $7, %eax
    jb .Lno_smap_smep
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    movq %cr4, %rax
    testl $(1 << 7), %ebx           /* CPUID.7.0:EBX[7] = SMEP */
    jz .Lcheck_smap
    orq $(1 << 20), %rax            /* CR4.SMEP */
.Lcheck_smap:
    testl $(1 << 20), %ebx          /* CPUID.7.0:EBX[20] = SMAP */
    jz .Lapply_cr4
    orq $(1 << 21), %rax            /* CR4.SMAP */
    movb $1, x86_has_smap(%rip)
.Lapply_cr4:
    movq %rax, %cr4
    cmpb $0, x86_has_smap(%rip)
    jz .Lno_smap_smep
    clac
.Lno_smap_smep:

    /* Install higher-half GDT, TSS (rsp0 + IST1 #DF), 256-entry IDT, per-CPU GS, and syscall MSRs */
    call arch_x86_cpu_init

    /* Call Dew kernel entry: kmain(boot_magic: U64, boot_info_phys: U64) */
    movq %r13, %rdi
    movq %r12, %rsi
    xorq %rbp, %rbp
    call kmain

.global arch_x86_ap_entry64
arch_x86_ap_entry64:
    movw $0x10, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %ss
    lgdt gdt64_ptr(%rip); lidt idt64_ptr(%rip)
    movl x86_ap_launch_id(%rip), %edi
    movl %edi, %eax; andl $15, %eax; shll $12, %eax
    leaq __x86_ap_stacks + 4096(%rip), %rsp; addq %rax, %rsp; andq $-16, %rsp
    xorq %rbp, %rbp; call k_x86_ap_main
.global arch_x86_halt_loop
arch_x86_halt_loop:
    cli; hlt; jmp arch_x86_halt_loop

.section .bss, "aw", @nobits
.global x86_has_smap, x86_has_xsave
x86_has_smap: .space 1
x86_has_xsave: .space 1
.balign 4
.global x86_ap_launch_id
x86_ap_launch_id: .space 4
.balign 16
__x86_ap_stacks: .space 65536
