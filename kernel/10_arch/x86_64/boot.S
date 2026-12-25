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
boot_pml4:
    .space 4096
boot_pdpt_low:
    .space 4096
boot_pdpt_high:
    .space 4096
boot_pd_0:
    .space 4096
.global boot_pt_user
boot_pt_user:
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

    /* Zero early boot page tables (5 * 4096 bytes = 5120 dwords) */
    movl $boot_pml4, %edx
    movl $5120, %ecx
    xorl %eax, %eax
1:
    movl %eax, (%edx)
    addl $4, %edx
    decl %ecx
    jnz 1b

    /* PML4[0] -> boot_pdpt_low (U=1 so user page at 0x400000 is Ring-3 accessible) */
    movl $boot_pdpt_low, %eax
    orl $0x07, %eax                 /* P | RW | U */
    movl %eax, boot_pml4

    /* PML4[511] -> boot_pdpt_high (0xFFFFFFFF80000000 higher-half kernel, U=0 supervisor-only) */
    movl $boot_pdpt_high, %eax
    orl $0x03, %eax
    movl %eax, boot_pml4 + 511 * 8

    /* PDPT_low[0] -> boot_pd_0 (U=1); PDPT_high[510] -> boot_pd_0 (U=0, supervisor-only) */
    movl $boot_pd_0, %eax
    orl $0x07, %eax
    movl %eax, boot_pdpt_low
    movl $boot_pd_0, %eax
    orl $0x03, %eax
    movl %eax, boot_pdpt_high + 510 * 8

    /* Map first 16 MiB using eight 2 MiB huge pages (P | RW | PS = 0x83, supervisor-only) */
    xorl %ecx, %ecx
2:
    movl %ecx, %eax
    shll $21, %eax                  /* ecx * 2 MiB */
    orl $0x83, %eax
    movl %eax, boot_pd_0(,%ecx,8)
    movl $0, boot_pd_0 + 4(,%ecx,8)
    incl %ecx
    cmpl $8, %ecx
    jl 2b

    /* Map PD[2] (0x400000..0x600000) via live 4 KiB page table boot_pt_user (P|RW|U = 0x07).
     * Individual 4 KiB PTEs start unmapped (P=0) and are mapped with hardware W^X by VMM/ELF loader. */
    movl $boot_pt_user, %eax
    orl $0x07, %eax
    movl %eax, boot_pd_0 + 2 * 8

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
    movq %cr0, %rax
    andq $~(1 << 2), %rax           /* clear CR0.EM */
    orq $(1 << 1), %rax             /* set CR0.MP */
    movq %rax, %cr0
    movq %cr4, %rax
    orq $((1 << 9) | (1 << 10)), %rax /* CR4.OSFXSR | CR4.OSXMMEXCPT */
    movq %rax, %cr4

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

    /* Call Dew kernel entry: kmain(boot_magic: U64, boot_info_phys: U64) */
    movq %r13, %rdi
    movq %r12, %rsi
    xorq %rbp, %rbp
    call kmain

.global arch_x86_halt_loop
arch_x86_halt_loop:
    cli
    hlt
    jmp arch_x86_halt_loop

.section .bss, "aw", @nobits
.global x86_has_smap
x86_has_smap:
    .space 1
