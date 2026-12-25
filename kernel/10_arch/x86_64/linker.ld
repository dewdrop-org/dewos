/* DewOS x86_64 Higher-Half Linker Script (PVH + Multiboot2)
 * Physical LMA base: 0x0000000000200000 (2 MiB)
 * Higher-half VMA:   0xFFFFFFFF80000000 (-2 GiB, mcmodel=kernel)
 */

ENTRY(_start)

KERNEL_LMA = 0x00200000;
KERNEL_VMA = 0xFFFFFFFF80000000;

PHDRS
{
    boot    PT_LOAD FLAGS(5); /* R | X */
    boot_rw PT_LOAD FLAGS(6); /* R | W */
    note    PT_NOTE FLAGS(4); /* R */
    text    PT_LOAD FLAGS(5); /* R | X */
    rodata  PT_LOAD FLAGS(4); /* R */
    data    PT_LOAD FLAGS(6); /* R | W */
}

SECTIONS
{
    /* Physical 32-bit boot trampoline at 2 MiB (identity-mapped during boot) */
    . = KERNEL_LMA;

    .boot.text ALIGN(4096) : AT(KERNEL_LMA)
    {
        KEEP(*(.multiboot2))
        KEEP(*(.text.boot))
    } :boot

    .note.Xen ALIGN(4) : AT(ADDR(.note.Xen))
    {
        KEEP(*(.note.Xen))
    } :boot :note

    .boot.bss ALIGN(4096) (NOLOAD) : AT(ADDR(.boot.bss))
    {
        __boot_bss_start = .;
        *(.bss.boot_pt)
    } :boot_rw

    __boot_end_phys = ALIGN(4096);

    /* Higher-half kernel sections (VMA = KERNEL_VMA + phys) */
    . = KERNEL_VMA + __boot_end_phys;

    .text ALIGN(4096) : AT(ADDR(.text) - KERNEL_VMA)
    {
        __text_start = .;
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    } :text

    .rodata ALIGN(4096) : AT(ADDR(.rodata) - KERNEL_VMA)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(8);
        __start_dew_extable = .;
        KEEP(*(.dew_extable))
        __stop_dew_extable = .;
        . = ALIGN(4096);
        __rodata_end = .;
    } :rodata

    .data ALIGN(4096) : AT(ADDR(.data) - KERNEL_VMA)
    {
        __data_start = .;
        *(.data .data.*)
        . = ALIGN(4096);
        __data_end = .;
    } :data

    .bss ALIGN(4096) : AT(ADDR(.bss) - KERNEL_VMA)
    {
        __bss_start = .;
        *(.bss.page_tables)
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __stack_bottom = .;
        . += 65536;
        . = ALIGN(4096);
        __stack_top = .;
        __bss_end = .;
    } :data

    __kernel_end = .;

    ASSERT((__kernel_end - KERNEL_VMA) <= 0x00400000, "x86_64 kernel image exceeds 2 MiB boot_pt_kern window")

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.comment*)
        *(.note.gnu.*)
    }
}
