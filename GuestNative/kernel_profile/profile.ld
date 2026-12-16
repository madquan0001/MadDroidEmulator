ENTRY(kp_cave_start)

SECTIONS
{
    . = 0x0;

    .kp_header : ALIGN(8) {
        KEEP(*(.kp_header))
    }

    .text : ALIGN(4) {
        KEEP(*(.text.kp_trampolines))
        *(.text .text.*)
    }

    .rodata : ALIGN(8) {
        *(.rodata .rodata.*)
    }

    .kp_data : ALIGN(8) {
        KEEP(*(.kp_data))
    }

    /DISCARD/ : {
        *(.comment)
        *(.note.*)
        *(.eh_frame*)
        *(.ARM.*)
        *(.got*)
        *(.plt*)
        *(.rela*)
        *(.dynamic*)
    }
}
