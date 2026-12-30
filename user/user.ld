ENTRY(_start)

SECTIONS
{
    . = 0;                      /* le noyau choisit l'adresse et applique .rel.dyn */

    /* en-tete lu par le chargeur du noyau */
    .header : {
        LONG(0x474F5250)
        LONG(_start)
        LONG(__text_end)
        LONG(__data_end)
        LONG(__bss_end)
        LONG(__rel_start)
        LONG(__rel_end)
    }

    .text : {
        *(.text.start)
        *(.text .text.*)
        *(.rodata .rodata.*)
    }

    .rel.dyn : {
        __rel_start = .;
        *(.rel.*)
        __rel_end = .;
    }

    .dyn : {
        *(.dynamic) *(.dynsym) *(.dynstr) *(.hash) *(.gnu.hash)
        . = ALIGN(4096);
        __text_end = .;
    }

    .data : {
        *(.data .data.*)
        __data_end = .;
    }

    .bss : {
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(4);
        __bss_end = .;
    }

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame)
        *(.note .note.*)
    }
}
