BITS 64

SECTION .rodata align=16
GLOBAL dlc_diag_blob_start
GLOBAL dlc_diag_blob_end

dlc_diag_blob_start:
    INCBIN "dlc_diag.bin"
dlc_diag_blob_end:

SECTION .note.GNU-stack noalloc noexec nowrite progbits
