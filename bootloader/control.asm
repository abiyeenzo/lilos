; Secteur de controle d'une image neuve : emplacement A actif, B vide.
; nasm -f bin -DKERNEL_SECTORS=<n> control.asm
%include "layout.inc"
    dd CONTROL_MAGIC
    db 0                           ; emplacement actif
    db 0                           ; essai
    dw KERNEL_SECTORS, 0           ; taille de A et de B, en secteurs
    dw 0
    dd 0                           ; plus haute version confirmee
times (SLOT_LBA - CONTROL_LBA) * 512 - ($ - $$) db 0
