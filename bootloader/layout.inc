; Disque systeme : secteur de demarrage, secteur de controle, puis deux
; emplacements pour le noyau. Memes valeurs dans kernel/update.c.
CONTROL_LBA   equ 1
CONTROL_MAGIC equ 0x42414F4C       ; "LOAB"
SLOT_LBA      equ 8
SLOT_SECTORS  equ 1024
TRY_ARMED     equ 1                ; l'autre emplacement est a essayer
TRY_USED      equ 2                ; essaye, pas encore confirme par le noyau
