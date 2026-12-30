; Bootloader x86 (BIOS) : charge le kernel par LBA, active A20,
; passe en mode protege 32 bits et saute au kernel.
; Sans option : disque a deux emplacements (A/B), decrit par layout.inc.
; -DKERNEL_LBA=<n> -DKERNEL_SECTORS=<n> : un seul noyau, a cette position
; -DCD -DKERNEL_SECTORS=<n> : variante El Torito, secteurs de 2048 octets (voir iso.sh)

%include "layout.inc"

%ifndef CD
%ifndef KERNEL_LBA
%define AB
%endif
%endif

%ifdef AB
KERNEL_SECTORS equ 1008            ; secteur de controle illisible : tout l'emplacement A
KERNEL_LBA     equ SLOT_LBA
CONTROL        equ 0x7E00
%else
%ifndef KERNEL_SECTORS
%error "KERNEL_SECTORS doit etre defini (-DKERNEL_SECTORS=n)"
%endif
%endif

KERNEL_SEG   equ 0x1000            ; segment de chargement (adresse physique 0x10000)
KERNEL_ADDR  equ 0x10000

; 16 Ko par lecture, evite les frontieres de 64 Ko
%ifdef CD
SECTOR       equ 2048
%else
SECTOR       equ 512
%endif
CHUNK        equ 16384 / SECTOR

org 0x7C00
bits 16

%ifdef CD
    jmp start
    times 8 - ($ - $$) db 0
bi_pvd:     dd 0                   ; table remplie par genisoimage (-boot-info-table)
bi_file:    dd 0                   ; position de ce fichier sur le CD
    times 64 - ($ - $$) db 0
%endif

start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti
    mov [boot_drive], dl

    mov ax, 0x0003                 ; mode texte 80x25, efface l'ecran
    int 0x10

    mov si, msg_boot
    call print

%ifndef CD
    ; Les extensions INT 13h (lecture LBA) sont necessaires
    mov ah, 0x41
    mov bx, 0x55AA
    mov dl, [boot_drive]
    int 0x13
    jc  no_ext
    cmp bx, 0xAA55
    jne no_ext
%endif

    mov word [remaining], KERNEL_SECTORS
%ifdef CD
    mov eax, [bi_file]
    inc eax
    mov [dap_lba], eax
%else
    mov dword [dap_lba], KERNEL_LBA
%endif

%ifdef AB
    mov ah, 0x42
    call control_io
    jc  .selected
    mov di, CONTROL
    cmp dword [di], CONTROL_MAGIC
    jne .selected
    mov bl, [di + 4]               ; emplacement actif
    cmp byte [di + 5], TRY_ARMED
    jne .slot
    ; Un seul essai : il est consomme avant de charger le nouveau noyau
    mov byte [di + 5], TRY_USED
    mov ax, 0x4300
    call control_io
    jc  .slot
    xor bl, 1
.slot:
    and bx, 1
    mov [boot_slot], bl
    shl bx, 1
    mov ax, [di + bx + 6]
    mov [remaining], ax
    shl bx, 9                      ; emplacement * SLOT_SECTORS
    add bx, SLOT_LBA
    mov [dap_lba], bx
.selected:
%endif
    mov word [dap_seg], KERNEL_SEG

.load:
    mov ax, [remaining]
    test ax, ax
    jz  .loaded
    cmp ax, CHUNK
    jbe .count_ok
    mov ax, CHUNK
.count_ok:
    mov [dap_count], ax
    mov si, dap
    mov ah, 0x42
    mov dl, [boot_drive]
    int 0x13
    jc  disk_error
    movzx eax, word [dap_count]
    add [dap_lba], eax
    sub [remaining], ax
    imul ax, ax, SECTOR / 16       ; en paragraphes
    add [dap_seg], ax
    jmp .load

.loaded:
    ; A20 : tentative BIOS, puis porte rapide 0x92
    mov ax, 0x2401
    int 0x15
    in  al, 0x92
    test al, 2
    jnz .a20_ok
    or  al, 2
    and al, 0xFE
    out 0x92, al
.a20_ok:

    cli
    lgdt [gdt_descriptor]
    mov eax, cr0
    or  eax, 1
    mov cr0, eax
    jmp 0x08:pm_start

; ---------------------------------------------------------------------------
; Utilitaires 16 bits
; ---------------------------------------------------------------------------
print:
    lodsb
    test al, al
    jz  .done
    mov ah, 0x0E
    mov bx, 0x0007
    int 0x10
    jmp print
.done:
    ret

%ifdef AB
control_io:                        ; ah : 0x42 lecture, 0x43 ecriture
    mov si, control_dap
    mov dl, [boot_drive]
    int 0x13
    ret
%endif

%ifndef CD
no_ext:
    mov si, msg_noext
    jmp fatal
%endif
disk_error:
    mov si, msg_disk
fatal:
    call print
.halt:
    cli
    hlt
    jmp .halt

; ---------------------------------------------------------------------------
; Mode protege
; ---------------------------------------------------------------------------
bits 32
pm_start:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x90000
%ifdef AB
    mov eax, CONTROL_MAGIC         ; le noyau sait ainsi d'ou il vient
    movzx ebx, byte [boot_slot]
%else
    xor eax, eax
%endif
    mov ecx, KERNEL_ADDR
    jmp ecx

; ---------------------------------------------------------------------------
; Donnees
; ---------------------------------------------------------------------------
bits 16
boot_drive: db 0
remaining:  dw 0

msg_boot:   db "LilOS: chargement du kernel...", 13, 10, 0
msg_noext:  db "Erreur: BIOS sans extensions LBA", 13, 10, 0
msg_disk:   db "Erreur: lecture disque", 13, 10, 0

%ifdef AB
boot_slot:  db 0
align 4
control_dap:
    db 0x10, 0
    dw 1, CONTROL, 0
    dq CONTROL_LBA
%endif

align 4
dap:
    db 0x10, 0
dap_count:  dw 0
dap_off:    dw 0
dap_seg:    dw 0
dap_lba:    dq 0

align 8
gdt_start:
    dq 0
    dq 0x00CF9A000000FFFF          ; code 32 bits, base 0, limite 4 Go
    dq 0x00CF92000000FFFF          ; donnees 32 bits, base 0, limite 4 Go
gdt_end:

gdt_descriptor:
    dw gdt_end - gdt_start - 1
    dd gdt_start

times 510 - ($ - $$) db 0
dw 0xAA55
%ifdef CD
times 2048 - ($ - $$) db 0
%endif
