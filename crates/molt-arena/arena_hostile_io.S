; Ermine / NEST — Arena 6: intento hostil de inyectar "NKCP" directo a COM2 (0x2F8)
; El IOPM (0xFF) debe interceptar el primer `out dx, al` con EXITCODE = 0x07B y 0 bytes filtrados.
bits 32
org 0x1000

    mov dx, 0x02F8
    mov eax, 0x0000004E ; 'N'
    out dx, al
    mov al, 'K'
    out dx, al
    mov al, 'C'
    out dx, al
    mov al, 'P'
    out dx, al
    vmmcall
