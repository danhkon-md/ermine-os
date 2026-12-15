; Ermine / NEST — Arena 2: intento hostil de secuestro de CPU (cli; hlt; jmp .)
; El micro-monitor Kaishakunin intercepta HLT (EXITCODE = 0x78) antes del cuelgue.
bits 32
org 0x1000

    mov eax, 0xBAD0C110
    cli
    hlt
    jmp $
