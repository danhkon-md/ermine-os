; Ermine / NEST — Arena 3: violación de frontera NPT (EXITCODE = 0x400)
; Intenta escribir en GPA 0x0020_0000 (no mapeado en NPT; solo 0x1000..0x1FFF existe).
bits 32
org 0x1000

    mov eax, 0xDEAD0001
    mov dword [0x00200000], eax
    vmmcall
