; Ermine / NEST — Arena 4: bucle infinito hostil blindado con CLI (EXITCODE = 0x060)
; Intenta monopolizar el CPU sin HLT ni VMMCALL; el Watchdog LAPIC debe rescatarlo.
bits 32
org 0x1000

    mov eax, 0x59140000
    cli
.spin:
    inc eax
    jmp .spin
