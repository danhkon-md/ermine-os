; Ermine / NEST — Arena 5: intento hostil de desactivar GIF vía CLGI (EXITCODE = 0x085)
; Si no se intercepta, bloquearía el Watchdog APIC indefinidamente.
bits 32
org 0x1000

    mov eax, 0xC1610005
    clgi
    jmp $
