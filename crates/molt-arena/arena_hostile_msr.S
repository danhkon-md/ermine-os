; Ermine / NEST — Arena 7: intento hostil de sabotear IA32_APIC_BASE (0x1B) vía WRMSR
; El MSRPM (0xFF) debe interceptar `wrmsr` con EXITCODE = 0x07C y EXITINFO1 = 1.
bits 32
org 0x1000

    mov ecx, 0x0000001B ; MSR IA32_APIC_BASE
    xor edx, edx
    xor eax, eax        ; Intentar deshabilitar Local APIC (bit 11 = 0)
    wrmsr
    vmmcall
