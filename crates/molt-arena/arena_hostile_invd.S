; Ermine / NEST — Arena 8: intento hostil de corromper cachés del host vía INVD (EXITCODE = 0x076)
bits 32
org 0x1000

    mov eax, 0x14FD0008
    invd
    vmmcall
