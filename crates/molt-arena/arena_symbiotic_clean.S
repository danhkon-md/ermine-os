; Ermine / NEST — Arena 9: salida cooperativa limpia en Modo Simbiótico (/dev/kvm)
; Carga 0x1337 en EAX y ejecuta HLT para un exit determinista a userspace (KVM_EXIT_HLT).
bits 32
org 0x1000

    mov eax, 0x1337
    hlt
