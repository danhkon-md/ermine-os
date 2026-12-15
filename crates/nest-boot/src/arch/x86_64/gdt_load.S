/* Ermine / NEST — Carga de GDT propia de 64 bits, recarga de CS (0x08) vía retfq y LTR (0x18) */
.section .text, "ax", @progbits

/* void gdt_load_and_reload(const Gdtr *gdtr_ptr [rdi], u16 tss_selector [si]) */
.global gdt_load_and_reload
.type gdt_load_and_reload, @function
gdt_load_and_reload:
    lgdt [rdi]

    /* Recargar selectores de datos con Kernel Data64 (0x10) */
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax

    /* Recargar CS con Kernel Code64 (0x08) mediante far return */
    push 0x08
    lea rax, [rip + 1f]
    push rax
    retfq
1:
    /* Cargar selector TSS (0x18) en el Task Register (TR) */
    ltr si
    ret
.size gdt_load_and_reload, . - gdt_load_and_reload
