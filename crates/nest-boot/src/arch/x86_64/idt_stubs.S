/* Ermine / NEST — Stubs IDT en ensamblador puro (x86_64 Long Mode)
 *
 * Invariante de alineación de pila en x86_64 Long Mode (AMD64 APM Vol. 2):
 * 1. Antes de empujar el marco de interrupción, la CPU alinea RSP a 16 bytes (RSP &= ~0xF).
 * 2. Luego empuja 5 qwords (SS, RSP, RFLAGS, CS, RIP = 40 B) => RSP % 16 == 8.
 * 3. Las excepciones con error code empujan un 6.º qword (48 B) => RSP % 16 == 0.
 * 4. Las excepciones SIN error code ejecutan `push 0` en el stub para igualar 48 B (RSP % 16 == 0).
 * 5. Al empujar el número de vector (56 B => RSP % 16 == 8) y hacer `pop rdi` en
 *    `isr_exception_common`, RSP vuelve a quedar alineado a 16 bytes (RSP % 16 == 0) justo
 *    antes de `call nest_exception_handler` (requisito exacto de System V AMD64 ABI).
 * 6. Para IRQs / NMI sin error code (RSP % 16 == 8), empujar 9 registros volátiles (72 B)
 *    lleva RSP % 16 == 0 justo antes de `call`.
 */
.section .text, "ax", @progbits

.macro ISR_NOERR vec
.global isr_exc_\vec
.type isr_exc_\vec, @function
isr_exc_\vec:
    push 0
    push \vec
    jmp isr_exception_common
.size isr_exc_\vec, . - isr_exc_\vec
.endm

.macro ISR_ERR vec
.global isr_exc_\vec
.type isr_exc_\vec, @function
isr_exc_\vec:
    push \vec
    jmp isr_exception_common
.size isr_exc_\vec, . - isr_exc_\vec
.endm

/* 32 excepciones arquitectónicas x86_64 (vectores 0..31; vector 2 es NMI dedicado) */
ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8   /* #DF — corre sobre IST1 (8 KiB) */
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13  /* #GP */
ISR_ERR   14  /* #PF */
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31

.type isr_exception_common, @function
isr_exception_common:
    pop rdi             /* vector; ahora RSP % 16 == 0 */
    mov rsi, [rsp]      /* error_code (o 0 sintético) */
    mov rdx, [rsp + 8]  /* RIP */
    cld
    call nest_exception_handler
.size isr_exception_common, . - isr_exception_common

/* NMI (vector 2) — corre sobre IST2 (8 KiB), no escribe EOI en LAPIC */
.global isr_nmi
.type isr_nmi, @function
isr_nmi:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11

    cld
    call nest_nmi_handler

    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    iretq
.size isr_nmi, . - isr_nmi

/* Local APIC Timer Watchdog (vector 0x40, sin código de error) */
.global isr_apic_timer
.type isr_apic_timer, @function
isr_apic_timer:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11

    cld
    call nest_apic_timer_handler

    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    iretq
.size isr_apic_timer, . - isr_apic_timer

/* Vector espurio del Local APIC (0xFF): retorno silencioso sin EOI */
.global isr_spurious
.type isr_spurious, @function
isr_spurious:
    iretq
.size isr_spurious, . - isr_spurious

.section .rodata
.align 8
.global isr_exception_table
isr_exception_table:
    .quad isr_exc_0
    .quad isr_exc_1
    .quad isr_nmi
    .quad isr_exc_3
    .quad isr_exc_4
    .quad isr_exc_5
    .quad isr_exc_6
    .quad isr_exc_7
    .quad isr_exc_8
    .quad isr_exc_9
    .quad isr_exc_10
    .quad isr_exc_11
    .quad isr_exc_12
    .quad isr_exc_13
    .quad isr_exc_14
    .quad isr_exc_15
    .quad isr_exc_16
    .quad isr_exc_17
    .quad isr_exc_18
    .quad isr_exc_19
    .quad isr_exc_20
    .quad isr_exc_21
    .quad isr_exc_22
    .quad isr_exc_23
    .quad isr_exc_24
    .quad isr_exc_25
    .quad isr_exc_26
    .quad isr_exc_27
    .quad isr_exc_28
    .quad isr_exc_29
    .quad isr_exc_30
    .quad isr_exc_31
