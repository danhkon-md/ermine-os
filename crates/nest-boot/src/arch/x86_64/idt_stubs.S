/* Ermine / NEST — Stubs IDT en ensamblador puro (x86_64) */
.section .text, "ax", @progbits

/* #DF (vector 8, con código de error en [rsp], RIP en [rsp + 8]) */
.global isr_df
.type isr_df, @function
isr_df:
    cld
    mov rdi, 8
    mov rsi, [rsp]
    mov rdx, [rsp + 8]
    call nest_exception_handler
.size isr_df, . - isr_df

/* #GP (vector 13, con código de error en [rsp], RIP en [rsp + 8]) */
.global isr_gp
.type isr_gp, @function
isr_gp:
    cld
    mov rdi, 13
    mov rsi, [rsp]
    mov rdx, [rsp + 8]
    call nest_exception_handler
.size isr_gp, . - isr_gp

/* #PF (vector 14, con código de error en [rsp], RIP en [rsp + 8]) */
.global isr_pf
.type isr_pf, @function
isr_pf:
    cld
    mov rdi, 14
    mov rsi, [rsp]
    mov rdx, [rsp + 8]
    call nest_exception_handler
.size isr_pf, . - isr_pf

/* Local APIC Timer Watchdog (vector 0x40, sin código de error) */
.global isr_apic_timer
.type isr_apic_timer, @function
isr_apic_timer:
    /* Al entrar a un ISR sin código de error, RSP % 16 == 8.
       Guardar 9 registros (72 B) alinea RSP a 16 bytes antes del call. */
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
