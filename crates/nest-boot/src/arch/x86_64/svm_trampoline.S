/* Ermine / NEST — Trampolín AMD-V (SVM) para el micro-monitor Kaishakunin */
.section .text, "ax", @progbits

.global svm_run_guest
.type svm_run_guest, @function
svm_run_guest:
    /* Guardar registros callee-saved del host (System V AMD64 ABI) */
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    /* rdi = dirección física del VMCB (alineado a 4 KiB) */
    mov rax, rdi
    push rax

    /* Limpiar GPRs hacia el huésped para evitar fugas de estado del host */
    xor rbx, rbx
    xor rcx, rcx
    xor rdx, rdx
    xor rsi, rsi
    xor rdi, rdi
    xor rbp, rbp
    xor r8, r8
    xor r9, r9
    xor r10, r10
    xor r11, r11
    xor r12, r12
    xor r13, r13
    xor r14, r14
    xor r15, r15

    /* Entrada/salida bare-metal al huésped AMD-V */
    clgi
    vmload rax
    vmrun rax
    mov rax, [rsp]
    vmsave rax
    stgi

    /* Restaurar pila y registros callee-saved del host */
    pop rax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size svm_run_guest, . - svm_run_guest
