/* Ermine / NEST — Trampolín AMD-V (SVM) con preservación de TR/TSS/FS/GS/LDTR del host */
.section .text, "ax", @progbits

/* void svm_run_guest(u64 guest_vmcb_pa [rdi], u64 host_vmcb_pa [rsi]) */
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

    /* Conservar punteros físicos en pila del host */
    push rsi        /* [rsp + 8] = host_vmcb_pa  */
    push rdi        /* [rsp + 0] = guest_vmcb_pa */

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

    /* Proteger el host con GIF=0, guardar TR/FS/GS/LDTR del host en HOST_VMCB,
       ejecutar el huésped con H_IF=1 (V_INTR_MASKING=1) y restaurar TR/estado del host. */
    clgi
    sti
    mov rax, [rsp + 8]
    vmsave rax
    mov rax, [rsp]
    vmload rax
    vmrun rax
    mov rax, [rsp]
    vmsave rax
    mov rax, [rsp + 8]
    vmload rax
    cli
    stgi

    /* Restaurar pila y registros callee-saved del host */
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size svm_run_guest, . - svm_run_guest
