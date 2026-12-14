/* Ermine / NEST — Punto de entrada y parada bare-metal (x86_64) */
.section .text.entry, "ax", @progbits

.global _start
.type _start, @function
_start:
    cli
    cld
    xor rbp, rbp
    call nest_main
    jmp nest_halt
.size _start, . - _start

.global nest_halt
.type nest_halt, @function
nest_halt:
    cli
1:
    hlt
    jmp 1b
.size nest_halt, . - nest_halt
