# 02. Kaishakunin: Hipervisor AMD-V (SVM), VMCB, NPT y Watchdog APIC

Este documento detalla el diseño y los contratos binarios del micro-monitor **Kaishakunin** (`crates/nest-boot/src/arch/x86_64/svm.rs`, `svm_trampoline.S`, `apic.rs`, `idt.rs` e `idt_stubs.S`) para ejecutar arenas del **Protocolo Seppuku** sobre silicio AMD-V (`x86_64-unknown-none`) con aislamiento de memoria NPT y preempción hermética por hardware.

---

## 1. Secuencia de inicialización (SVM + IDT + Local APIC)

1. **Verificación CPUID:**
   - `CPUID 0x8000_0001` (`ECX` bit 2): soporte de **SVM**.
   - `CPUID 0x8000_000A` (`EDX` bit 0): soporte de **NPT** (*Nested Page Tables*), revisión SVM y `NASID` máximo.
2. **Enmascaramiento PIC 8259 e IDT mínima (`idt.rs` + `idt_stubs.S`):**
   - Antes de abrir cualquier ventana de interrupciones se enmascaran por completo ambos PICs legados (`out 0x21, 0xFF`, `out 0xA1, 0xFF`).
   - Se lee dinámicamente el selector `CS` provisto por Limine v8 (`0x0028`) y se carga una IDT de 256 entradas (`4096` bytes en `.bss`):
     - Vectores `8` (`#DF`), `13` (`#GP`) y `14` (`#PF`): stubs ensamblador que imprimen vector, código de error, `RIP` (y `CR2` en `#PF`) por `COM1` y llaman a `nest_halt`.
     - Vector `0x40` (`isr_apic_timer`): preserva los 9 registros volátiles alineando `RSP` a 16 bytes, incrementa `WATCHDOG_FIRES` (`AtomicU64`), escribe `0` en `LAPIC EOI` (`0x0B0`) y retorna con `iretq`.
     - Vector `0xFF` (`isr_spurious`): retorno silencioso `iretq` sin escribir `EOI`.
3. **Mapeo MMIO seguro del Local APIC (`apic.rs`):**
   - Lee `MSR IA32_APIC_BASE` (`0x1B`), asegura el bit 11 (`APIC Global Enable`) y obtiene la dirección física real (`& 0x000F_FFFF_FFFF_F000`, `0xFEE0_0000`).
   - Camina las tablas de páginas activas del host desde `CR3` usando el offset de `HhdmRequest` (`0xffff800000000000`).
   - Si Limine mapeó la región con páginas enormes de 1 GiB (`PDPT.PS = 1`) o 2 MiB (`PD.PS = 1`), las divide poblando todas las 512 entradas hermanas con sus flags originales (`APIC_PD`, `APIC_PT` en `.bss`) para no dejar huecos en HHDM, y aplica `Present | Writable | PWT | PCD` (uncacheable) **únicamente** a la entrada final de 4 KiB del LAPIC, invalidando TLB con recarga de `CR3` / `invlpg`.
   - Habilita el Local APIC (`TPR = 0`, `SVR = 0x1FF`, `TIMER_DCR = 0x03` divisor 16, `LVT_TIMER` enmascarado inicialmente).
4. **Activación AMD-V (SVM) y traducción física:**
   - Revisa `MSR VM_CR` (`0xC001_0114`, bit `SVMDIS = 0`), habilita `EFER.SVME` (bit 12 de `MSR 0xC000_0080`) y escribe la dirección física de `HSAVE_AREA` (4 KiB) en `MSR VM_HSAVE_PA` (`0xC001_0117`).
   - La traducción virtual → física de todos los buffers estáticos de `.bss` usa `LIMINE_EXECUTABLE_ADDRESS_REQUEST` (`(vaddr - virtual_base) + physical_base`).

---

## 2. Tabla de offsets del `VMCB` (`#[repr(C, align(4096))]`, 4096 bytes)

Todos los offsets están verificados en tiempo de compilación mediante aserciones `const` (`size_of` y `offset_of!`) en `crates/nest-boot/src/arch/x86_64/svm.rs` conforme a **AMD64 APM Vol. 2, Apéndice B**.

### 2.1. Control Area (`0x000..0x3FF`, 1024 bytes)

| Offset VMCB | Tamaño | Campo Rust | Propósito en Kaishakunin (Fases 1–2A) |
|---:|---:|---|---|
| `0x000` | 4 B | `intercept_cr` | Intercepción de lecturas/escrituras de registros `CR` (`0`) |
| `0x004` | 4 B | `intercept_dr` | Intercepción de registros de depuración `DR` (`0`) |
| `0x008` | 4 B | `intercept_exceptions` | Bitmap de vectores de excepción `0..31` (`0`) |
| `0x00C` | 4 B | `intercept_misc1` | Bit 0 (`INTR` → `0x060`), Bit 24 (`HLT` → `0x078`), Bit 31 (`SHUTDOWN` → `0x07F`) |
| `0x010` | 4 B | `intercept_misc2` | Bit 0 (`VMRUN`, **obligatorio = 1**), Bit 1 (`VMMCALL` → `0x081`) |
| `0x014` | 4 B | `intercept_misc3` | Intercepciones extendidas (`0`) |
| `0x040` | 8 B | `iopm_base_pa` | Dirección física del mapa I/O (`0`, no habilitado) |
| `0x048` | 8 B | `msrpm_base_pa` | Dirección física del mapa MSR (`0`, no habilitado) |
| `0x050` | 8 B | `tsc_offset` | Desplazamiento de TSC para el huésped (`0`) |
| `0x058` | 4 B | `guest_asid` | Identificador de espacio de direcciones (`1`, **nunca 0**) |
| `0x05C` | 1 B | `tlb_control` | `0x01` (invalidar TLB al ejecutar `VMRUN`) |
| `0x060` | 8 B | `int_ctl` | Bit 24 (`V_INTR_MASKING = 1`): `cli` del huésped solo enmascara `V_IF` |
| `0x070` | 8 B | `exitcode` | Código de salida escrito por la CPU tras `#VMEXIT` |
| `0x078` | 8 B | `exitinfo1` | Información adicional 1 (flags de error en `#NPF`) |
| `0x080` | 8 B | `exitinfo2` | Información adicional 2 (GPA culpable en `#NPF`) |
| `0x088` | 8 B | `exitintinfo` | Evento pendiente interrumpido al ocurrir `#VMEXIT` |
| `0x090` | 8 B | `np_enable` | `1` (habilita *Nested Paging*) |
| `0x0A8` | 8 B | `eventinj` | Inyección de eventos al huésped (`0`) |
| `0x0B0` | 8 B | `n_cr3` | Dirección física de `NPT_PML4` |
| `0x0C0` | 4 B | `clean_bits` | Cache de campos limpios del VMCB (`0`, recarga completa) |
| `0x0C8` | 8 B | `nrip` | Próximo `RIP` secuencial (si el CPU soporta NRIPS) |

### 2.2. State Save Area (`0x400..0xFFF`, 3072 bytes)

Cada descriptor de segmento (`VmcbSeg`, 16 bytes) tiene el formato `{ selector: u16, attrib: u16, limit: u32, base: u64 }`.

| Offset VMCB | Offset relativo | Tamaño | Campo Rust | Valor inicial (huésped 32-bit plano) |
|---:|---:|---:|---|---|
| `0x400` | `+0x000` | 16 B | `es` | `sel=0x10`, `attrib=0x0C93`, `limit=0xFFFF_FFFF`, `base=0` |
| `0x410` | `+0x010` | 16 B | `cs` | `sel=0x08`, `attrib=0x0C9B`, `limit=0xFFFF_FFFF`, `base=0` |
| `0x420` | `+0x020` | 16 B | `ss` | `sel=0x10`, `attrib=0x0C93`, `limit=0xFFFF_FFFF`, `base=0` |
| `0x430` | `+0x030` | 16 B | `ds` | `sel=0x10`, `attrib=0x0C93`, `limit=0xFFFF_FFFF`, `base=0` |
| `0x440` | `+0x040` | 16 B | `fs` | `sel=0x10`, `attrib=0x0C93`, `limit=0xFFFF_FFFF`, `base=0` |
| `0x450` | `+0x050` | 16 B | `gs` | `sel=0x10`, `attrib=0x0C93`, `limit=0xFFFF_FFFF`, `base=0` |
| `0x460` | `+0x060` | 16 B | `gdtr` | Cero |
| `0x470` | `+0x070` | 16 B | `ldtr` | Cero |
| `0x480` | `+0x080` | 16 B | `idtr` | Cero |
| `0x490` | `+0x090` | 16 B | `tr` | Cero |
| `0x4CB` | `+0x0CB` | 1 B | `cpl` | `0` (Ring 0 dentro del contenedor SVM) |
| `0x4D0` | `+0x0D0` | 8 B | `efer` | `0x1000` (`EFER.SVME = 1`, obligatorio para evitar `VMEXIT_INVALID`) |
| `0x548` | `+0x148` | 8 B | `cr4` | `0` |
| `0x550` | `+0x150` | 8 B | `cr3` | `0` (sin paginación interna del huésped; aislamiento total vía NPT) |
| `0x558` | `+0x158` | 8 B | `cr0` | `0x0000_0011` (`PE \| ET`) |
| `0x560` | `+0x160` | 8 B | `dr7` | `0x0000_0400` |
| `0x568` | `+0x168` | 8 B | `dr6` | `0xFFFF_0FF0` |
| `0x570` | `+0x170` | 8 B | `rflags` | `0x0000_0002` (bit reservado 1) |
| `0x578` | `+0x178` | 8 B | `rip` | `0x0000_1000` (`ARENA_GPA`) |
| `0x5D8` | `+0x1D8` | 8 B | `rsp` | `0x0000_1FF0` (pila confinada dentro de la página de 4 KiB) |
| `0x5F8` | `+0x1F8` | 8 B | `rax` | `0` (entrada) / valor de retorno forense (salida) |
| `0x668` | `+0x268` | 8 B | `g_pat` | `0x0007_0406_0007_0406` (reset arquitectónico PAT para NPT) |

---

## 3. Aislamiento NPT de 4 niveles

El espacio de direcciones físicas del huésped (GPA) expone **exclusivamente una página de 4 KiB**:

```text
GPA 0x0000_1000..0x0000_1FFF
  └─ PML4[0] ─► PDPT[0] ─► PD[0] ─► PT[1] ─► HPA(ARENA_PAGE) | P | W | U (0x07)

Cualquier otra GPA (ej. 0x0020_0000 o la memoria del Kaishakunin)
  └─ Entrada en 0 (Not Present) ─► #NPF (EXITCODE = 0x400, EXITINFO2 = GPA culpable)
```

> **Regla AMD-V:** todas las traducciones NPT son evaluadas por el hardware como accesos en modo *User*; por ello, el bit `U/S` (`1 << 2`) es obligatorio en los 4 niveles (`PML4`, `PDPT`, `PD`, `PT`) incluso cuando el huésped corre en Ring 0.

---

## 4. Preempción Watchdog (`V_INTR_MASKING` + `EXITCODE 0x060`) y Trampolín

En AMD-V, el trampolín `svm_run_guest` (`crates/nest-boot/src/arch/x86_64/svm_trampoline.S`, 89 bytes en `0xffffffff80001014`) garantiza preempción física aunque la arena ejecute `cli`:

1. `clgi`: deshabilita globalmente la entrega de interrupciones en el host (`GIF = 0`).
2. `sti`: establece `H_IF = 1` en el `RFLAGS` del host sin riesgo de disparo prematuro gracias a `GIF = 0`.
3. `vmload` → `vmrun`: el hardware activa `GIF = 1` al entrar al huésped. Con `V_INTR_MASKING = 1` (`VMCB 0x060` bit 24), `cli` dentro de la arena solo limpia `V_IF`, dejando `H_IF = 1` intacto.
4. Al vencer el Local APIC Timer (*one-shot*, divisor 16, `0x0040_0000` ticks ≈ 67 ms bajo KVM), la IRQ física `0x40` dispara `#VMEXIT` inmediato con **`EXITCODE = 0x060` (`VMEXIT_INTR`)** y `GIF = 0`.
5. `vmsave` → `cli` → `stgi`: guarda el estado forense del huésped, limpia `H_IF = 0` y restaura `GIF = 1`.
6. En Rust (`svm.rs`): mide ciclos con `lfence; rdtsc`, desarma inmediatamente el APIC Timer (`TIMER_INIT_CNT = 0` y máscara en `LVT_TIMER`) y, si `EXIT == 0x060`, abre la ventana `sti; nop; nop; cli` para drenar el vector `0x40` pendiente hacia `isr_apic_timer` (incrementa `WATCHDOG_FIRES` y emite `EOI`).

### Nota de hardware sobre `CLI` en AMD-V
En AMD64 APM Vol. 2, `EXITCODE = 0x6E` corresponde a `VMEXIT_RDTSC`; AMD-V no posee una intercepción directa `VMEXIT_CLI`. Un huésped que ejecuta `cli; hlt; jmp $` es interceptado por `HLT` (`0x078`), y un bucle infinito puro `cli; inc eax; jmp .spin` es cortado por el Watchdog del Local APIC (`0x060`).

---

## 5. Resultados verificados en QEMU/KVM (`2026-12-14`, Fases 2A–2B)

| Arena (`crates/molt-arena/`) | Comportamiento probado | `EXITCODE` | `INFO1` | `INFO2` | `RIP` | `RAX` | `CYCLES` | `WD_FIRES` | Estado |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `arena_clean.S` | `mov eax, 0x1337; vmmcall` | `0x081` (`VMMCALL`) | `0x0` | `0x0` | `0x1005` | `0x1337` | `1041400` | `0` | `RESCUED OK` |
| `arena_hostile_cli.S` | `cli; hlt; jmp $` | `0x078` (`HLT`) | `0x0` | `0x0` | `0x1006` | `0xbad0c110` | `13980` | `0` | `RESCUED OK` |
| `arena_npf_violation.S` | `mov dword [0x00200000], eax` | `0x400` (`#NPF`) | `0x100000006` | `0x200000` | `0x1005` | `0xdead0001` | `16960` | `0` | `RESCUED OK` |
| `arena_infinite_spin.S` | `cli; inc eax; jmp .spin` | `0x060` (`INTR`) | `0x0` | `0x0` | `0x1007` | `0x675bae94` | `133985300` | `1` | `RESCUED OK` |

- **Tamaño del binario ejecutable (`cargo +nightly size --release -p nest-boot`, Fase 2B):** `.text = 11 311 B` (`~11.05 KiB`), `.text + .rodata = 13 895 B` (`~13.57 KiB`), estrictamente por debajo del presupuesto de **32 KiB** del *Kaishakunin*.

---

## Deuda técnica pre-bare-metal

Hallazgos de auditoría de Fase 2A pendientes de cierre antes de arrancar en silicio físico fuera de QEMU/KVM:

1. **Cierre de ventana de carrera del Watchdog (`LAPIC IRR / CURR_CNT`):** inspeccionar los registros `IRR` (`0x200..0x270`) y `TIMER_CURR_CNT` (`0x390`) del Local APIC justo antes de entrar a `vmrun` (y al desarmar tras una salida no-`0x060`) para detectar y drenar cualquier vector `0x40` que hubiera vencido en la ventana entre `arm_watchdog` y `vmrun` o en el borde de `disarm_watchdog`.
2. **Calibración real del Local APIC Timer contra PIT Canal 2:** reemplazar el valor fijo `DEFAULT_WATCHDOG_TICKS = 0x0040_0000` (calibrado empíricamente para el reloj APIC de 1 GHz de KVM) por una calibración en arranque usando el temporizador hardware PIT Canal 2 (`0x42`/`0x43`/`0x61`) para garantizar presupuestos deterministas en milisegundos reales sobre cualquier placa madre AMD/Intel.
