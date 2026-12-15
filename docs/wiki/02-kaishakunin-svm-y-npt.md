# 02. Kaishakunin: Hipervisor AMD-V (SVM), VMCB y Aislamiento NPT

Este documento detalla el diseño y los contratos binarios del micro-monitor **Kaishakunin** implementado en Fase 1 (`crates/nest-boot/src/arch/x86_64/svm.rs` y `svm_trampoline.S`) para ejecutar arenas del **Protocolo Seppuku** sobre silicio AMD-V (`x86_64-unknown-none`).

---

## 1. Secuencia de inicialización AMD-V (SVM)

1. **Verificación CPUID:**
   - `CPUID 0x8000_0001` (`ECX` bit 2): soporte de **SVM**.
   - `CPUID 0x8000_000A` (`EDX` bit 0): soporte de **NPT** (*Nested Page Tables*), revisión SVM y `NASID` máximo.
2. **Validación de firmware (`MSR VM_CR = 0xC001_0114`):**
   - Verifica que el bit `SVMDIS` (bit 4) esté en `0`.
3. **Activación de SVM y área de estado del host:**
   - Habilita `EFER.SVME` (bit 12 de `MSR IA32_EFER = 0xC000_0080`).
   - Escribe la dirección física real del buffer estático `HSAVE_AREA` (4 KiB alineado) en `MSR VM_HSAVE_PA = 0xC001_0117`.
4. **Traducción virtual → física:**
   - Obtenida a través de `LIMINE_EXECUTABLE_ADDRESS_REQUEST` (`physical_base`, `virtual_base`), convirtiendo cada estructura estática en `.bss` mediante `(vaddr - virtual_base) + physical_base`.

---

## 2. Tabla de offsets del `VMCB` (`#[repr(C, align(4096))]`, 4096 bytes)

Todos los offsets están verificados en tiempo de compilación mediante aserciones `const` (`size_of` y `offset_of!`) en `crates/nest-boot/src/arch/x86_64/svm.rs` conforme a **AMD64 APM Vol. 2, Apéndice B**.

### 2.1. Control Area (`0x000..0x3FF`, 1024 bytes)

| Offset VMCB | Tamaño | Campo Rust | Propósito en Kaishakunin (Fase 1) |
|---:|---:|---|---|
| `0x000` | 4 B | `intercept_cr` | Intercepción de lecturas/escrituras de registros `CR` (`0`) |
| `0x004` | 4 B | `intercept_dr` | Intercepción de registros de depuración `DR` (`0`) |
| `0x008` | 4 B | `intercept_exceptions` | Bitmap de vectores de excepción `0..31` (`0`) |
| `0x00C` | 4 B | `intercept_misc1` | Bit 24 (`HLT` → `0x78`), Bit 31 (`SHUTDOWN` → `0x7F`) |
| `0x010` | 4 B | `intercept_misc2` | Bit 0 (`VMRUN`, **obligatorio = 1**), Bit 1 (`VMMCALL` → `0x81`) |
| `0x014` | 4 B | `intercept_misc3` | Intercepciones extendidas (`0`) |
| `0x040` | 8 B | `iopm_base_pa` | Dirección física del mapa I/O (`0`, no habilitado) |
| `0x048` | 8 B | `msrpm_base_pa` | Dirección física del mapa MSR (`0`, no habilitado) |
| `0x050` | 8 B | `tsc_offset` | Desplazamiento de TSC para el huésped (`0`) |
| `0x058` | 4 B | `guest_asid` | Identificador de espacio de direcciones (`1`, **nunca 0**) |
| `0x05C` | 1 B | `tlb_control` | `0x01` (invalidar TLB al ejecutar `VMRUN`) |
| `0x060` | 8 B | `int_ctl` | Control de interrupciones virtuales (`0`) |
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

## 4. Trampolín ensamblador y verificación de arenas (`crates/molt-arena/`)

El salto bare-metal reside en `crates/nest-boot/src/arch/x86_64/svm_trampoline.S` (`svm_run_guest`, 87 bytes): guarda registros callee-saved del host (`rbx`, `rbp`, `r12`–`r15`), limpia los GPRs antes de entrar al huésped, ejecuta `clgi → vmload → vmrun → vmsave → stgi` y devuelve el control a Rust.

### Nota de hardware sobre `CLI` en AMD-V
En AMD64 APM Vol. 2, `EXITCODE = 0x6E` corresponde a `VMEXIT_RDTSC`; AMD-V no posee una intercepción directa `VMEXIT_CLI`. Cuando un huésped hostil ejecuta `cli; hlt; jmp $`, `cli` modifica únicamente su `RFLAGS.IF` virtualizado y `hlt` dispara inmediatamente `VMEXIT_HLT = 0x78`.

### Resultados verificados en QEMU/KVM (`2026-12-14`)

| Arena (`crates/molt-arena/`) | Comportamiento probado | `EXITCODE` | `EXITINFO1` | `EXITINFO2` | `RIP` | `RAX` | Estado |
|---|---|---:|---:|---:|---:|---:|---|
| `arena_clean.S` | `mov eax, 0x1337; vmmcall` | `0x081` (`VMMCALL`) | `0x0` | `0x0` | `0x1005` | `0x1337` | `RESCUED OK` |
| `arena_hostile_cli.S` | `cli; hlt; jmp $` | `0x078` (`HLT`) | `0x0` | `0x0` | `0x1006` | `0xbad0c110` | `RESCUED OK` |
| `arena_npf_violation.S` | `mov dword [0x00200000], eax` | `0x400` (`#NPF`) | `0x100000006` | `0x200000` | `0x1005` | `0xdead0001` | `RESCUED OK` |

- **Tamaño del binario ejecutable (`cargo +nightly size --release -p nest-boot`):** `.text = 7 327 B` (`~7.16 KiB`), `.text + .rodata = 9 079 B` (`~8.87 KiB`), estrictamente por debajo del presupuesto de **32 KiB** del *Kaishakunin*.
