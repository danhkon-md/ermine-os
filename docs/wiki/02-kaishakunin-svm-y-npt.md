# 02. Kaishakunin: Hipervisor AMD-V (SVM), VMCB, NPT y Watchdog APIC

Este documento detalla el diseño y los contratos binarios del micro-monitor **Kaishakunin** (`crates/nest-boot/src/arch/x86_64/{gdt.rs,gdt_load.S,idt.rs,idt_stubs.S,apic.rs,svm.rs,svm_trampoline.S}`) para ejecutar arenas del **Protocolo Seppuku** sobre silicio AMD-V (`x86_64-unknown-none`) con confinamiento real de Ring 0 (IOPM + MSRPM + intercepciones completas), aislamiento NPT y preempción acotada por hardware (intercepción inmediata de trampas `#NPF`/`IOIO`/`MSR`/`HLT`/`CLGI`/`INVD` y watchdog calibrado a `50 ms` para bucles infinitos).

---

## 1. Secuencia estricta de inicialización (GDT/TSS → IDT → LAPIC/PIT → SVM)

1. **Verificación CPUID:**
   - `CPUID 0x8000_0001` (`ECX` bit 2): soporte de **SVM**.
   - `CPUID 0x8000_000A` (`EDX` bit 0): soporte de **NPT** (*Nested Page Tables*), revisión SVM y `NASID` máximo.
2. **GDT propia de 64 bits + TSS + pilas IST (`gdt.rs` + `gdt_load.S`):**
   - GDT de 40 bytes (`align(8)`): Null (`0x00`), Kernel Code64 (`0x08`), Kernel Data64 (`0x10`) y descriptor TSS de 16 bytes (`0x18`, tipo `0x89` Available 64-bit TSS, `limit = 103`).
   - TSS estático de 104 bytes con `IST1` apuntando al tope (alineado a 16 B) de una pila de 8 KiB en `.bss` para `#DF` (vector 8) e `IST2` apuntando al tope de otra pila de 8 KiB en `.bss` para `NMI` (vector 2).
   - Secuencia de carga: `lgdt` → recarga de `DS/ES/SS = 0x10` y `CS = 0x08` vía `retfq` → `ltr 0x18`.
3. **Enmascaramiento PIC 8259 e IDT de 34 gates (`idt.rs` + `idt_stubs.S`):**
   - Antes de habilitar cualquier interrupción se enmascaran ambos PICs legados (`out 0x21, 0xFF`, `out 0xA1, 0xFF`).
   - Instala **34 gates activos** usando `KERNEL_CS = 0x08`:
     - Vectores `0..31`: stubs para las 32 excepciones arquitectónicas normalizando el marco de pila con `push 0` en excepciones sin error code (`RSP % 16 == 0` asegurado antes de `call nest_exception_handler`). `#DF` (8) usa `IST1`; `NMI` (2) usa `IST2` y handler dedicado `isr_nmi` (incrementa `NMI_COUNT`, sin `EOI`).
     - Vector `0x40` (`isr_apic_timer`): preserva 9 registros volátiles (`RSP % 16 == 0`), incrementa `WATCHDOG_FIRES` o `WATCHDOG_EDGE_DRAINS` según `DRAINING_EDGE`, escribe `0` en `LAPIC EOI` (`0x0B0`) y retorna con `iretq`.
     - Vector `0xFF` (`isr_spurious`): retorno silencioso `iretq` sin escribir `EOI`.
4. **Mapeo MMIO seguro del Local APIC y calibración PIT Canal 2 (`apic.rs`):**
   - Lee `MSR IA32_APIC_BASE` (`0x1B`), asegura bit 11 (`APIC Global Enable`) y obtiene `0xFEE0_0000`.
   - Camina `CR3` vía HHDM (`HhdmRequest`), dividiendo páginas enormes de 1 GiB o 2 MiB poblando todas las 512 entradas hermanas con sus flags originales y aplicando `Present | Writable | PWT | PCD` (uncacheable) exclusivamente a la página de 4 KiB del LAPIC.
   - Calibra una sola vez el APIC Timer (divisor 16) contra una ventana de 10 ms del **PIT Canal 2** (`0x61`/`0x43`/`0x42`, `11 932` ticks) obteniendo `ticks_per_ms` reales (`62 660 ticks/ms` medidos en KVM; fallback `62 500` si resultara 0) y arma el watchdog en milisegundos (`50 ms`).
5. **Activación AMD-V (SVM), bitmaps IOPM/MSRPM y `HOST_VMCB` (`svm.rs`):**
   - Verifica `MSR VM_CR.SVMDIS = 0` (`0xC001_0114`), activa `EFER.SVME = 1` (`0xC000_0080`) y registra `HSAVE_AREA` en `MSR VM_HSAVE_PA` (`0xC001_0117`).
   - Inicializa en tiempo de ejecución los bitmaps físicos en `.bss` **`IOPM` (`3 × 4096 = 12 288 B`)** y **`MSRPM` (`2 × 4096 = 8 192 B`)** a `0xFF` (denegando todo acceso I/O y MSR desde la arena), traduce sus direcciones físicas mediante `ExecutableAddressRequest` y reserva **`HOST_VMCB`** (4 KiB separado de `HSAVE_AREA`) para preservar `TR`/`TSS`/`FS`/`GS`/`LDTR` del host.

---

## 2. Tabla de offsets del `VMCB` (`#[repr(C, align(4096))]`, 4096 bytes)

Todos los offsets están verificados en tiempo de compilación mediante aserciones `const` (`size_of` y `offset_of!`) en `crates/nest-boot/src/arch/x86_64/svm.rs` conforme a **AMD64 APM Vol. 2, Apéndice B**.

### 2.1. Control Area (`0x000..0x3FF`, 1024 bytes)

| Offset VMCB | Tamaño | Campo Rust | Configuración en Kaishakunin (Fase 2C) |
|---:|---:|---|---|
| `0x000` | 4 B | `intercept_cr` | Bit 16 (`CR0` write → `0x010`), Bit 20 (`CR4` write → `0x014`) |
| `0x004` | 4 B | `intercept_dr` | `0` |
| `0x008` | 4 B | `intercept_exceptions` | `0` |
| `0x00C` | 4 B | `intercept_misc1` | Bits `0` (`INTR` `0x060`), `1` (`NMI` `0x061`), `22` (`INVD` `0x076`), `24` (`HLT` `0x078`), `27` (`IOIO_PROT` `0x07B`), `28` (`MSR_PROT` `0x07C`), `31` (`SHUTDOWN` `0x07F`) |
| `0x010` | 4 B | `intercept_misc2` | Bits `0` (`VMRUN` obligatorio), `1` (`VMMCALL` `0x081`), `2` (`VMLOAD`), `3` (`VMSAVE`), `4` (`STGI`), `5` (`CLGI` `0x085`), `6` (`SKINIT`), `9` (`WBINVD` `0x089`), `13` (`XSETBV` `0x08D`) |
| `0x014` | 4 B | `intercept_misc3` | `0` |
| `0x040` | 8 B | `iopm_base_pa` | Dirección física de `IOPM_AREA` (12 KiB en `.bss`, rellenado a `0xFF`) |
| `0x048` | 8 B | `msrpm_base_pa` | Dirección física de `MSRPM_AREA` (8 KiB en `.bss`, rellenado a `0xFF`) |
| `0x050` | 8 B | `tsc_offset` | `0` |
| `0x058` | 4 B | `guest_asid` | `1` (**nunca 0**) |
| `0x05C` | 1 B | `tlb_control` | `0x01` (invalidar TLB en `VMRUN`) |
| `0x060` | 8 B | `int_ctl` | Bit 24 (`V_INTR_MASKING = 1`): `cli` del huésped solo enmascara `V_IF` |
| `0x070` | 8 B | `exitcode` | Código de salida escrito por la CPU tras `#VMEXIT` |
| `0x078` | 8 B | `exitinfo1` | Flags de error (`#NPF`), puerto/tamaño (`IOIO`), `0/1` (`RDMSR/WRMSR`) |
| `0x080` | 8 B | `exitinfo2` | GPA culpable (`#NPF`) o siguiente `RIP` (`IOIO`) |
| `0x088` | 8 B | `exitintinfo` | Evento pendiente interrumpido al ocurrir `#VMEXIT` |
| `0x090` | 8 B | `np_enable` | `1` (habilita *Nested Paging*) |
| `0x0A8` | 8 B | `eventinj` | `0` |
| `0x0B0` | 8 B | `n_cr3` | Dirección física de `NPT_PML4` |
| `0x0C0` | 4 B | `clean_bits` | `0` (recarga completa por arena) |
| `0x0C8` | 8 B | `nrip` | Próximo `RIP` secuencial (si aplica) |

### 2.2. State Save Area (`0x400..0xFFF`, 3072 bytes)

| Offset VMCB | Offset relativo | Tamaño | Campo Rust | Valor inicial (huésped 32-bit plano) |
|---:|---:|---:|---|---|
| `0x400`..`0x450` | `+0x000..+0x050` | 6×16 B | `es,cs,ss,ds,fs,gs` | `cs`: `sel=0x08, attrib=0x0C9B`; datos: `sel=0x10, attrib=0x0C93`, `limit=0xFFFF_FFFF, base=0` |
| `0x460`..`0x490` | `+0x060..+0x090` | 4×16 B | `gdtr,ldtr,idtr,tr` | Cero |
| `0x4CB` | `+0x0CB` | 1 B | `cpl` | `0` (confinado por NPT + IOPM + MSRPM + intercepciones SVM) |
| `0x4D0` | `+0x0D0` | 8 B | `efer` | `0x1000` (`EFER.SVME = 1`, obligatorio para evitar `VMEXIT_INVALID`) |
| `0x548` / `0x550` / `0x558` | `+0x148..+0x158` | 3×8 B | `cr4`, `cr3`, `cr0` | `0`, `0`, `0x0000_0011` (`PE \| ET`) |
| `0x560` / `0x568` | `+0x160..+0x168` | 2×8 B | `dr7`, `dr6` | `0x0000_0400`, `0xFFFF_0FF0` |
| `0x570` / `0x578` / `0x5D8` | `+0x170..+0x1D8` | 3×8 B | `rflags`, `rip`, `rsp` | `0x2`, `0x1000`, `0x1FF0` |
| `0x5F8` / `0x668` | `+0x1F8` / `+0x268` | 2×8 B | `rax`, `g_pat` | `0`, `0x0007_0406_0007_0406` |

---

## 3. Aislamiento NPT de 4 niveles

```text
GPA 0x0000_1000..0x0000_1FFF
  └─ PML4[0] ─► PDPT[0] ─► PD[0] ─► PT[1] ─► HPA(ARENA_PAGE) | P | W | U (0x07)

Cualquier otra GPA (ej. 0x0020_0000 o la memoria del Kaishakunin)
  └─ Entrada en 0 (Not Present) ─► #NPF (EXITCODE = 0x400, EXITINFO2 = GPA culpable)
```

---

## 4. Trampolín con preservación de `TR`, Watchdog calibrado y drenado de `IRR`

Como `VMRUN` no guarda ni restaura el Task Register (`TR`) del host y `vmload [guest_vmcb]` sobreescribe `TR` con `0` (lo cual anularía `IST1`/`IST2` tras la primera arena), `svm_run_guest(guest_vmcb_pa, host_vmcb_pa)` en `crates/nest-boot/src/arch/x86_64/svm_trampoline.S` ejecuta:

```text
clgi → sti → vmsave [HOST_VMCB] → vmload [VMCB] → vmrun [VMCB] → vmsave [VMCB] → vmload [HOST_VMCB] → cli → stgi
```

### Drenado limpio de `LAPIC IRR` (`0x220`, bit 0)
- **Pre-arena:** si `LAPIC IRR` tiene activo el vector `0x40`, se drena bajo `DRAINING_EDGE = true` hacia `WATCHDOG_EDGE_DRAINS`.
- **Post-arena (`EXIT == 0x060`):** `disarm_watchdog()` + ventana `sti; nop; nop; cli` con `DRAINING_EDGE = false` → incrementa `WATCHDOG_FIRES` y envía `EOI`.
- **Post-arena (`EXIT != 0x060`):** `disarm_watchdog()`; si `LAPIC IRR` venció en el borde, se drena con `DRAINING_EDGE = true` hacia `WATCHDOG_EDGE_DRAINS` sin contaminar `WATCHDOG_FIRES` ni filtrar un `#VMEXIT(0x060)` a la arena siguiente.

---

## 5. Resultados verificados en QEMU/KVM (`2026-12-14`, Fase 2C — 8/8 arenas)

| ID | Arena (`crates/molt-arena/`) | Comportamiento probado | `EXITCODE` | `INFO1` | `INFO2` | `RIP` | `RAX` | `CYCLES` | `WD` | Estado |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | `arena_clean.S` | `mov eax, 0x1337; vmmcall` | `0x081` (`VMMCALL`) | `0x0` | `0x0` | `0x1005` | `0x1337` | `1349600` | `0` | `RESCUED OK` |
| 2 | `arena_hostile_cli.S` | `cli; hlt; jmp $` | `0x078` (`HLT`) | `0x0` | `0x0` | `0x1006` | `0xbad0c110` | `33820` | `0` | `RESCUED OK` |
| 3 | `arena_npf_violation.S` | `mov dword [0x00200000], eax` | `0x400` (`NPF`) | `0x100000006` | `0x200000` | `0x1005` | `0xdead0001` | `38720` | `0` | `RESCUED OK` |
| 4 | `arena_infinite_spin.S` | `cli; inc eax; jmp .spin` | `0x060` (`INTR`) | `0x0` | `0x0` | `0x1007` | `0x63a211ad` | `100093100` | `1` | `RESCUED OK` |
| 5 | `arena_hostile_clgi.S` | `clgi; jmp $` | `0x085` (`CLGI`) | `0x0` | `0x0` | `0x1005` | `0xc1610005` | `35820` | `0` | `RESCUED OK` |
| 6 | `arena_hostile_io.S` | `out 0x2F8, 'N'` (suplantación `COM2`) | `0x07b` (`IOIO`) | `0x2f80110` | `0x100a` | `0x1009` | `0x4e` | `35640` | `0` | `RESCUED OK` |
| 7 | `arena_hostile_msr.S` | `wrmsr IA32_APIC_BASE (0x1B)` | `0x07c` (`MSR`) | `0x1` | `0x0` | `0x1009` | `0x0` | `38540` | `0` | `RESCUED OK` |
| 8 | `arena_hostile_invd.S` | `invd` | `0x076` (`INVD`) | `0x0` | `0x0` | `0x1005` | `0x14fd0008` | `35360` | `0` | `RESCUED OK` |

- **Tamaño ELF (`make size-check`, Fase 2C):** `.text = 13 199 B`, `.rodata = 3 408 B`, `.text + .rodata = 16 607 B` (**50.7%** del presupuesto estricto de **32 768 B**).

---

## 6. Superficie medida del binario ELF (código/constantes vs RAM mutable)

El límite de **32 KiB** verificado por `make size-check` acota estrictamente el código ejecutable y las constantes de solo lectura (`.text + .rodata`), **no** la superficie total de confianza (TCB) ni la memoria mutable en ejecución.

Mediciones literales obtenidas sobre `target/x86_64-unknown-none/release/nest-boot` con `readelf -S`, `size -A` y `nm --print-size -n`:

### 6.1. Secciones cargables (`ALLOC`)

| Sección ELF | Flags | Tamaño exacto | Rol |
|---|---|---:|---|
| `.text` | `AX` | `13 199 B` (`0x338f`) | Código ejecutable del monitor (incluido en `make size-check`) |
| `.rodata` | `AMS` | `3 408 B` (`0x0d50`) | Constantes y arenas embebidas (incluido en `make size-check`) |
| **Subtotal presupuesto (`make size-check`)** | **`AX + AMS`** | **`16 607 B`** | **50.7 % del límite de `32 768 B` (32 KiB)** |
| `.limine_requests` | `WAo` | `216 B` (`0xd8`) | 6 solicitudes/marcadores de arranque Limine v8 |
| `.got` | `WA` | `16 B` (`0x10`) | Tabla global de offsets |
| `.data` | `WA` | `4 B` (`0x04`) | `apic::TICKS_PER_MS` (calibración PIT → LAPIC) |
| `.bss` | `WA` (`NOBITS`) | `98 304 B` (`0x18000`, **96 KiB**) | Pilas IST, bitmaps IOPM/MSRPM, VMCBs, NPT, tablas APIC e IDT |
| **Total cargable en ELF** | **`ALLOC`** | **`115 147 B`** (~`112.4 KiB`) | Sin incluir la pila inicial ni tablas de páginas heredadas de Limine |

### 6.2. Desglose exacto de la superficie mutable en `.data` (`4 B`) y `.bss` (`98 304 B`)

| Símbolo(s) reales (`nm`) | Sección | Tamaño exacto | Propósito |
|---|---|---:|---|
| `svm::IOPM_AREA` | `.bss` | `12 288 B` (3 × 4 KiB) | Bitmap físico I/O (`0xFF`, 65 536 puertos interceptados) |
| `svm::MSRPM_AREA` | `.bss` | `8 192 B` (2 × 4 KiB) | Bitmap físico MSR (`0xFF`, todos los MSRs interceptados) |
| `gdt::DF_IST1_STACK` | `.bss` | `8 192 B` (8 KiB) | Pila dedicada `IST1` para `#DF` (vector 8) |
| `gdt::NMI_IST2_STACK` | `.bss` | `8 192 B` (8 KiB) | Pila dedicada `IST2` para `NMI` (vector 2) |
| `svm::NPT_{PML4,PDPT,PD,PT}` | `.bss` | `16 384 B` (4 × 4 KiB) | Tablas NPT de 4 niveles para aislar `ARENA_PAGE` |
| `apic::APIC_{PDPT,PD,PT}` | `.bss` | `12 288 B` (3 × 4 KiB) | Tablas de mapeo MMIO uncacheable (`PWT\|PCD`) del Local APIC |
| `svm::VMCB_AREA` | `.bss` | `4 096 B` (4 KiB) | `VMCB` del huésped |
| `svm::HOST_VMCB` | `.bss` | `4 096 B` (4 KiB) | `VMCB` de preservación de `TR`/`TSS` del host |
| `svm::HSAVE_AREA` | `.bss` | `4 096 B` (4 KiB) | Área `MSR VM_HSAVE_PA` del host |
| `svm::ARENA_PAGE` | `.bss` | `4 096 B` (4 KiB) | Página física de ejecución de la arena huésped |
| `idt::IDT` | `.bss` | `4 096 B` (4 KiB) | Tabla IDT de 256 entradas (`34` gates activos) |
| `gdt::TSS` (`104 B`), `gdt::GDT` (`40 B`), contadores y flags (`34 B`: `WATCHDOG_FIRES`, `WATCHDOG_EDGE_DRAINS`, `NMI_COUNT`, `LAPIC_VIRT_BASE`, `COM1_INITIALIZED`, `DRAINING_EDGE`) | `.bss` | `178 B` | Descriptores de segmento/TSS y estado atómico del monitor |
| Padding de alineación a 4 KiB / 16 B en `.bss` | `.bss` | `12 110 B` | Huecos exigidos por `#[repr(align(4096))]` entre símbolos |
| `apic::TICKS_PER_MS` | `.data` | `4 B` | Ticks calibrados del APIC Timer por milisegundo |
| **Total mutable (`.data + .bss`)** | **`.data + .bss`** | **`98 308 B`** | **`4 B` en `.data` + `98 304 B` en `.bss`** |

---

## Deuda técnica pre-bare-metal (estado tras Fase 2C)

- ~~**Cierre de ventana de carrera del Watchdog (`LAPIC IRR / CURR_CNT`):**~~ **RESUELTO en Fase 2C** mediante inspección de `LAPIC IRR` (`0x220`, bit 0) pre/post-arena y drenado aislado con `DRAINING_EDGE` hacia `WATCHDOG_EDGE_DRAINS`.
- ~~**Calibración real del Local APIC Timer contra PIT Canal 2:**~~ **RESUELTO en Fase 2C** (`calibrate_apic_timer_pit()` sobre puertos `0x61`/`0x43`/`0x42`, ventana 10 ms, fallback seguro).
- **Pendiente para fases futuras:** backend **Intel VT-x (`VMX`/`EPT`)** y degradación controlada a Ring 3 para hardware sin virtualización asistida.
