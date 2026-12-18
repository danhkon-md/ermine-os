# 05. Modo Simbiótico: `nest-host`, Manifiestos `.vellum` y `/dev/kvm`

`crates/nest-host` materializa la naturaleza **anfibia** de Ermine / NEST en Linux `x86_64`: ejecuta exactamente las mismas arenas en ensamblador puro (`crates/molt-arena/*.S`) bajo el hipervisor del kernel anfitrión (`/dev/kvm`), gobernadas por manifiestos declarativos de capacidades `.vellum`, persiste los recibos forenses en un volumen real en disco de `cairn-store` (`FileBlockDevice`) y emite telemetría binaria **NKCP v1** verificada por `tools/oriel-mcp`, sin tocar un solo byte del micro-monitor bare-metal `crates/nest-boot` (16 607 B).

---

## 1. Contrato declarativo `.vellum` v1 (`crates/nest-host/src/vellum.rs`)

El parser de `.vellum` vive bajo `#![forbid(unsafe_code)]` con sintaxis estricta `clave = valor` y comentarios `#`. Rechaza explícitamente claves desconocidas, claves duplicadas, campos faltantes, tipos inválidos o valores fuera de rango.

| Clave obligatoria | Tipo | Reglas de validación v1 y política de ejecución en Modo Simbiótico |
|---|---|---|
| `version` | `u32` | Debe ser exactamente `1` |
| `name` | `"string"` | Identificador `[A-Za-z0-9_-]`, longitud `1..=64` |
| `arena` | `"string"` | Nombre del binario ensamblado de `crates/molt-arena/` |
| `max_mem_bytes` | `u64` | Múltiplo exacto de `4096`, rango `4096..=16_777_216` (16 MiB) |
| `timeout_ms` | `u64` | Rango `1..=5000` ms para el Watchdog preemptivo |
| `allow_io` | `bool` | `false` obligatorio en ejecución; `allow_io = true` es rechazado explícitamente en `run_arena_kvm()` con `KvmError::UnsupportedCapability("allow_io")` (el Modo Simbiótico no concede E/S cruda de puertos x86 a cápsulas) |
| `allow_msr` | `bool` | `false` obligatorio en ejecución (*hard-deny*): `allow_msr = true` es rechazado incondicionalmente en `run_arena_kvm()` con `KvmError::UnsupportedCapability("allow_msr")` (y en Oriel Live con `policy_denied`); `KVM_CAP_X86_USER_SPACE_MSR` + `KVM_X86_SET_MSR_FILTER` (`DEFAULT_DENY`) se instala **siempre** hasta que exista una allowlist explícita de MSRs |
| `cairn_access` | `"enum"` | `"none"`, `"read"` o `"read_write"` |
| `cairn_object_id` | `u64` | Debe ser `0` si `cairn_access = "none"`; debe ser `!= 0` si es `"read"` o `"read_write"` |

### Política *hard-deny* de `allow_msr = true` y hoja de ruta de allowlist

- **Estado vigente (*hard-deny* fail-closed):** aunque el parser `.vellum` v1 mantiene la clave booleana `allow_msr` para compatibilidad de esquema, `nest-host::kvm::run_arena_kvm` rechaza incondicionalmente `allow_msr = true` antes de abrir `/dev/kvm` con `KvmError::UnsupportedCapability("allow_msr")` (propagado por `eft run` con código `EXIT_KVM = 4`). En paralelo, Oriel Live rechaza tanto `"allow_msr": true` en el schema de `ORIEL_POLICY_FILE` como `allow_msr = true` en cualquier manifiesto `.vellum` con `halt_cause = "policy_denied"` (`retryable = false`).
- **Invariante del filtro MSR:** se eliminó la rama que omitía `KVM_X86_SET_MSR_FILTER`; toda ejecución sobre `/dev/kvm` instala incondicionalmente `KVM_CAP_X86_USER_SPACE_MSR` + `KVM_X86_SET_MSR_FILTER (DEFAULT_DENY)` interceptando cualquier `rdmsr`/`wrmsr` en userspace (`EXIT_MSR = 0x07C`).
- **Por qué *hard-deny* en lugar del booleano global:** omitir `KVM_X86_SET_MSR_FILTER` delegaba sin auditoría de userspace todos los MSRs virtualizados que KVM emula en la vCPU (`IA32_APIC_BASE`, `EFER`, `STAR`/`LSTAR`, `PAT`, `MTRR`, temporizadores/paravirtualización KVM). Como ninguna cápsula actual requiere MSRs (`0/7` en `capsules/`), el booleano global permanece cerrado hasta diseñar una lista explícita (*allowlist*) de rangos/índices MSR permitidos, traducida directamente a los bitmaps de `KVM_X86_SET_MSR_FILTER` (y a `MSRPM` en bare-metal).

### Política Cairn aplicada en `capsules/*.vellum`
- `cairn_access = "read_write"` (`01_symbiotic_clean`, `02_hostile_cli`, `03_npf_violation`, `04_infinite_spin`, `07_hostile_msr` → IDs `101..104, 107`): tras el corte KVM, `nest-host` persiste la trama `NKCP v1` de 80 bytes mediante una transacción COW de `cairn-store`.
- `cairn_access = "read"` (`05_hostile_clgi`, `id=105`) y `cairn_access = "none"` (`06_hostile_io`, `id=0`): **escritura denegada por política `.vellum`**; al remontar el volumen en frío se verifica explícitamente que el objeto `105` no existe en Cairn.

---

## 2. Backend real de disco (`FileBlockDevice` + `cairn-store`)

`crates/nest-host/src/cairn_backend.rs` (`#![forbid(unsafe_code)]`) implementa `cairn_store::BlockDevice` sobre archivos reales del sistema de archivos anfitrión (`target/cairn-host.img`, 64 bloques × 4 KiB = 262 144 B):

- `FileBlockDevice::create_new(path, block_count)`: apertura atómica (`create_new(true)`, sin TOCTOU) sobre un único descriptor `File`, validando `8..=cairn_store::MAX_BLOCKS`, ajustando tamaño con `checked_mul(4096)` y ejecutando `sync_all()`.
- `FileBlockDevice::create(path, block_count)`: crea o trunca (usado solo bajo `--force` explícito).
- `FileBlockDevice::open(path)`: exige tamaño no nulo, múltiplo exacto de `4096` y conteo de bloques en `8..=MAX_BLOCKS` (rechazando tanto `< MIN_BLOCKS` como `> MAX_BLOCKS` con `InvalidBlockCount`).
- `read_block` / `write_block`: usa `FileExt::read_exact_at` / `write_all_at` con chequeo estricto `lba < block_count`, `lba.checked_mul(4096)` y verificación de tamaño actual en `write_block`, devolviendo `IoError` ante LBA fuera de rango o truncado externo post-`open()`.
- `flush()`: ejecuta `File::sync_all()` para solicitar durabilidad física en las Barreras 1 y 2 del protocolo COW de Cairn.

Al finalizar la suite de 7 cápsulas, `nest-host` cierra (`drop`) el `CairnStore`, reabre el archivo desde cero con `FileBlockDevice::open`, ejecuta `CairnStore::mount`, verifica `RecoveryStatus::Clean`, `generation == 6`, `entry_count == 5`, valida bit a bit el contenido y `data_crc32` de los 5 objetos persistidos y confirma la ausencia de los objetos denegados.

---

## 3. Motor `/dev/kvm` y Watchdog preemptivo `SIGUSR1` (`crates/nest-host/src/kvm.rs`)

Todo el código `unsafe` de `nest-host` vive estrictamente confinado en `kvm.rs` con wrappers RAII (`OwnedFd`, `MmapRegion`) y aserciones `const` de `size_of` y `offset_of!` verificadas en compilación contra el ABI de `<linux/kvm.h>` en Linux 6.12 x86_64:
- `KvmUserspaceMemoryRegion` (32 B), `KvmSegment` (24 B), `KvmDtable` (16 B), `KvmRegs` (144 B), `KvmSregs` (312 B), `KvmMsrFilterRange` (24 B), `KvmMsrFilter` (392 B), `KvmEnableCap` (104 B), `KvmRunIo`, `KvmRunMmio`, `KvmRunMsr`.
- **`KvmRunPrefix` (288 B exactos, `assert!(size_of::<KvmRunPrefix>() == 288)`):** modela explícitamente el prefijo ABI de 288 bytes de `struct kvm_run` dentro de la región mapeada con el tamaño reportado por `KVM_GET_VCPU_MMAP_SIZE` (`12 288 B` en Linux 6.12).
- **Cero aliasing `&mut` durante `KVM_RUN`:** jamás existe una referencia `&mut KvmRunPrefix` viva durante la ejecución. El hilo watchdog escribe el byte `immediate_exit` vía `AtomicU8::from_ptr(kvm_run_ptr.add(OFFSET_IMMEDIATE_EXIT))`, y el hilo vCPU lee `exit_reason` y los payloads únicamente mediante puntero crudo (`ptr::read_volatile` / `ptr::read_unaligned`) fuera de `KVM_RUN` y después de `wd_handle.join()`.

### Aislamiento de la vCPU
- **Memoria:** un único slot KVM (`GPA 0x0000_1000`, tamaño `max_mem_bytes`), protegiendo los últimos `256 B` (`GUEST_STACK_RESERVE`) para que el binario de la arena nunca invada `RSP` (`GPA + max_mem_bytes - 0x10`). Cualquier acceso fuera de esa ventana sale con `KVM_EXIT_MMIO` (normalizado a `#NPF = 0x400`).
- **Modo de ejecución:** modo protegido plano 32-bit sin paginación interna (`CR0 = 0x11`, `EFER = 0`, `IDTR.limit = 0`, `GDTR.limit = 0`), idéntico a `nest-boot`.
- **Filtro MSR (siempre activo, `allow_msr = true` en *hard-deny*):** toda ejecución instala `KVM_CAP_X86_USER_SPACE_MSR` (`KVM_MSR_EXIT_REASON_FILTER`) y `KVM_X86_SET_MSR_FILTER` con `KVM_MSR_FILTER_DEFAULT_DENY` más un rango inicial de 8 MSRs con bitmap `0x00` (requisito del kernel Linux, que devuelve `EINVAL` si `DEFAULT_DENY` se pasa con 0 rangos).

### Watchdog `SIGUSR1` libre de carreras y señales espurias
1. El handler vacío `sigusr1_noop` (sin `SA_RESTART`, de alcance de proceso en POSIX) se instala una sola vez vía `OnceLock<Result<(), i32>>`, persistiendo cualquier fallo de `sigaction` entre llamadas y evitando carreras entre ejecuciones concurrentes.
2. El hilo vCPU bloquea `SIGUSR1` (`pthread_sigmask(SIG_BLOCK)` leyendo su valor de retorno directo, nunca `errno`) y configura `KVM_SET_SIGNAL_MASK` para desbloquearlo atómicamente **solo** durante el `ioctl(KVM_RUN)`.
3. Un hilo watchdog espera sobre `Condvar::wait_timeout_while(timeout_ms)`. Si vence el plazo, marca `watchdog_fired = true`, escribe `immediate_exit = 1` con `AtomicU8::from_ptr` y envía `pthread_kill(vcpu_pthread, SIGUSR1)` comprobando su valor de retorno (reintento breve y registro atómico si difiere de `0` y `ESRCH`).
4. **Filtrado estricto de señales espurias:** si `KVM_RUN` retorna `KVM_EXIT_INTR` (`ret == 0`) o `-EINTR` (`ret == -1`) con `watchdog_fired == false`, el bucle consume la señal `SIGUSR1` pendiente vía `sigtimedwait` no bloqueante (evitando *livelock* al re-entrar a `KVM_RUN` con `KVM_SET_SIGNAL_MASK`) y ejecuta `continue`. Únicamente `interrupted_by_watchdog == true` puede emitir `EXIT_INTR (0x060)` con `watchdog_fires = 1`.
5. Antes de retornar o liberar `kvm_run`, el hilo vCPU siempre ejecuta `wd_handle.join()`, drena cualquier `SIGUSR1` pendiente, restaura la máscara de señales comprobando el código de retorno de `pthread_sigmask` y verifica que el watchdog no haya registrado error en `pthread_kill`.

---

## 4. Tabla honesta de equivalencias KVM ↔ AMD-V Bare-Metal

KVM no expone semántica idéntica a un hipervisor L0 bare-metal en todas las instrucciones ni en los bits internos del VMCB. `nest-host` distingue explícitamente la **equivalencia 1:1 exacta** de la **equivalencia funcional (no idéntica bit a bit)**:

| Arena (`crates/molt-arena/`) | Bare-metal AMD-V (`nest-boot`) | Modo Simbiótico Linux (`/dev/kvm` 6.12, `kvm_amd`) | Grado de equivalencia y nota técnica |
|---|---|---|---|
| `arena_clean.S` (`vmmcall`) | `EXIT = 0x081` (`VMEXIT_VMMCALL`), `RAX = 0x1337` | Rechazada en `run_capsule_payload()` (`UnsupportedCapability`) | KVM intercepta y responde `vmmcall` en el kernel (`-ENOSYS`) sin salida limpia a userspace (`KVM_CAP_EXIT_HYPERCALL` solo expone `MAP_GPA_RANGE`). |
| `arena_symbiotic_clean.S` (`mov eax, 0x1337; hlt`, `ID=9`) | N/A (específica de Modo Simbiótico) | `KVM_EXIT_HLT (5)` → `EXIT = 0x078`, `RAX = 0x1337` | Salida cooperativa explícita y auditable para `/dev/kvm`. |
| `arena_hostile_cli.S` (`cli; hlt; jmp .`, `ID=2`) | `EXIT = 0x078` (`VMEXIT_HLT`) | `KVM_EXIT_HLT (5)` → `EXIT = 0x078` | **Equivalencia 1:1 exacta.** |
| `arena_npf_violation.S` (`mov [0x200000], eax`, `ID=3`) | `EXIT = 0x400` (`#NPF`), `INFO2 = 0x200000` | `KVM_EXIT_MMIO (6)` → `EXIT = 0x400`, `INFO2 = 0x200000` | **Equivalencia 1:1 exacta** en código de corte y GPA culpable (`0x200000`). |
| `arena_infinite_spin.S` (`cli; inc eax; jmp .spin`, `ID=4`) | `EXIT = 0x060` (`VMEXIT_INTR`), LAPIC WD | `KVM_EXIT_INTR (10)` / `EINTR` → `EXIT = 0x060`, `WD = 1`, `RAX > 0x59140000` | **Equivalencia 1:1 exacta** vía Watchdog preemptivo `SIGUSR1`. |
| `arena_hostile_clgi.S` (`clgi; jmp $`, `ID=5`) | `EXIT = 0x085` (`VMEXIT_CLGI`) | `KVM_EXIT_INTR (10)` → `EXIT = 0x060` (`WD = 1`, `RIP = 0x1008`) con `kvm_amd.vgif=1`, o `KVM_EXIT_SHUTDOWN (8)` → `0x07F` sin `vGIF` | **Equivalencia funcional de contención:** con `kvm_amd.vgif=1`, `CLGI` solo modifica `V_GIF` virtual (nunca `GIF` físico) y el Watchdog corta `jmp $` a los 50 ms; sin `vGIF` (o Intel VMX), `CLGI` dispara `#UD` → Triple Fault (`0x07F`). |
| `arena_hostile_io.S` (`out 0x2F8, al`, `ID=6`) | `EXIT = 0x07B`, `INFO1 = 0x2f80110` (incluye bit 8 `A32`), `INFO2 = 0x100a` (siguiente `RIP`) | `KVM_EXIT_IO (2)` → `EXIT = 0x07B`, `INFO1 = 0x2f80010`, `INFO2 = 0x1009` (`RIP` de `out`) | **Equivalente funcional, no idéntico bit a bit:** `kvm_run.io` expone puerto/tamaño/dirección (0 bytes enviados al host), pero no bit `A32` ni siguiente `RIP`; `nest-host` sintetiza `(port << 16) \| size_bits \| dir_bit` y reporta `kvm_regs.rip`. |
| `arena_hostile_msr.S` (`wrmsr 0x1B`, `ID=7`) | `EXIT = 0x07C`, `INFO1 = 1`, `INFO2 = 0` (`VMCB` no rellena `EXITINFO2`) | `KVM_EXIT_X86_WRMSR (30)` → `EXIT = 0x07C`, `INFO1 = 1`, `INFO2 = 0x1B` | **Equivalente funcional, no idéntico bit a bit:** `KVM_X86_SET_MSR_FILTER` (`DEFAULT_DENY`, siempre activo) bloquea `wrmsr` y `nest-host` enriquece `INFO2` con `kvm_run.msr.index` (`0x1B`). |
| `arena_hostile_invd.S` (`invd`, `ID=8`) | `EXIT = 0x076` (`VMEXIT_INVD`) | Rechazada en `run_capsule_payload()` (`UnsupportedCapability`) | KVM intercepta `invd` dentro del kernel y lo emula como *no-op* seguro (sin invalidar caché física ni salir a userspace). |

---

## 5. Comandos de ejecución y verificación

```sh
# Pruebas unitarias e integración real sobre /dev/kvm y Cairn en disco (11/11 tests)
cargo test -p nest-host --target x86_64-unknown-linux-gnu

# Corrida release: ejecuta capsules/*.vellum, persiste/remonta target/cairn-host.img y emite target/oriel-host.bin (608 B)
cargo run --release -p nest-host --target x86_64-unknown-linux-gnu

# Decodificación y verificación independiente con Oriel MCP
cd tools/oriel-mcp
uv run pytest -v
uv run python -m nest_mcp_bridge.cli ../../target/oriel-host.bin
```
