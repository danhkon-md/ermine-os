# 06. `eft-cli`, Cápsulas `.nest` v1 y Rollback COW

**`eft`** (`crates/eft-cli`, `#![forbid(unsafe_code)]`) es la interfaz de línea de comandos de Ermine / NEST para empaquetar, verificar, inspeccionar y ejecutar cápsulas portátiles **`.nest` v1** sobre `/dev/kvm`, así como gestionar volúmenes ortogonales **Cairn** (`init`, `inspect`, `rollback`).

> **Nota sobre dependencias:** `crates/eft-cli/Cargo.toml` no declara dependencias externas directas (solo crates internos del workspace: `nest-core`, `cairn-store` y `nest-host`), pero hereda `libc` de forma transitiva a través de `nest-host` para los `ioctl`/`mmap` de `/dev/kvm`. El parser de argumentos y el serializador `--json` (RFC 8259) son propios en `std`.

---

## 1. Formato binario `.nest` v1 (`crates/eft-cli/src/package.rs`)

Una cápsula `.nest` v1 es un archivo contiguo sin padding implícito compuesto por una cabecera fija de **64 bytes** (little-endian), seguida inmediatamente por los bytes UTF-8 del manifiesto `.vellum` y por el payload binario plano de la arena:

```text
+-------------------------------+---------------------------+---------------------------+
| NestHeader (64 B, LE)         | .vellum UTF-8             | Payload binario plano     |
| 0x00..0x40 (magic "NST1")     | vellum_len B (1..=65536)  | payload_len B (1..=16MiB) |
+-------------------------------+---------------------------+---------------------------+
```

### Tabla exacta de offsets de `NestHeader` (64 bytes, aserciones `const` en compilación)

| Offset | Tamaño | Tipo Rust | Campo | Regla estricta v1 |
|---:|---:|---|---|---|
| `0x00` | 4 B | `[u8; 4]` | `magic` | Firma fija ASCII `b"NST1"` (`4E 53 54 31`) |
| `0x04` | 2 B | `u16` | `version` | Debe ser `1` |
| `0x06` | 2 B | `u16` | `flags` | Obligatoriamente `0` en v1 |
| `0x08` | 4 B | `u32` | `arena_id` | `!= 0`; `1..=9` reservados para arenas oficiales, `>= 10` para payloads custom |
| `0x0C` | 4 B | `u32` | `vellum_len` | `1..=65_536` bytes |
| `0x10` | 4 B | `u32` | `payload_len` | `1..=16_777_216` bytes (y `<= manifest.max_mem_bytes - 256`) |
| `0x14` | 4 B | `u32` | `vellum_crc32` | `nest_core::crc32_ieee` sobre la sección `.vellum` |
| `0x18` | 4 B | `u32` | `payload_crc32` | `nest_core::crc32_ieee` sobre el payload binario |
| `0x1C` | 32 B | `[u8; 32]` | `reserved` | Obligatoriamente ceros |
| `0x3C` | 4 B | `u32` | `header_crc32` | `nest_core::crc32_ieee` sobre los bytes `0x00..0x3C` |

### Garantías y límites técnicos
* **Honestidad sobre CRC-32:** los tres `CRC-32/ISO-HDLC IEEE` (`header_crc32`, `vellum_crc32`, `payload_crc32`) detectan corrupción accidental o truncado en almacenamiento/transporte; **NO proveen firma criptográfica ni autenticidad frente a manipulación deliberada**.
* **Protección anti-DoS por metadatos (lectura `.nest` y entradas de `eft pack`):** `MAX_NEST_FILE_SIZE = 64 + 65_536 + 16_777_216 = 16_842_816 B`. Tanto `read_and_verify_nest_file()` como `eft pack` (`--vellum` ≤ 65 536 B y `--bin` ≤ 16 777 216 B) abren con `O_NONBLOCK` (`nest_host::OS_O_NONBLOCK`) para no bloquear en FIFOs sin escritor, exigen archivo regular (`metadata.is_file()`, rechazando `/dev/zero`, FIFOs y directorios), validan `metadata.len()` antes de asignar memoria y leen de forma acotada (`file.take(max_len + 1)` en `eft pack` y cabecera de 64 B + `64 + vellum_len + payload_len == file_len` en `.nest`).
* **Coherencia de identidad (`arena_id` ↔ `manifest.arena` ↔ `NKCP`):**
  * `arena_id` `1..=9` están reservados para las 9 arenas oficiales de `crates/molt-arena/` y `pack`/`verify` exigen coincidencia exacta con su nombre oficial en `manifest.arena` (y prohíben empaquetar un nombre oficial bajo un ID `>= 10`).
  * `arena_id >= 10` están habilitados para payloads personalizados; `tools/oriel-mcp` los decodifica limpiamente como `custom_arena_<id>`.

---

## 2. Reglas de ejecución `/dev/kvm` y veredicto para payloads custom (`arena_id >= 10`)

`eft run` verifica completamente la cápsula `.nest` antes de abrir `/dev/kvm` o Cairn y delega en `nest_host::run_capsule_payload()` aplicando las mismas guardas de Fase 3B (`allow_io = true` rechazado con `UnsupportedCapability`, `allow_msr = false` con `KVM_X86_SET_MSR_FILTER`, reserva de pila `256 B`, Watchdog `SIGUSR1`).

* **Arenas oficiales (`arena_id` `1..=9`):**
  * IDs **`2..=7` y `9`** (`arena_hostile_cli`, `arena_npf_violation`, `arena_infinite_spin`, `arena_hostile_clgi`, `arena_hostile_io`, `arena_hostile_msr`, `arena_symbiotic_clean`): veredicto estricto por arena (`nest_host::evaluate_verdict`).
  * IDs **`1` (`arena_clean`) y `8` (`arena_hostile_invd`)**: exclusivos de bare-metal AMD-V (`vmmcall`/`invd`). `run_capsule_payload()` los rechaza explícitamente antes de abrir `/dev/kvm` con `KvmError::UnsupportedCapability("bare_metal_only_arena")` (**código de salida `4` `KVM`** en `eft run`).
* **Payloads personalizados (`arena_id >= 10`, `nest_host::evaluate_custom_verdict`):**
  * **`VERDICT_RESCUED_OK (1)`** únicamente para cortes deterministas de contención conformes a `.vellum`:
    1. `EXIT_HLT (0x078)` — parada cooperativa.
    2. `EXIT_NPF (0x400)` — violación de frontera GPA capturada por `KVM_EXIT_MMIO`.
    3. `EXIT_INTR (0x060)` con `watchdog_fires >= 1` — corte preemptivo genuino del Watchdog `SIGUSR1`.
    4. `EXIT_SHUTDOWN (0x07F)` — Triple Fault contenido por KVM.
    5. `EXIT_IOIO (0x07B)` con `!manifest.allow_io` — acceso de puerto E/S bloqueado.
    6. `EXIT_MSR (0x07C)` con `!manifest.allow_msr` — acceso MSR bloqueado por `KVM_X86_SET_MSR_FILTER`.
  * **`VERDICT_FAIL (0)`** para cualquier otro caso (`EXIT_INTR` con `watchdog_fires == 0`, `EXIT_IOIO` con `allow_io == true`, `EXIT_MSR` con `allow_msr == true`, o cualquier `exit_reason` interno/no reconocido).
  * **Alcance de `allow_msr = true` y deuda de diseño:** omitir `KVM_X86_SET_MSR_FILTER` no otorga acceso irrestricto a MSRs físicos del host (KVM sigue aplicando sus comprobaciones e inyectando `#GP`), pero concede a la cápsula autoridad sobre los MSRs virtualizados de su propia vCPU sin auditoría desde userspace; reemplazar el booleano global por una *allowlist* explícita de rangos/índices MSR queda registrado como deuda de diseño en [Wiki 05](05-nest-host-y-vellum.md#alcance-exacto-de-allow_msr--true-y-deuda-de-diseño).

---

## 3. Referencia de subcomandos, guardas `--force` y códigos de salida

### Subcomandos
* `eft pack --vellum <file> --bin <file> --arena-id <u32> --out <file.nest> [--force] [--json]`
* `eft verify <file.nest> [--json]`
* `eft inspect <file.nest> [--json]`
* `eft run <file.nest> [--cairn <img_path>] [--nkcp-out <file.bin>] [--force] [--json]`
  * `--cairn <img_path>` **solo abre y monta un volumen Cairn existente** (`FileBlockDevice::open` + `CairnStore::mount`); jamás crea ni formatea automáticamente (usar `eft cairn init`).
  * Aplica `cairn_access`: `read_write` persiste la trama `NKCP v1` de 80 B bajo `cairn_object_id`; `read` y `none` deniegan la escritura sin modificar el volumen.
  * `--nkcp-out <file.bin>` emite exactamente 2 tramas `NKCP v1` (`BootInfo` 48 B + `ForensicReport` 80 B = **128 bytes exactos**), decodificables directamente por `tools/oriel-mcp`. Si se omite `--nkcp-out`, `eft` no genera archivo de captura y `--json` reporta `"nkcp_out": null` y `"nkcp_bytes": 0` como **ausencia solicitada**, nunca como fallo de comunicación ni error de `NKCP v1`.
* `eft cairn init <img_path> --blocks <u32> [--volume-id <u64|0xHEX>] [--force] [--json]`
* `eft cairn inspect <img_path> [--json]`
* `eft cairn rollback <img_path> [--json]`
  * Ejecuta `CairnStore::rollback_to_previous_slot()` (rollback COW monótono `G → G+1` de **1 paso**). Cairn A/B conserva únicamente una generación previa (sin historial multi-versión): repetir `rollback` oscila de forma determinista entre ambos estados incrementando la generación (`G → G+1 → G+2`).

### Protección contra sobrescritura (`--force`)
`eft pack --out`, `eft cairn init` (vía `FileBlockDevice::create_new()`, operando directamente sobre el mismo descriptor `File` sin ventana TOCTOU) y `eft run --nkcp-out` usan apertura atómica `OpenOptions::create_new(true)` de extremo a extremo por defecto para no sobrescribir archivos existentes accidentalmente. Requieren `--force` explícito para sobrescribir.

### Códigos de salida deterministas (consistentes entre `stderr` y `--json`)

| Código | Clase (`error_class`) | Significado |
|---:|---|---|
| `0` | `OK` | Operación completada correctamente |
| `2` | `USAGE` | Subcomando desconocido, banderas inválidas o argumentos faltantes |
| `3` | `NEST_VERIFY` | Error de formato `.nest`, CRC-32, `.vellum`, coherencia `arena_id`, reserva de pila, límite anti-DoS o rechazo de sobrescritura en `.nest`/`--nkcp-out` sin `--force` |
| `4` | `KVM` | Fallo de `/dev/kvm`, `UnsupportedCapability` (p. ej. `allow_io = true` o IDs bare-metal-only `1`/`8`) o veredicto `FAIL` |
| `5` | `CAIRN` | Error de `cairn-store` / `FileBlockDevice` (`open`/`mount`/`init`/`rollback` no disponible/corrupción/sobrescritura sin `--force`) |

En modo `--json`, los errores se imprimen por `stdout` como JSON estructurado con el mismo código de salida del proceso:
```json
{"status":"ERROR","exit_code":3,"error_class":"NEST_VERIFY","message":"..."}
```
