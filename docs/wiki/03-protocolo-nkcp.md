# 03. Protocolo Binario NKCP v1 y Puente Oriel (`COM2` + MCP)

**NKCP** (*NEST Kernel Control Protocol*) es el protocolo binario puro de telemetría forense compartido por el micro-monitor bare-metal **Kaishakunin** (`crates/nest-boot`, canal serie `COM2` en `0x2F8`), el ejecutor de Modo Simbiótico **`nest-host`** (`crates/nest-host`, captura `target/oriel-host.bin`) y el puente de agentes **Oriel** (`tools/oriel-mcp`).

Todos los campos son **little-endian**, con **cero padding implícito**, **cero dependencias POSIX** y **cero asignaciones dinámicas (`alloc`)** en el núcleo. Los offsets están verificados en compilación en `crates/nest-core/src/lib.rs` y espejados byte a byte en `tools/oriel-mcp/nest_mcp_bridge/protocol.py`.

---

## 1. Formato de trama e integridad (CRC-32 IEEE)

Cada trama en el flujo continuo se compone de una cabecera fija de **16 bytes** seguida inmediatamente por el payload de `payload_len` bytes:

```text
+-----------------------------------+-------------------------------------+
| NkcpHeader (16 bytes)             | Payload (payload_len bytes)         |
| [0..12]: prefijo | [12..16]: CRC  | BootInfo (32 B) / Forensic (64 B)   |
+-----------------------------------+-------------------------------------+
```

- **Algoritmo de integridad:** CRC-32/ISO-HDLC IEEE (polinomio reflejado `0xEDB8_8320`, vector estándar `"123456789"` → `0xCBF43926`).
- **Cobertura exacta y alcance:** `crc32(header[0..12] || payload[0..payload_len])`, bit a bit idéntico a `zlib.crc32` en Python. Este CRC-32 detecta corrupción accidental o truncado en el enlace serie o en disco; **no** provee autenticidad ni firma criptográfica frente a manipulación deliberada.
- **Reglas estrictas de validación (Fase 2C):**
  - `nest_core::validate_frame` exige longitud exacta (`frame.len() == total_len`, rechazando tanto truncado como `TrailingBytes`).
  - `parse_stream` en Python rechaza flujos vacíos, exige que la primera trama sea `BootInfo` con `seq == 0` y acepta cualquier número de tramas válidas subsecuentes con secuencia monotónica.
  - `oriel_inspect_capture` impone un límite de tamaño de archivo de **16 MiB** antes de leer a memoria.

---

## 2. Tablas exactas de offsets (`#[repr(C)]`)

### 2.1. `NkcpHeader` (16 bytes, `struct` `<4sBBHII`)

| Offset | Tamaño | Tipo Rust | Formato Python | Campo | Descripción |
|---:|---:|---|---|---|---|
| `0x00` | 4 B | `[u8; 4]` | `4s` | `magic` | Firma fija ASCII `b"NKCP"` (`4E 4B 43 50`) |
| `0x04` | 1 B | `u8` | `B` | `version` | Versión del protocolo (`1`) |
| `0x05` | 1 B | `u8` | `B` | `msg_type` | `1` = `BootInfo`, `2` = `ForensicReport` |
| `0x06` | 2 B | `u16` | `H` | `payload_len` | `32` (`BootInfo`) o `64` (`ForensicReport`) |
| `0x08` | 4 B | `u32` | `I` | `seq` | Número de secuencia monotónico (`0, 1, 2, ...`) |
| `0x0C` | 4 B | `u32` | `I` | `crc32` | CRC-32 IEEE sobre `header[0..12] \|\| payload` |

### 2.2. `NkcpBootInfo` (32 bytes, `msg_type = 1`, trama total = 48 B, `struct` `<12sIQQ`)

| Offset | Tamaño | Tipo Rust | Formato Python | Campo | Descripción |
|---:|---:|---|---|---|---|
| `0x00` | 12 B | `[u8; 12]` | `12s` | `cpu_vendor` | Cadena CPUID (`AuthenticAMD`, `GenuineIntel`) |
| `0x0C` | 4 B | `u32` | `I` | `features` | Bit 0: `SVM`, Bit 1: `NPT`, Bit 2: `VMX`, Bit 3: `LAPIC_WD`, Bit 4: `KVM_SYMBIOTIC` |
| `0x10` | 8 B | `u64` | `Q` | `kernel_pa` | Dirección física base de la imagen ELF (`0` en Modo Simbiótico) |
| `0x18` | 8 B | `u64` | `Q` | `hhdm_offset` | Offset HHDM entregado por Limine v8 (`0` en Modo Simbiótico) |

### 2.3. `NkcpForensicReport` (64 bytes, `msg_type = 2`, trama total = 80 B, `struct` `<IIQQQQQQQ`)

| Offset | Tamaño | Tipo Rust | Formato Python | Campo | Descripción |
|---:|---:|---|---|---|---|
| `0x00` | 4 B | `u32` | `I` | `arena_id` | `1=arena_clean`, `2=arena_hostile_cli`, `3=arena_npf_violation`, `4=arena_infinite_spin`, `5=arena_hostile_clgi`, `6=arena_hostile_io`, `7=arena_hostile_msr`, `8=arena_hostile_invd`, `9=arena_symbiotic_clean` |
| `0x04` | 4 B | `u32` | `I` | `verdict` | `0 = FAIL`, `1 = RESCUED_OK` |
| `0x08` | 8 B | `u64` | `Q` | `exit_code` | `VMCB.exitcode` o equivalente KVM normalizado (`0x081`, `0x078`, `0x400`, `0x060`, `0x085`, `0x07F`, `0x07B`, `0x07C`, `0x076`) |
| `0x10` | 8 B | `u64` | `Q` | `exit_info1` | En `#NPF`: flags de fallo. En `IOIO`: `nest-boot` emite `VMCB.exitinfo1` crudo de SVM (`0x2f80110`, con bit 8 `A32`); `nest-host` sintetiza `(port << 16) \| size_bits \| dir_bit` (`0x2f80010`, **equivalente funcional, no idéntico bit a bit**). En `MSR`: `1 = WRMSR`, `0 = RDMSR`. |
| `0x18` | 8 B | `u64` | `Q` | `exit_info2` | En `#NPF`: GPA culpable (`0x200000`). En `IOIO`: `nest-boot` reporta el siguiente `RIP` (`0x100a`, `VMCB.exitinfo2`); `nest-host` reporta `kvm_regs.rip` (`0x1009`, `RIP` de la instrucción `out`, ya que `kvm_run.io` no expone siguiente `RIP`). En `MSR`: `nest-boot` emite `0` (`VMCB` no rellena `EXITINFO2`); `nest-host` enriquece con `kvm_run.msr.index` (`0x1B`, **equivalente funcional, no idéntico bit a bit**). |
| `0x20` | 8 B | `u64` | `Q` | `guest_rip` | `RIP` del huésped en el instante del `#VMEXIT` / corte KVM |
| `0x28` | 8 B | `u64` | `Q` | `guest_rax` | `RAX` del huésped en el instante del `#VMEXIT` / corte KVM |
| `0x30` | 8 B | `u64` | `Q` | `tsc_cycles` | Delta serializado (`lfence; rdtsc`) de ejecución de la arena |
| `0x38` | 8 B | `u64` | `Q` | `watchdog_fires` | Disparos genuinos del Watchdog (LAPIC en bare-metal o `SIGUSR1` en `/dev/kvm`) |

---

## 3. Transporte `COM2`, Modo Simbiótico y Puente MCP Oriel (`tools/oriel-mcp`)

- **Modo Soberano (`crates/nest-boot/src/serial.rs`):** `COM2` (`0x2F8`, 115200 8N1) transmite bytes crudos sin traducción `\n` → `\r\n`. Antes de entrar a `nest_halt`, `Com2::flush()` espera el bit 6 (`TEMT`, `0x40`) del registro `LSR` (`0x2F8 + 5`) para vaciar el transmisor UART antes de detener la CPU y emitir completas las **9 tramas (48 B + 8 × 80 B = 688 bytes exactos)**. Si la arena `arena_hostile_io` lograra filtrar 1 solo byte hacia `0x2F8`, la captura excedería 688 bytes y fallaría el parser/CRC.
- **Modo Simbiótico (`crates/nest-host`):** emite las **8 tramas (48 B + 7 × 80 B = 608 bytes exactos)** a `target/oriel-host.bin` con el bit `FEAT_KVM_SYMBIOTIC` (`1 << 4`) activo en `NkcpBootInfo.features`.
- **Captura QEMU (`Makefile`):** `-serial stdio` (COM1 texto) seguido de `-serial file:target/oriel-com2.bin` (COM2 binario, limpiado con `rm -f` al inicio de cada corrida y ejecutado bajo `timeout 15s`).
- **Decodificador CLI:**
  ```bash
  cd tools/oriel-mcp
  uv run python -m nest_mcp_bridge.cli ../../target/oriel-com2.bin
  uv run python -m nest_mcp_bridge.cli ../../target/oriel-host.bin
  ```
- **Servidor MCP (`FastMCP("oriel-nkcp")`):** `nest_mcp_bridge/server.py` expone `oriel_inspect_capture(path: str)` sobre `stdio` (con límite 16 MiB y logs exclusivamente a `sys.stderr`).
- **Verificación reproducible y *golden fixture*:**
  - `tools/oriel-mcp/tests/fixtures/nkcp_golden.bin` (688 B reales versionados) se valida siempre en `uv run pytest`; los tests de integración sobre `target/oriel-com2.bin` (QEMU) y `target/oriel-host.bin` (`nest-host`) son opcionales vía `@pytest.mark.skipif`.
