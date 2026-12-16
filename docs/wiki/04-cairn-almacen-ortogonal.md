# 04. Cairn: Almacén Ortogonal Transaccional (`cairn-store`)

**Cairn** (`crates/cairn-store`) es el motor de almacenamiento persistente post-Unix de Ermine / NEST. Está diseñado en Rust **`#![no_std]`**, **`#![forbid(unsafe_code)]`**, **cero `alloc`** y **cero conceptos POSIX** (sin rutas `/etc`/`/var`, sin inodos mutables ni permisos UID/GID): todos los objetos se direccionan mediante un `object_id: u64` opaco (`!= 0`).

Dentro de su modelo de fallo probado —cortes de energía o escrituras desgarradas (*torn writes*) en cualquier paso de escritura, asumiendo que el dispositivo de bloques honra el orden de `flush()`/`sync_all()`— Cairn mantiene atomicidad transaccional (*crash consistency*) mediante **shadow paging (Copy-On-Write)**, **doble superbloque A/B** y **doble barrera de `flush()`**. Los CRC-32 detectan corrupción accidental o truncado en disco; **no** proveen firma ni autenticidad criptográfica.

---

## 1. Mapa físico de bloques (`BLOCK_SIZE = 4096 B`)

Volúmenes soportados en pila (`BlockBitmap([u64; 64])` = 512 B): de **`MIN_BLOCKS = 8` (32 KiB)** a **`MAX_BLOCKS = 4096` (16 MiB)**.

```text
LBA 0        : Superblock Slot A (`CairnSuperblock` 64 B + 4032 B ceros)
LBA 1        : Superblock Slot B (`CairnSuperblock` 64 B + 4032 B ceros)
LBA 2..N-1   : Pool ortogonal de bloques de 4 KiB
               - Bloque raíz activo (`CairnIndexBlock`, 4096 B)
               - Extents contiguos de objetos activos (`CairnEntry`)
               - Bloques libres / generaciones obsoletas reciclables vía COW
```

---

## 2. Tablas exactas de offsets (`#[repr(C)]`, little-endian, cero padding)

Todos los tamaños y offsets están verificados en compilación mediante `const` (`size_of` y `offset_of!`) en `crates/cairn-store/src/format.rs`.

### 2.1. `CairnSuperblock` (64 bytes al inicio de LBA `0` o `1`; bytes `64..4096` = `0`)

| Offset | Tamaño | Tipo | Campo | Descripción / invariante |
|---:|---:|---|---|---|
| `0x00` | 4 B | `[u8; 4]` | `magic` | Firma fija `b"CRN1"` |
| `0x04` | 2 B | `u16` | `version` | Versión de formato (`1`) |
| `0x06` | 2 B | `u16` | `slot` | `0` = Slot A (LBA 0), `1` = Slot B (LBA 1) |
| `0x08` | 8 B | `u64` | `generation` | Generación monotónica (`>= 1`, `checked_add(1)`) |
| `0x10` | 4 B | `u32` | `total_blocks` | `8 <= total_blocks <= 4096` y `<= device.block_count()` |
| `0x14` | 4 B | `u32` | `root_block` | LBA del `CairnIndexBlock` activo (`2 <= root_block < total_blocks`) |
| `0x18` | 4 B | `u32` | `entry_count` | Entradas activas (`<= 126`), debe coincidir con el bloque índice |
| `0x1C` | 4 B | `u32` | `flags` | Obligatoriamente `0` en v1 (cualquier valor distinto devuelve `CorruptVolume`) |
| `0x20` | 8 B | `u64` | `volume_id` | Identificador de volumen |
| `0x28` | 4 B | `u32` | `root_crc32` | CRC-32 del `CairnIndexBlock` apuntado por `root_block` |
| `0x2C` | 16 B | `[u8; 16]` | `reserved` | Obligatoriamente ceros |
| `0x3C` | 4 B | `u32` | `crc32` | `nest_core::crc32_ieee` sobre bytes `0x00..0x3C` |

### 2.2. `CairnIndexHeader` (64 bytes) + `[CairnEntry; 126]` (4032 B) = `CairnIndexBlock` (4096 B)

| Offset | Tamaño | Tipo | Campo | Descripción / invariante |
|---:|---:|---|---|---|
| `0x00` | 4 B | `[u8; 4]` | `magic` | Firma fija `b"CIDX"` |
| `0x04` | 2 B | `u16` | `version` | Versión (`1`) |
| `0x06` | 2 B | `u16` | `entry_count` | `<= 126`; ranuras `entry_count..126` obligatoriamente en ceros |
| `0x08` | 8 B | `u64` | `generation` | Debe coincidir con `CairnSuperblock.generation` |
| `0x10` | 8 B | `u64` | `volume_id` | Debe coincidir con `CairnSuperblock.volume_id` |
| `0x18` | 36 B | `[u8; 36]` | `reserved` | Obligatoriamente ceros |
| `0x3C` | 4 B | `u32` | `crc32` | `crc32_ieee` sobre `header[0x00..0x3C] \|\| entries[0..4032]` |

### 2.3. `CairnEntry` (32 bytes, 126 ranuras en `0x40..0x1000`)

| Offset | Tamaño | Tipo | Campo | Descripción / invariante |
|---:|---:|---|---|---|
| `0x00` | 8 B | `u64` | `object_id` | Identificador opaco (`!= 0`, sin duplicados) |
| `0x08` | 4 B | `u32` | `start_block` | `0` si `byte_len == 0`; `>= 2` en otro caso |
| `0x0C` | 4 B | `u32` | `block_count` | Exactamente `byte_len.div_ceil(4096)` |
| `0x10` | 8 B | `u64` | `byte_len` | Longitud real en bytes (`<= block_count * 4096`) |
| `0x18` | 4 B | `u32` | `data_crc32` | `crc32_ieee` sobre los `byte_len` bytes reales del objeto |
| `0x1C` | 4 B | `u32` | `flags` | Obligatoriamente `0` en v1 (cualquier valor distinto devuelve `CorruptVolume`) |

---

## 3. Protocolo COW, doble barrera de `flush()` y recuperación A/B

### Invariante Copy-On-Write (`begin_tx`)
1. Se marca en `BlockBitmap` el conjunto ocupado: `LBA 0`, `LBA 1`, `root_block` activo y **todos los extents de la generación activa `G`**.
2. Se reserva anticipadamente **1 bloque libre** (`shadow_root_block`) para el futuro `CairnIndexBlock` de `commit()`, evitando fallos tardíos tras escribir datos.
3. Ningún `put()` ni `delete()` puede sobreescribir ni liberar bloques de la generación `G`; `put()` verifica la existencia de un *run* contiguo libre **antes** de emitir cualquier escritura al dispositivo.

### Secuencia estricta de `commit()` (doble barrera)
1. Escribir todos los bloques de datos nuevos en LBAs libres (`>= 2`).
2. Escribir `CairnIndexBlock` (`generation = G + 1`) en `shadow_root_block`.
3. **Barrera 1 (`device.flush()`):** solicita la persistencia durable de todos los datos e índice *shadow* (sujeto a que el hardware/controlador de disco honre `flush()`/`sync_all()`) antes de alterar cualquier superbloque.
4. Escribir el superbloque alterno (`Slot A ↔ Slot B`, `generation = G + 1`, `root_block = shadow_root_block`, `flags = 0`).
5. **Barrera 2 (`device.flush()`):** hace durable la transición atómica a `G + 1`.

### Secuencia segura de `format()`
1. Limpiar `LBA 1` (Slot B a ceros) y escribir `CairnIndexBlock` vacío (`generation = 1`) en `LBA 2`.
2. **Barrera 1 (`flush()`):** asegura que un disco reciclado no conserve un Slot B antiguo con mayor generación.
3. Escribir `Superblock A` (`slot = 0`, `generation = 1`, `flags = 0`) en `LBA 0`.
4. **Barrera 2 (`flush()`).**

### Recuperación estricta A/B en `mount()`
- Evalúa de forma independiente Slot A (`LBA 0`) y Slot B (`LBA 1`): magic, versión, slot, `flags == 0` (en superbloque y en todas las entradas activas), `reserved == 0`, cola `64..4096 == 0`, CRC del superbloque, carga y CRC del `CairnIndexBlock`, coherencia cruzada (`generation`/`volume_id`/`entry_count`/`root_crc32`), entradas inactivas `entry_count..126` en ceros y ausencia total de `object_id` duplicados o solapamientos de bloques (entre objetos o con `0`/`1`/`root_block`).
- **Política de selección de slots:**
  - **`RecoveryStatus::Clean`:** aplica cuando ambos slots son válidos con el **mismo `volume_id`** y **generaciones distintas** (se selecciona la mayor `generation`), o cuando un slot es válido y el otro está completamente en ceros tras `format()`.
  - **`RecoveryStatus::FallbackToOlderSlot`:** aplica cuando un slot es válido y el otro contiene bytes corruptos o desgarrados (*torn write*).
  - **`Err(CairnError::CorruptVolume)`:** aplica si ningún slot es válido, si ambos slots válidos presentan **`volume_id` distinto** (`sa.volume_id != sb.volume_id`), o si ambos slots válidos presentan **empate de generación** (`sa.generation == sb.generation`, estado ambiguo imposible bajo alternancia A/B normal).
- **Inspección de solo lectura y política uniforme en `read_object()`:**
  - `CairnStore::entries(&self) -> &[CairnEntry]` devuelve exclusivamente el slice validado de entradas activas (`..entry_count`), nunca ranuras vacías ni entradas eliminadas.
  - `read_object()` siempre valida `data_crc32` antes de devolver éxito (incluidos objetos vacíos con `byte_len == 0`). Ante cualquier discrepancia, ejecuta `out_buf.fill(0)` y devuelve `Err(CairnError::DataCorrupted)`.

---

## 4. Rollback COW monótono A/B de 1 paso (`rollback_to_previous_slot`, Fase 4A)

`CairnStore::rollback_to_previous_slot(&mut self) -> Result<u64, CairnError>` permite revertir un volumen al estado inmediatamente anterior sin perder seguridad ante apagones:

1. **Validación íntegra antes de escribir:** valida el slot inactivo (`G_prev < G`, mismo `volume_id`/`total_blocks`, superbloque + bloque índice) y verifica el `data_crc32` de **todos** los objetos activos de `G_prev` en *streaming* de 4 KiB (`nest_core::crc32_ieee_update`, cero `alloc`). Si el slot anterior está vacío (p. ej. tras `format()`), corrupto o con datos dañados, falla con `CairnError::RollbackUnavailable` sin modificar el disco.
2. **Protección dual de bloques:** bloquea en el bitmap `0`, `1`, todos los bloques vivos de `G` **y** todos los bloques vivos de `G_prev`, reservando un bloque *shadow* libre para el nuevo índice.
3. **Transición atómica `G → G + 1`:** escribe una copia del índice de `G_prev` con `generation = G + 1` en el bloque *shadow* → **Barrera 1 (`flush()`)** → escribe el nuevo superbloque `G + 1` en el slot alterno (`flags = 0`, dejando intacta la generación `G` en el otro slot) → **Barrera 2 (`flush()`)**.

> **Límite honesto del diseño A/B (1 paso):** Cairn v1 conserva únicamente **una** generación previa (no mantiene un historial multi-versión ilimitado). Ejecutar `rollback_to_previous_slot()` dos veces consecutivas oscila de forma determinista entre ambos estados incrementando monotónicamente la generación (`G → G+1 → G+2`).

---

## 5. Verificación (`Fases 3A + 4A`)

```bash
cargo test -p cairn-store --target x86_64-unknown-linux-gnu
cargo +nightly check -p cairn-store --target x86_64-unknown-none
```

- **20/20 pruebas en verde:** orden de barreras en `format`/`commit`/`rollback`, corte de energía en cada paso `k = 0..=total_writes` (tanto en `commit` como en `rollback`), *torn writes* de 32 B y 512 B en superbloque e índice, doble rollback oscilante (`G → G+1 → G+2`), rechazo de rollback tras `format()` o con slot/datos previos corruptos, bitflip silencioso en datos y en objeto vacío (`out_buf.fill(0)`), rechazo de `flags != 0`, entradas inactivas sucias, `volume_id` distinto, empate de generación, `object_id` duplicado y extents solapados, secuencia `put→put→delete→put` preservando COW, reciclaje seguro tras 60 commits en 128 KiB, `NoSpace`/`IndexFull`/`abort` y dispositivo truncado.
- **Compilación bare-metal `#![no_std]` (`x86_64-unknown-none`) verificada sin advertencias ni `unsafe`.**
