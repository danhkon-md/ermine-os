//! Motor transaccional ortogonal Copy-On-Write (shadow paging + doble superbloque A/B + doble barrera flush).

use nest_core::{crc32_ieee, crc32_ieee_finalize, crc32_ieee_update, CRC32_IEEE_INIT};

use crate::format::{
    is_all_zero, CairnEntry, CairnError, CairnIndexBlock, CairnSuperblock, RecoveryStatus,
    BLOCK_SIZE, FIRST_DATA_LBA, MAX_BLOCKS, MAX_ENTRIES, MIN_BLOCKS, SLOT_A_LBA, SLOT_B_LBA,
    SUPERBLOCK_MAGIC, SUPERBLOCK_VERSION,
};

/// Interfaz mínima de dispositivo de bloques de 4 KiB (cero POSIX, cero `alloc`).
pub trait BlockDevice {
    fn block_count(&self) -> u32;
    fn read_block(&self, lba: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), CairnError>;
    fn write_block(&mut self, lba: u32, buf: &[u8; BLOCK_SIZE]) -> Result<(), CairnError>;
    fn flush(&mut self) -> Result<(), CairnError>;
}

/// Bitmap de ocupación de bloques en pila (`[u64; 64]` = 512 bytes, cubre hasta `MAX_BLOCKS = 4096`).
#[derive(Copy, Clone)]
struct BlockBitmap {
    words: [u64; 64],
}

impl BlockBitmap {
    const fn empty() -> Self {
        Self { words: [0u64; 64] }
    }

    #[inline]
    fn is_used(&self, lba: u32) -> bool {
        let idx = (lba as usize) / 64;
        let bit = (lba as usize) % 64;
        ((self.words[idx] >> bit) & 1) != 0
    }

    #[inline]
    fn set_used(&mut self, lba: u32) {
        let idx = (lba as usize) / 64;
        let bit = (lba as usize) % 64;
        self.words[idx] |= 1u64 << bit;
    }

    /// Marca el rango `[start, start + count)` verificando ausencia de solapamientos y límites.
    fn mark_range_checked(
        &mut self,
        start: u32,
        count: u32,
        total_blocks: u32,
    ) -> Result<(), CairnError> {
        let end = start
            .checked_add(count)
            .ok_or(CairnError::CorruptVolume)?;
        if start < FIRST_DATA_LBA || end > total_blocks {
            return Err(CairnError::CorruptVolume);
        }
        for lba in start..end {
            if self.is_used(lba) {
                return Err(CairnError::CorruptVolume);
            }
            self.set_used(lba);
        }
        Ok(())
    }

    /// Busca un run contiguo libre de `count` bloques en `[2, total_blocks)` y lo marca ocupado.
    fn alloc_contiguous(&mut self, count: u32, total_blocks: u32) -> Option<u32> {
        if count == 0 {
            return Some(0);
        }
        let mut run_start = FIRST_DATA_LBA;
        let mut run_len = 0u32;

        for lba in FIRST_DATA_LBA..total_blocks {
            if !self.is_used(lba) {
                if run_len == 0 {
                    run_start = lba;
                }
                run_len += 1;
                if run_len == count {
                    for b in run_start..run_start + count {
                        self.set_used(b);
                    }
                    return Some(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        None
    }
}

enum SlotProbe {
    Valid(CairnSuperblock, CairnIndexBlock),
    Empty,
    Corrupt,
}

fn validate_candidate<D: BlockDevice>(
    device: &D,
    slot_lba: u32,
    expected_slot: u16,
) -> Result<SlotProbe, CairnError> {
    let mut sb_buf = [0u8; BLOCK_SIZE];
    device.read_block(slot_lba, &mut sb_buf)?;

    if is_all_zero(&sb_buf) {
        return Ok(SlotProbe::Empty);
    }

    let sb = match CairnSuperblock::decode_block(&sb_buf, expected_slot) {
        Ok(sb) => sb,
        Err(_) => return Ok(SlotProbe::Corrupt),
    };

    // Validar que el dispositivo real tenga al menos `sb.total_blocks`
    if device.block_count() < sb.total_blocks {
        return Ok(SlotProbe::Corrupt);
    }

    let mut idx_buf = [0u8; BLOCK_SIZE];
    device.read_block(sb.root_block, &mut idx_buf)?;
    let idx = match CairnIndexBlock::decode_block(&idx_buf) {
        Ok(idx) => idx,
        Err(_) => return Ok(SlotProbe::Corrupt),
    };

    // Coherencia cruzada superbloque <-> bloque índice
    if idx.header.generation != sb.generation
        || idx.header.volume_id != sb.volume_id
        || (idx.header.entry_count as u32) != sb.entry_count
        || idx.header.crc32 != sb.root_crc32
    {
        return Ok(SlotProbe::Corrupt);
    }

    // Validar todas las entradas activas: IDs no cero, flags == 0, sin duplicados, sin solapamientos
    let mut bitmap = BlockBitmap::empty();
    bitmap.set_used(SLOT_A_LBA);
    bitmap.set_used(SLOT_B_LBA);
    bitmap.set_used(sb.root_block);

    let count = idx.header.entry_count as usize;
    for i in 0..count {
        let e = &idx.entries[i];
        if e.object_id == 0 || e.flags != 0 {
            return Ok(SlotProbe::Corrupt);
        }

        // Sin duplicados de `object_id`
        for prev in &idx.entries[..i] {
            if prev.object_id == e.object_id {
                return Ok(SlotProbe::Corrupt);
            }
        }

        // Exigir block_count == byte_len.div_ceil(4096) y start_block == 0 cuando byte_len == 0
        let expected_blocks_u64 = e.byte_len.div_ceil(BLOCK_SIZE as u64);
        let expected_blocks = match u32::try_from(expected_blocks_u64) {
            Ok(v) => v,
            Err(_) => return Ok(SlotProbe::Corrupt),
        };
        if e.block_count != expected_blocks {
            return Ok(SlotProbe::Corrupt);
        }

        if e.byte_len == 0 {
            if e.start_block != 0 {
                return Ok(SlotProbe::Corrupt);
            }
        } else if bitmap
            .mark_range_checked(e.start_block, e.block_count, sb.total_blocks)
            .is_err()
        {
            return Ok(SlotProbe::Corrupt);
        }
    }

    Ok(SlotProbe::Valid(sb, idx))
}

/// Almacén ortogonal transaccional Cairn v1 sobre un dispositivo de bloques `D`.
pub struct CairnStore<D: BlockDevice> {
    device: D,
    superblock: CairnSuperblock,
    index: CairnIndexBlock,
    recovery_status: RecoveryStatus,
}

impl<D: BlockDevice> CairnStore<D> {
    /// Formatea un volumen Cairn v1 nuevo:
    /// 1. Limpia LBA 1 (Slot B en ceros) y escribe `CairnIndexBlock` vacío (`generation = 1`) en LBA 2.
    /// 2. Barrera 1 (`flush()`).
    /// 3. Escribe `Superblock A` (`slot = 0`, `generation = 1`) en LBA 0.
    /// 4. Barrera 2 (`flush()`).
    pub fn format(mut device: D, volume_id: u64) -> Result<Self, CairnError> {
        let total_blocks = device.block_count();
        if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&total_blocks) {
            return Err(CairnError::InvalidBlockCount);
        }

        let zero_block = [0u8; BLOCK_SIZE];
        let mut idx = CairnIndexBlock::empty(1, volume_id);
        let mut idx_buf = [0u8; BLOCK_SIZE];
        idx.encode_block(&mut idx_buf);

        // Paso 1: limpiar Slot B (LBA 1) y escribir índice vacío en LBA 2 antes de Barrera 1
        device.write_block(SLOT_B_LBA, &zero_block)?;
        device.write_block(FIRST_DATA_LBA, &idx_buf)?;
        // Barrera 1
        device.flush()?;

        // Paso 2: escribir Superblock A (LBA 0) con generation = 1 y flags = 0
        let mut sb = CairnSuperblock {
            magic: SUPERBLOCK_MAGIC,
            version: SUPERBLOCK_VERSION,
            slot: 0,
            generation: 1,
            total_blocks,
            root_block: FIRST_DATA_LBA,
            entry_count: 0,
            flags: 0,
            volume_id,
            root_crc32: idx.header.crc32,
            reserved: [0u8; 16],
            crc32: 0,
        };
        let mut sb_buf = [0u8; BLOCK_SIZE];
        sb.encode_block(&mut sb_buf);
        device.write_block(SLOT_A_LBA, &sb_buf)?;
        // Barrera 2
        device.flush()?;

        Ok(Self {
            device,
            superblock: sb,
            index: idx,
            recovery_status: RecoveryStatus::Clean,
        })
    }

    /// Monta un volumen Cairn existente evaluando ambos superbloques (A y B) y recuperando
    /// automáticamente el último estado consistente válido.
    pub fn mount(device: D) -> Result<Self, CairnError> {
        let dev_blocks = device.block_count();
        if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&dev_blocks) {
            return Err(CairnError::InvalidBlockCount);
        }

        let probe_a = validate_candidate(&device, SLOT_A_LBA, 0)?;
        let probe_b = validate_candidate(&device, SLOT_B_LBA, 1)?;

        let (sb, idx, recovery_status) = match (probe_a, probe_b) {
            (SlotProbe::Valid(sa, ia), SlotProbe::Valid(sb, ib)) => {
                if sa.volume_id != sb.volume_id {
                    return Err(CairnError::CorruptVolume);
                }
                if sa.generation > sb.generation {
                    (sa, ia, RecoveryStatus::Clean)
                } else if sb.generation > sa.generation {
                    (sb, ib, RecoveryStatus::Clean)
                } else {
                    return Err(CairnError::CorruptVolume);
                }
            }
            (SlotProbe::Valid(sa, ia), SlotProbe::Empty) => (sa, ia, RecoveryStatus::Clean),
            (SlotProbe::Empty, SlotProbe::Valid(sb, ib)) => (sb, ib, RecoveryStatus::Clean),
            (SlotProbe::Valid(sa, ia), SlotProbe::Corrupt) => {
                (sa, ia, RecoveryStatus::FallbackToOlderSlot)
            }
            (SlotProbe::Corrupt, SlotProbe::Valid(sb, ib)) => {
                (sb, ib, RecoveryStatus::FallbackToOlderSlot)
            }
            _ => return Err(CairnError::CorruptVolume),
        };

        Ok(Self {
            device,
            superblock: sb,
            index: idx,
            recovery_status,
        })
    }

    #[inline]
    pub fn superblock(&self) -> &CairnSuperblock {
        &self.superblock
    }

    #[inline]
    pub fn volume_id(&self) -> u64 {
        self.superblock.volume_id
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.superblock.generation
    }

    #[inline]
    pub fn active_generation(&self) -> u64 {
        self.superblock.generation
    }

    #[inline]
    pub fn active_slot(&self) -> u16 {
        self.superblock.slot
    }

    #[inline]
    pub fn block_count(&self) -> u32 {
        self.superblock.total_blocks
    }

    #[inline]
    pub fn entry_count(&self) -> usize {
        self.index.header.entry_count as usize
    }

    /// Devuelve exclusivamente el slice validado de entradas activas (`..entry_count`),
    /// jamás ranuras vacías ni entradas eliminadas.
    #[inline]
    pub fn entries(&self) -> &[CairnEntry] {
        let count = self.entry_count();
        &self.index.entries[..count]
    }

    #[inline]
    pub fn recovery_status(&self) -> RecoveryStatus {
        self.recovery_status
    }

    #[inline]
    pub fn device(&self) -> &D {
        &self.device
    }

    #[inline]
    pub fn into_device(self) -> D {
        self.device
    }

    /// Busca el metadato de un objeto por su `object_id` opaco.
    pub fn get_entry(&self, object_id: u64) -> Option<CairnEntry> {
        if object_id == 0 {
            return None;
        }
        let count = self.index.header.entry_count as usize;
        self.index.entries[..count]
            .iter()
            .copied()
            .find(|e| e.object_id == object_id)
    }

    /// Lee el contenido de `object_id` en `out_buf` validando estrictamente `data_crc32`.
    /// Política uniforme ante corrupción: limpia `out_buf` a ceros y devuelve `DataCorrupted`.
    pub fn read_object(&self, object_id: u64, out_buf: &mut [u8]) -> Result<usize, CairnError> {
        let entry = self.get_entry(object_id).ok_or(CairnError::NotFound)?;
        let len = usize::try_from(entry.byte_len).map_err(|_| CairnError::ObjectTooLarge)?;
        if out_buf.len() < len {
            return Err(CairnError::BufferTooSmall);
        }
        if len == 0 {
            if entry.data_crc32 != crc32_ieee(&[]) {
                out_buf.fill(0);
                return Err(CairnError::DataCorrupted);
            }
            return Ok(0);
        }

        let mut block_buf = [0u8; BLOCK_SIZE];
        let mut written = 0usize;
        for blk_idx in 0..entry.block_count {
            let lba = entry
                .start_block
                .checked_add(blk_idx)
                .ok_or(CairnError::CorruptVolume)?;
            self.device.read_block(lba, &mut block_buf)?;
            let to_copy = (len - written).min(BLOCK_SIZE);
            out_buf[written..written + to_copy].copy_from_slice(&block_buf[..to_copy]);
            written += to_copy;
        }

        let computed_crc = crc32_ieee(&out_buf[..len]);
        if computed_crc != entry.data_crc32 {
            out_buf.fill(0);
            return Err(CairnError::DataCorrupted);
        }

        Ok(len)
    }

    /// Inicia una transacción Copy-On-Write (shadow-paged).
    /// Bloquea en el bitmap `0`, `1`, `root_block` activo y todos los extents de la generación activa,
    /// y reserva anticipadamente 1 bloque libre para el futuro `CairnIndexBlock` shadow.
    pub fn begin_tx(&mut self) -> CairnTx<'_, D> {
        let mut bitmap = BlockBitmap::empty();
        bitmap.set_used(SLOT_A_LBA);
        bitmap.set_used(SLOT_B_LBA);
        bitmap.set_used(self.superblock.root_block);

        let count = self.index.header.entry_count as usize;
        for entry in &self.index.entries[..count] {
            if entry.block_count > 0 {
                for b in entry.start_block..entry.start_block + entry.block_count {
                    bitmap.set_used(b);
                }
            }
        }

        // Reservar desde el inicio 1 bloque libre para el CairnIndexBlock shadow de commit()
        let shadow_root_block = bitmap.alloc_contiguous(1, self.superblock.total_blocks);

        let staging_index = self.index;
        CairnTx {
            store: self,
            staging_index,
            allocated: bitmap,
            shadow_root_block,
        }
    }

    /// Verifica en streaming de 4 KiB (cero `alloc`, `#![no_std]`) el `data_crc32` de una entrada.
    fn verify_entry_data_crc(&self, entry: &CairnEntry) -> Result<(), CairnError> {
        if entry.byte_len == 0 {
            if entry.data_crc32 != crc32_ieee(&[]) {
                return Err(CairnError::DataCorrupted);
            }
            return Ok(());
        }

        let mut block_buf = [0u8; BLOCK_SIZE];
        let mut remaining = entry.byte_len;
        let mut state = CRC32_IEEE_INIT;

        for blk_idx in 0..entry.block_count {
            let lba = entry
                .start_block
                .checked_add(blk_idx)
                .ok_or(CairnError::CorruptVolume)?;
            self.device.read_block(lba, &mut block_buf)?;
            let take = remaining.min(BLOCK_SIZE as u64) as usize;
            state = crc32_ieee_update(state, &block_buf[..take]);
            remaining -= take as u64;
        }

        if remaining != 0 || crc32_ieee_finalize(state) != entry.data_crc32 {
            return Err(CairnError::DataCorrupted);
        }
        Ok(())
    }

    /// Rollback COW monótono (`G -> G+1`) al slot A/B inactivo (1 paso hacia atrás).
    ///
    /// * Valida por completo el slot inactivo (`G_prev < G`, mismo `volume_id`/`total_blocks`,
    ///   superbloque + índice + `data_crc32` de todos sus objetos en streaming de 4 KiB).
    /// * Protege los bloques vivos tanto de `G` como de `G_prev` al reservar el bloque índice shadow.
    /// * Aplica doble barrera de `flush()`: índice shadow (`G+1`) -> flush -> superbloque alterno -> flush.
    /// * Nota: Cairn A/B conserva una única generación previa; repetir `rollback_to_previous_slot()`
    ///   oscila de forma determinista entre ambos estados incrementando `generation` (`G -> G+1 -> G+2`).
    pub fn rollback_to_previous_slot(&mut self) -> Result<u64, CairnError> {
        let prev_slot: u16 = if self.superblock.slot == 0 { 1 } else { 0 };
        let prev_slot_lba: u32 = prev_slot as u32;

        let (prev_sb, prev_idx) = match validate_candidate(&self.device, prev_slot_lba, prev_slot)? {
            SlotProbe::Valid(sb, idx) => (sb, idx),
            SlotProbe::Empty | SlotProbe::Corrupt => return Err(CairnError::RollbackUnavailable),
        };

        if prev_sb.volume_id != self.superblock.volume_id
            || prev_sb.total_blocks != self.superblock.total_blocks
            || prev_sb.generation >= self.superblock.generation
        {
            return Err(CairnError::RollbackUnavailable);
        }

        let prev_count = prev_idx.header.entry_count as usize;
        for entry in &prev_idx.entries[..prev_count] {
            if self.verify_entry_data_crc(entry).is_err() {
                return Err(CairnError::RollbackUnavailable);
            }
        }

        // Proteger 0, 1, generación activa G y generación objetivo G_prev
        let mut bitmap = BlockBitmap::empty();
        bitmap.set_used(SLOT_A_LBA);
        bitmap.set_used(SLOT_B_LBA);
        bitmap.set_used(self.superblock.root_block);
        let active_count = self.index.header.entry_count as usize;
        for entry in &self.index.entries[..active_count] {
            for b in entry.start_block..entry.start_block + entry.block_count {
                bitmap.set_used(b);
            }
        }
        bitmap.set_used(prev_sb.root_block);
        for entry in &prev_idx.entries[..prev_count] {
            for b in entry.start_block..entry.start_block + entry.block_count {
                bitmap.set_used(b);
            }
        }

        let shadow_root_block = bitmap
            .alloc_contiguous(1, self.superblock.total_blocks)
            .ok_or(CairnError::NoSpace)?;

        let new_gen = self
            .superblock
            .generation
            .checked_add(1)
            .ok_or(CairnError::GenerationOverflow)?;

        // 1. Escribir copia del CairnIndexBlock de G_prev con generation = G + 1
        let mut new_idx = prev_idx;
        new_idx.header.generation = new_gen;
        new_idx.header.volume_id = self.superblock.volume_id;
        new_idx.header.reserved = [0u8; 36];
        let mut idx_buf = [0u8; BLOCK_SIZE];
        new_idx.encode_block(&mut idx_buf);
        self.device.write_block(shadow_root_block, &idx_buf)?;

        // 2. Barrera 1
        self.device.flush()?;

        // 3. Escribir superbloque G + 1 en el slot alterno (G permanece intacto en el otro slot)
        let mut new_sb = CairnSuperblock {
            magic: SUPERBLOCK_MAGIC,
            version: SUPERBLOCK_VERSION,
            slot: prev_slot,
            generation: new_gen,
            total_blocks: self.superblock.total_blocks,
            root_block: shadow_root_block,
            entry_count: new_idx.header.entry_count as u32,
            flags: 0,
            volume_id: self.superblock.volume_id,
            root_crc32: new_idx.header.crc32,
            reserved: [0u8; 16],
            crc32: 0,
        };
        let mut sb_buf = [0u8; BLOCK_SIZE];
        new_sb.encode_block(&mut sb_buf);
        self.device.write_block(prev_slot_lba, &sb_buf)?;

        // 4. Barrera 2
        self.device.flush()?;

        self.superblock = new_sb;
        self.index = new_idx;
        self.recovery_status = RecoveryStatus::Clean;

        Ok(new_gen)
    }
}

/// Transacción Copy-On-Write abierta sobre `CairnStore`.
/// Si se descarta sin llamar a `commit()` (o mediante `abort()`), la generación activa permanece intacta.
pub struct CairnTx<'a, D: BlockDevice> {
    store: &'a mut CairnStore<D>,
    staging_index: CairnIndexBlock,
    allocated: BlockBitmap,
    shadow_root_block: Option<u32>,
}

impl<'a, D: BlockDevice> CairnTx<'a, D> {
    /// Inserta o reemplaza un objeto opaco escribiendo únicamente en bloques shadow libres.
    pub fn put(&mut self, object_id: u64, data: &[u8]) -> Result<(), CairnError> {
        if object_id == 0 {
            return Err(CairnError::InvalidObjectId);
        }
        if self.shadow_root_block.is_none() {
            return Err(CairnError::NoSpace);
        }

        let count = self.staging_index.header.entry_count as usize;
        let existing_idx = self.staging_index.entries[..count]
            .iter()
            .position(|e| e.object_id == object_id);

        if existing_idx.is_none() && count >= MAX_ENTRIES {
            return Err(CairnError::IndexFull);
        }

        let byte_len = data.len() as u64;
        let block_count_u64 = byte_len.div_ceil(BLOCK_SIZE as u64);
        let block_count = u32::try_from(block_count_u64).map_err(|_| CairnError::ObjectTooLarge)?;
        if block_count > self.store.superblock.total_blocks {
            return Err(CairnError::NoSpace);
        }

        // Buscar run contiguo libre en BlockBitmap ANTES de escribir ningún bloque al disco
        let start_block = if block_count == 0 {
            0
        } else {
            self.allocated
                .alloc_contiguous(block_count, self.store.superblock.total_blocks)
                .ok_or(CairnError::NoSpace)?
        };

        // Escribir datos únicamente en los bloques shadow recién asignados
        let mut block_buf = [0u8; BLOCK_SIZE];
        for blk_idx in 0..block_count {
            let offset = (blk_idx as usize) * BLOCK_SIZE;
            let end = (offset + BLOCK_SIZE).min(data.len());
            block_buf.fill(0);
            block_buf[..(end - offset)].copy_from_slice(&data[offset..end]);
            let lba = start_block + blk_idx;
            self.store.device.write_block(lba, &block_buf)?;
        }

        let new_entry = CairnEntry {
            object_id,
            start_block,
            block_count,
            byte_len,
            data_crc32: crc32_ieee(data),
            flags: 0,
        };

        if let Some(idx) = existing_idx {
            self.staging_index.entries[idx] = new_entry;
        } else {
            self.staging_index.entries[count] = new_entry;
            self.staging_index.header.entry_count = (count + 1) as u16;
        }

        Ok(())
    }

    /// Elimina `object_id` del índice shadow sin liberar bloques de la generación activa en disco.
    pub fn delete(&mut self, object_id: u64) -> Result<(), CairnError> {
        if object_id == 0 {
            return Err(CairnError::InvalidObjectId);
        }
        let count = self.staging_index.header.entry_count as usize;
        let pos = self.staging_index.entries[..count]
            .iter()
            .position(|e| e.object_id == object_id)
            .ok_or(CairnError::NotFound)?;

        for i in pos..(count - 1) {
            self.staging_index.entries[i] = self.staging_index.entries[i + 1];
        }
        self.staging_index.entries[count - 1] = CairnEntry::zeroed();
        self.staging_index.header.entry_count = (count - 1) as u16;
        Ok(())
    }

    /// Confirma atómicamente la transacción con doble barrera de `flush()`:
    /// 1. Escribe `CairnIndexBlock` en el bloque shadow previamente reservado.
    /// 2. Barrera 1 (`flush()`).
    /// 3. Escribe el superbloque alterno (`A ↔ B`, `generation + 1`, `flags = 0`).
    /// 4. Barrera 2 (`flush()`).
    pub fn commit(mut self) -> Result<u64, CairnError> {
        let new_root_block = self.shadow_root_block.ok_or(CairnError::NoSpace)?;
        let new_gen = self
            .store
            .superblock
            .generation
            .checked_add(1)
            .ok_or(CairnError::GenerationOverflow)?;
        let new_slot: u16 = if self.store.superblock.slot == 0 { 1 } else { 0 };

        // 1. Escribir bloque índice shadow
        self.staging_index.header.generation = new_gen;
        self.staging_index.header.volume_id = self.store.superblock.volume_id;
        self.staging_index.header.reserved = [0u8; 36];
        let mut idx_buf = [0u8; BLOCK_SIZE];
        self.staging_index.encode_block(&mut idx_buf);
        self.store.device.write_block(new_root_block, &idx_buf)?;

        // 2. Barrera 1: datos + índice shadow durables antes de tocar el superbloque
        self.store.device.flush()?;

        // 3. Escribir superbloque alterno (A <-> B) con flags = 0 explícito
        let mut new_sb = CairnSuperblock {
            magic: SUPERBLOCK_MAGIC,
            version: SUPERBLOCK_VERSION,
            slot: new_slot,
            generation: new_gen,
            total_blocks: self.store.superblock.total_blocks,
            root_block: new_root_block,
            entry_count: self.staging_index.header.entry_count as u32,
            flags: 0,
            volume_id: self.store.superblock.volume_id,
            root_crc32: self.staging_index.header.crc32,
            reserved: [0u8; 16],
            crc32: 0,
        };
        let mut sb_buf = [0u8; BLOCK_SIZE];
        new_sb.encode_block(&mut sb_buf);
        self.store.device.write_block(new_slot as u32, &sb_buf)?;

        // 4. Barrera 2: cambio de generación durable
        self.store.device.flush()?;

        // Actualizar estado en memoria solo tras completar ambas barreras
        self.store.superblock = new_sb;
        self.store.index = self.staging_index;
        self.store.recovery_status = RecoveryStatus::Clean;

        Ok(new_gen)
    }

    /// Aborta explícitamente la transacción sin tocar el superbloque activo.
    pub fn abort(self) {}
}
