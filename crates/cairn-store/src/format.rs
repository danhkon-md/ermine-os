//! Formato binario en disco de Cairn v1 (`BLOCK_SIZE = 4096`, little-endian, cero padding implícito).

use core::mem::{offset_of, size_of};
use nest_core::{crc32_ieee, crc32_ieee_chunks};

pub const BLOCK_SIZE: usize = 4096;
pub const MIN_BLOCKS: u32 = 8;
pub const MAX_BLOCKS: u32 = 4096;
pub const MAX_ENTRIES: usize = 126;

pub const SUPERBLOCK_MAGIC: [u8; 4] = *b"CRN1";
pub const INDEX_MAGIC: [u8; 4] = *b"CIDX";
pub const SUPERBLOCK_VERSION: u16 = 1;
pub const INDEX_VERSION: u16 = 1;

pub const SUPERBLOCK_SIZE: usize = 64;
pub const INDEX_HEADER_SIZE: usize = 64;
pub const ENTRY_SIZE: usize = 32;

pub const SLOT_A_LBA: u32 = 0;
pub const SLOT_B_LBA: u32 = 1;
pub const FIRST_DATA_LBA: u32 = 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CairnError {
    IoError,
    InvalidBlockCount,
    CorruptVolume,
    NotFound,
    InvalidObjectId,
    IndexFull,
    NoSpace,
    BufferTooSmall,
    DataCorrupted,
    ObjectTooLarge,
    GenerationOverflow,
    RollbackUnavailable,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryStatus {
    /// Volumen montado limpiamente (ambos slots válidos del mismo volumen con generaciones distintas,
    /// o el otro slot vacío en ceros tras `format`).
    Clean,
    /// El slot alterno estaba corrupto o desgarrado; se recuperó automáticamente el slot válido anterior.
    FallbackToOlderSlot,
}

/// Superbloque Cairn v1 (64 bytes exactos al inicio de LBA 0 [Slot A] o LBA 1 [Slot B]).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CairnSuperblock {
    pub magic: [u8; 4],     // 0x00
    pub version: u16,       // 0x04
    pub slot: u16,          // 0x06 (0 = A, 1 = B)
    pub generation: u64,    // 0x08 (>= 1)
    pub total_blocks: u32,  // 0x10 (>= 8 && <= MAX_BLOCKS)
    pub root_block: u32,    // 0x14 (>= 2 && < total_blocks)
    pub entry_count: u32,   // 0x18 (<= 126)
    pub flags: u32,         // 0x1C (v1 exige 0)
    pub volume_id: u64,     // 0x20
    pub root_crc32: u32,    // 0x28
    pub reserved: [u8; 16], // 0x2C (obligatoriamente ceros)
    pub crc32: u32,         // 0x3C (CRC32 sobre 0x00..0x3C)
}

/// Descriptor de objeto opaco en Cairn (32 bytes exactos, cero rutas POSIX).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CairnEntry {
    pub object_id: u64,   // 0x00 (!= 0)
    pub start_block: u32, // 0x08 (>= 2 si block_count > 0; 0 si byte_len == 0)
    pub block_count: u32, // 0x0C (byte_len.div_ceil(4096))
    pub byte_len: u64,    // 0x10 (<= block_count * 4096)
    pub data_crc32: u32,  // 0x18 (CRC32 sobre los byte_len bytes reales)
    pub flags: u32,       // 0x1C (v1 exige 0)
}

impl CairnEntry {
    pub const fn zeroed() -> Self {
        Self {
            object_id: 0,
            start_block: 0,
            block_count: 0,
            byte_len: 0,
            data_crc32: 0,
            flags: 0,
        }
    }
}

/// Cabecera del bloque índice Cairn (64 bytes exactos).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CairnIndexHeader {
    pub magic: [u8; 4],     // 0x00 ("CIDX")
    pub version: u16,       // 0x04 (1)
    pub entry_count: u16,   // 0x06 (<= 126)
    pub generation: u64,    // 0x08
    pub volume_id: u64,     // 0x10
    pub reserved: [u8; 36], // 0x18 (obligatoriamente ceros)
    pub crc32: u32,         // 0x3C (CRC32 sobre header[0x00..0x3C] || entries[4032])
}

/// Bloque índice completo de 4 KiB: cabecera (64 B) + 126 entradas (4032 B) = 4096 B.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CairnIndexBlock {
    pub header: CairnIndexHeader,
    pub entries: [CairnEntry; MAX_ENTRIES],
}

// Verificación estática en tiempo de compilación de todos los tamaños y offsets exactos
const _: () = {
    assert!(size_of::<CairnSuperblock>() == SUPERBLOCK_SIZE);
    assert!(offset_of!(CairnSuperblock, magic) == 0x00);
    assert!(offset_of!(CairnSuperblock, version) == 0x04);
    assert!(offset_of!(CairnSuperblock, slot) == 0x06);
    assert!(offset_of!(CairnSuperblock, generation) == 0x08);
    assert!(offset_of!(CairnSuperblock, total_blocks) == 0x10);
    assert!(offset_of!(CairnSuperblock, root_block) == 0x14);
    assert!(offset_of!(CairnSuperblock, entry_count) == 0x18);
    assert!(offset_of!(CairnSuperblock, flags) == 0x1C);
    assert!(offset_of!(CairnSuperblock, volume_id) == 0x20);
    assert!(offset_of!(CairnSuperblock, root_crc32) == 0x28);
    assert!(offset_of!(CairnSuperblock, reserved) == 0x2C);
    assert!(offset_of!(CairnSuperblock, crc32) == 0x3C);

    assert!(size_of::<CairnEntry>() == ENTRY_SIZE);
    assert!(offset_of!(CairnEntry, object_id) == 0x00);
    assert!(offset_of!(CairnEntry, start_block) == 0x08);
    assert!(offset_of!(CairnEntry, block_count) == 0x0C);
    assert!(offset_of!(CairnEntry, byte_len) == 0x10);
    assert!(offset_of!(CairnEntry, data_crc32) == 0x18);
    assert!(offset_of!(CairnEntry, flags) == 0x1C);

    assert!(size_of::<CairnIndexHeader>() == INDEX_HEADER_SIZE);
    assert!(offset_of!(CairnIndexHeader, magic) == 0x00);
    assert!(offset_of!(CairnIndexHeader, version) == 0x04);
    assert!(offset_of!(CairnIndexHeader, entry_count) == 0x06);
    assert!(offset_of!(CairnIndexHeader, generation) == 0x08);
    assert!(offset_of!(CairnIndexHeader, volume_id) == 0x10);
    assert!(offset_of!(CairnIndexHeader, reserved) == 0x18);
    assert!(offset_of!(CairnIndexHeader, crc32) == 0x3C);

    assert!(size_of::<CairnIndexBlock>() == BLOCK_SIZE);
    assert!(offset_of!(CairnIndexBlock, header) == 0x00);
    assert!(offset_of!(CairnIndexBlock, entries) == 0x40);
};

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
pub fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}

impl CairnSuperblock {
    /// Serializa el superbloque en los primeros 64 bytes de un bloque de 4 KiB (resto en ceros)
    /// calculando y escribiendo `crc32` en `0x3C`.
    pub fn encode_block(&mut self, out: &mut [u8; BLOCK_SIZE]) {
        out.fill(0);
        out[0x00..0x04].copy_from_slice(&self.magic);
        out[0x04..0x06].copy_from_slice(&self.version.to_le_bytes());
        out[0x06..0x08].copy_from_slice(&self.slot.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&self.generation.to_le_bytes());
        out[0x10..0x14].copy_from_slice(&self.total_blocks.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&self.root_block.to_le_bytes());
        out[0x18..0x1C].copy_from_slice(&self.entry_count.to_le_bytes());
        out[0x1C..0x20].copy_from_slice(&self.flags.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&self.volume_id.to_le_bytes());
        out[0x28..0x2C].copy_from_slice(&self.root_crc32.to_le_bytes());
        out[0x2C..0x3C].copy_from_slice(&self.reserved);

        let crc = crc32_ieee(&out[0x00..0x3C]);
        self.crc32 = crc;
        out[0x3C..0x40].copy_from_slice(&crc.to_le_bytes());
    }

    /// Decodifica y valida estrictamente un bloque de superbloque para el `expected_slot` (`0` o `1`).
    pub fn decode_block(block: &[u8; BLOCK_SIZE], expected_slot: u16) -> Result<Self, CairnError> {
        if block[0x00..0x04] != SUPERBLOCK_MAGIC {
            return Err(CairnError::CorruptVolume);
        }
        let version = read_u16_le(block, 0x04);
        let slot = read_u16_le(block, 0x06);
        let generation = read_u64_le(block, 0x08);
        let total_blocks = read_u32_le(block, 0x10);
        let root_block = read_u32_le(block, 0x14);
        let entry_count = read_u32_le(block, 0x18);
        let flags = read_u32_le(block, 0x1C);
        let volume_id = read_u64_le(block, 0x20);
        let root_crc32 = read_u32_le(block, 0x28);

        let mut reserved = [0u8; 16];
        reserved.copy_from_slice(&block[0x2C..0x3C]);
        let stored_crc = read_u32_le(block, 0x3C);

        if version != SUPERBLOCK_VERSION
            || slot != expected_slot
            || generation == 0
            || !(MIN_BLOCKS..=MAX_BLOCKS).contains(&total_blocks)
            || root_block < FIRST_DATA_LBA
            || root_block >= total_blocks
            || entry_count as usize > MAX_ENTRIES
            || flags != 0
            || !is_all_zero(&reserved)
            || !is_all_zero(&block[SUPERBLOCK_SIZE..])
        {
            return Err(CairnError::CorruptVolume);
        }

        let computed_crc = crc32_ieee(&block[0x00..0x3C]);
        if computed_crc != stored_crc {
            return Err(CairnError::CorruptVolume);
        }

        Ok(Self {
            magic: SUPERBLOCK_MAGIC,
            version,
            slot,
            generation,
            total_blocks,
            root_block,
            entry_count,
            flags,
            volume_id,
            root_crc32,
            reserved,
            crc32: stored_crc,
        })
    }
}

impl CairnIndexBlock {
    pub const fn empty(generation: u64, volume_id: u64) -> Self {
        Self {
            header: CairnIndexHeader {
                magic: INDEX_MAGIC,
                version: INDEX_VERSION,
                entry_count: 0,
                generation,
                volume_id,
                reserved: [0u8; 36],
                crc32: 0,
            },
            entries: [CairnEntry::zeroed(); MAX_ENTRIES],
        }
    }

    /// Serializa el bloque índice completo (4096 B) y calcula `header.crc32` sobre
    /// `header[0x00..0x3C] || entries[0..4032]`.
    pub fn encode_block(&mut self, out: &mut [u8; BLOCK_SIZE]) {
        out.fill(0);
        out[0x00..0x04].copy_from_slice(&self.header.magic);
        out[0x04..0x06].copy_from_slice(&self.header.version.to_le_bytes());
        out[0x06..0x08].copy_from_slice(&self.header.entry_count.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&self.header.generation.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&self.header.volume_id.to_le_bytes());
        out[0x18..0x3C].copy_from_slice(&self.header.reserved);

        for (i, entry) in self.entries.iter().enumerate() {
            let base = INDEX_HEADER_SIZE + i * ENTRY_SIZE;
            out[base + 0x00..base + 0x08].copy_from_slice(&entry.object_id.to_le_bytes());
            out[base + 0x08..base + 0x0C].copy_from_slice(&entry.start_block.to_le_bytes());
            out[base + 0x0C..base + 0x10].copy_from_slice(&entry.block_count.to_le_bytes());
            out[base + 0x10..base + 0x18].copy_from_slice(&entry.byte_len.to_le_bytes());
            out[base + 0x18..base + 0x1C].copy_from_slice(&entry.data_crc32.to_le_bytes());
            out[base + 0x1C..base + 0x20].copy_from_slice(&entry.flags.to_le_bytes());
        }

        let crc = crc32_ieee_chunks(&[&out[0x00..0x3C], &out[INDEX_HEADER_SIZE..BLOCK_SIZE]]);
        self.header.crc32 = crc;
        out[0x3C..0x40].copy_from_slice(&crc.to_le_bytes());
    }

    /// Decodifica y valida estrictamente un `CairnIndexBlock` de 4096 bytes.
    pub fn decode_block(block: &[u8; BLOCK_SIZE]) -> Result<Self, CairnError> {
        if block[0x00..0x04] != INDEX_MAGIC {
            return Err(CairnError::CorruptVolume);
        }

        let version = read_u16_le(block, 0x04);
        let entry_count = read_u16_le(block, 0x06);
        let generation = read_u64_le(block, 0x08);
        let volume_id = read_u64_le(block, 0x10);

        let mut reserved = [0u8; 36];
        reserved.copy_from_slice(&block[0x18..0x3C]);
        let stored_crc = read_u32_le(block, 0x3C);

        if version != INDEX_VERSION
            || entry_count as usize > MAX_ENTRIES
            || generation == 0
            || !is_all_zero(&reserved)
        {
            return Err(CairnError::CorruptVolume);
        }

        let computed_crc =
            crc32_ieee_chunks(&[&block[0x00..0x3C], &block[INDEX_HEADER_SIZE..BLOCK_SIZE]]);
        if computed_crc != stored_crc {
            return Err(CairnError::CorruptVolume);
        }

        let mut entries = [CairnEntry::zeroed(); MAX_ENTRIES];
        for (i, slot) in entries.iter_mut().enumerate() {
            let base = INDEX_HEADER_SIZE + i * ENTRY_SIZE;
            *slot = CairnEntry {
                object_id: read_u64_le(block, base + 0x00),
                start_block: read_u32_le(block, base + 0x08),
                block_count: read_u32_le(block, base + 0x0C),
                byte_len: read_u64_le(block, base + 0x10),
                data_crc32: read_u32_le(block, base + 0x18),
                flags: read_u32_le(block, base + 0x1C),
            };
        }

        // Exigir flags == 0 en todas las entradas activas (v1)
        for entry in &entries[..entry_count as usize] {
            if entry.flags != 0 {
                return Err(CairnError::CorruptVolume);
            }
        }

        // Validar que todas las entradas no usadas `entry_count..126` estén estrictamente en ceros
        for entry in &entries[entry_count as usize..] {
            if *entry != CairnEntry::zeroed() {
                return Err(CairnError::CorruptVolume);
            }
        }

        Ok(Self {
            header: CairnIndexHeader {
                magic: INDEX_MAGIC,
                version,
                entry_count,
                generation,
                volume_id,
                reserved,
                crc32: stored_crc,
            },
            entries,
        })
    }
}
