//! Backend real de disco (`FileBlockDevice`) para `cairn-store` en Modo Simbiótico Linux.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;

use cairn_store::{BlockDevice, CairnError, BLOCK_SIZE, MAX_BLOCKS, MIN_BLOCKS};

/// Dispositivo de bloques de 4 KiB respaldado por un archivo real en disco con `sync_all()`.
pub struct FileBlockDevice {
    file: File,
    block_count: u32,
}

impl FileBlockDevice {
    /// Crea (o trunca) un archivo de volumen de `block_count` bloques de 4 KiB (`8..=MAX_BLOCKS`).
    pub fn create(path: &Path, block_count: u32) -> Result<Self, CairnError> {
        if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&block_count) {
            return Err(CairnError::InvalidBlockCount);
        }
        let byte_len = (block_count as u64)
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or(CairnError::InvalidBlockCount)?;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|_| CairnError::IoError)?;

        file.set_len(byte_len).map_err(|_| CairnError::IoError)?;
        file.sync_all().map_err(|_| CairnError::IoError)?;

        Ok(Self { file, block_count })
    }

    /// Abre un archivo de volumen existente validando tamaño múltiplo exacto de 4096 y en `8..=MAX_BLOCKS`.
    pub fn open(path: &Path) -> Result<Self, CairnError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| CairnError::IoError)?;

        let meta = file.metadata().map_err(|_| CairnError::IoError)?;
        let len = meta.len();
        if len == 0 || (len % (BLOCK_SIZE as u64)) != 0 {
            return Err(CairnError::InvalidBlockCount);
        }

        let blocks_u64 = len / (BLOCK_SIZE as u64);
        let block_count = u32::try_from(blocks_u64).map_err(|_| CairnError::InvalidBlockCount)?;
        if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&block_count) {
            return Err(CairnError::InvalidBlockCount);
        }

        Ok(Self { file, block_count })
    }

    #[inline]
    fn lba_to_offset(&self, lba: u32) -> Result<u64, CairnError> {
        if lba >= self.block_count {
            return Err(CairnError::IoError);
        }
        (lba as u64)
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or(CairnError::IoError)
    }
}

impl BlockDevice for FileBlockDevice {
    fn block_count(&self) -> u32 {
        self.block_count
    }

    fn read_block(&self, lba: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), CairnError> {
        let off = self.lba_to_offset(lba)?;
        self.file
            .read_exact_at(buf, off)
            .map_err(|_| CairnError::IoError)
    }

    fn write_block(&mut self, lba: u32, buf: &[u8; BLOCK_SIZE]) -> Result<(), CairnError> {
        let off = self.lba_to_offset(lba)?;
        let expected_len = (self.block_count as u64)
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or(CairnError::IoError)?;
        let current_len = self
            .file
            .metadata()
            .map_err(|_| CairnError::IoError)?
            .len();
        if current_len != expected_len {
            return Err(CairnError::IoError);
        }
        self.file
            .write_all_at(buf, off)
            .map_err(|_| CairnError::IoError)
    }

    fn flush(&mut self) -> Result<(), CairnError> {
        self.file.sync_all().map_err(|_| CairnError::IoError)
    }
}
