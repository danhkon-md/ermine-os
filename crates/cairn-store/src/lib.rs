//! Cairn (`cairn-store`) — Almacén ortogonal transaccional `#![no_std]` para Ermine / NEST.
//!
//! * Shadow paging (Copy-On-Write estricto) sin rutas POSIX, sin `alloc` y sin `unsafe`.
//! * Doble superbloque A/B (LBA 0 / LBA 1) con doble barrera de `flush()` y verificación CRC-32 IEEE.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod format;
pub mod store;

#[cfg(test)]
mod tests;

pub use format::{
    CairnEntry, CairnError, CairnIndexBlock, CairnIndexHeader, CairnSuperblock, RecoveryStatus,
    BLOCK_SIZE, INDEX_MAGIC, MAX_BLOCKS, MAX_ENTRIES, MIN_BLOCKS, SUPERBLOCK_MAGIC,
    SUPERBLOCK_VERSION,
};
pub use store::{BlockDevice, CairnStore, CairnTx};
