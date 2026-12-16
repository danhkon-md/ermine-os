//! Suite de pruebas unitarias, invariantes COW y simulación exhaustiva de apagones (power-loss testing).

use crate::format::{
    CairnEntry, CairnIndexBlock, CairnSuperblock, ENTRY_SIZE, INDEX_HEADER_SIZE,
};
use crate::{
    BlockDevice, CairnError, CairnStore, RecoveryStatus, BLOCK_SIZE, MAX_ENTRIES,
};
use nest_core::{crc32_ieee, crc32_ieee_chunks};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DeviceOp {
    Write(u32),
    Flush,
}

#[derive(Clone)]
struct FaultInjectingMemDevice {
    blocks: Vec<[u8; BLOCK_SIZE]>,
    ops: Vec<DeviceOp>,
    writes_done: usize,
    fail_after_writes: Option<usize>,
    /// `(write_index_0_based, bytes_to_write_before_power_cut)` para simular escritura desgarrada.
    torn_write: Option<(usize, usize)>,
    powered_off: bool,
}

impl FaultInjectingMemDevice {
    fn new(block_count: u32) -> Self {
        Self {
            blocks: vec![[0u8; BLOCK_SIZE]; block_count as usize],
            ops: Vec::new(),
            writes_done: 0,
            fail_after_writes: None,
            torn_write: None,
            powered_off: false,
        }
    }

    fn reset_power_and_faults(&mut self) {
        self.writes_done = 0;
        self.fail_after_writes = None;
        self.torn_write = None;
        self.powered_off = false;
        self.ops.clear();
    }

    fn cut_power_after_writes(&mut self, max_writes: usize) {
        self.writes_done = 0;
        self.fail_after_writes = Some(max_writes);
        self.torn_write = None;
        self.powered_off = false;
        self.ops.clear();
    }

    fn inject_torn_write(&mut self, write_index: usize, partial_bytes: usize) {
        self.writes_done = 0;
        self.fail_after_writes = None;
        self.torn_write = Some((write_index, partial_bytes));
        self.powered_off = false;
        self.ops.clear();
    }
}

impl BlockDevice for FaultInjectingMemDevice {
    fn block_count(&self) -> u32 {
        self.blocks.len() as u32
    }

    fn read_block(&self, lba: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), CairnError> {
        let idx = lba as usize;
        if idx >= self.blocks.len() {
            return Err(CairnError::IoError);
        }
        buf.copy_from_slice(&self.blocks[idx]);
        Ok(())
    }

    fn write_block(&mut self, lba: u32, buf: &[u8; BLOCK_SIZE]) -> Result<(), CairnError> {
        if self.powered_off {
            return Err(CairnError::IoError);
        }
        let idx = lba as usize;
        if idx >= self.blocks.len() {
            return Err(CairnError::IoError);
        }

        if let Some((target_idx, partial_bytes)) = self.torn_write {
            if self.writes_done == target_idx {
                let n = partial_bytes.min(BLOCK_SIZE);
                self.blocks[idx][..n].copy_from_slice(&buf[..n]);
                self.ops.push(DeviceOp::Write(lba));
                self.writes_done += 1;
                self.powered_off = true;
                return Err(CairnError::IoError);
            }
        }

        if let Some(limit) = self.fail_after_writes {
            if self.writes_done >= limit {
                self.powered_off = true;
                return Err(CairnError::IoError);
            }
        }

        self.blocks[idx].copy_from_slice(buf);
        self.ops.push(DeviceOp::Write(lba));
        self.writes_done += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), CairnError> {
        if self.powered_off {
            return Err(CairnError::IoError);
        }
        self.ops.push(DeviceOp::Flush);
        Ok(())
    }
}

fn make_pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
        .collect()
}

/// Recalcula el CRC32 del bloque índice (`root_block`) y actualiza `root_crc32` + `crc32`
/// del superbloque activo (`slot_lba`), limpiando el slot alterno para aislar la regla probada.
fn resign_index_and_superblock(dev: &mut FaultInjectingMemDevice, slot_lba: usize, root_lba: usize) {
    let idx_crc = crc32_ieee_chunks(&[
        &dev.blocks[root_lba][0x00..0x3C],
        &dev.blocks[root_lba][INDEX_HEADER_SIZE..BLOCK_SIZE],
    ]);
    dev.blocks[root_lba][0x3C..0x40].copy_from_slice(&idx_crc.to_le_bytes());

    dev.blocks[slot_lba][0x28..0x2C].copy_from_slice(&idx_crc.to_le_bytes());
    let sb_crc = crc32_ieee(&dev.blocks[slot_lba][0x00..0x3C]);
    dev.blocks[slot_lba][0x3C..0x40].copy_from_slice(&sb_crc.to_le_bytes());

    let other_slot = if slot_lba == 0 { 1 } else { 0 };
    dev.blocks[other_slot].fill(0);
}

fn write_signed_index_and_sb(
    dev: &mut FaultInjectingMemDevice,
    slot: u16,
    mut sb: CairnSuperblock,
    mut idx: CairnIndexBlock,
) {
    let mut idx_buf = [0u8; BLOCK_SIZE];
    idx.encode_block(&mut idx_buf);
    dev.blocks[sb.root_block as usize].copy_from_slice(&idx_buf);

    sb.slot = slot;
    sb.entry_count = idx.header.entry_count as u32;
    sb.root_crc32 = idx.header.crc32;
    let mut sb_buf = [0u8; BLOCK_SIZE];
    sb.encode_block(&mut sb_buf);
    dev.blocks[slot as usize].copy_from_slice(&sb_buf);
}

#[test]
fn format_enforces_barrier_order_and_wipes_recycled_slot_b_first() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0xCAFE_BABE_0001).expect("format inicial");

    assert_eq!(
        store.device().ops,
        vec![
            DeviceOp::Write(1),
            DeviceOp::Write(2),
            DeviceOp::Flush,
            DeviceOp::Write(0),
            DeviceOp::Flush,
        ]
    );
    assert_eq!(store.generation(), 1);
    assert_eq!(store.active_slot(), 0);
    assert_eq!(store.recovery_status(), RecoveryStatus::Clean);

    for g in 2..=4u64 {
        let mut tx = store.begin_tx();
        tx.put(10, &[g as u8; 128]).unwrap();
        assert_eq!(tx.commit().unwrap(), g);
    }
    assert_eq!(store.active_slot(), 1);

    let mut recycled = store.into_device();
    recycled.cut_power_after_writes(2);
    let err = CairnStore::format(recycled, 0xDEAD_F00D).err();
    assert_eq!(err, Some(CairnError::IoError));

    let mut recycled_ok = FaultInjectingMemDevice::new(32);
    recycled_ok.blocks[1].fill(0xAA);
    let fresh = CairnStore::format(recycled_ok, 0x1234).unwrap();
    assert!(fresh.device().blocks[1].iter().all(|&b| b == 0));
    assert_eq!(fresh.generation(), 1);
    assert_eq!(fresh.active_slot(), 0);
}

#[test]
fn commit_strictly_orders_data_index_barrier1_superblock_barrier2() {
    let dev = FaultInjectingMemDevice::new(32);
    let store = CairnStore::format(dev, 0x7777).unwrap();

    let mut dev = store.into_device();
    dev.reset_power_and_faults();
    let mut store = CairnStore::mount(dev).unwrap();

    let payload = make_pattern(0x11, 5000); // 2 bloques de datos
    let mut tx = store.begin_tx();
    tx.put(42, &payload).unwrap();
    let new_gen = tx.commit().unwrap();
    assert_eq!(new_gen, 2);

    let ops = &store.device().ops;
    assert_eq!(ops.len(), 6);
    assert!(matches!(ops[0], DeviceOp::Write(lba) if lba >= 2));
    assert!(matches!(ops[1], DeviceOp::Write(lba) if lba >= 2));
    assert!(matches!(ops[2], DeviceOp::Write(lba) if lba >= 2));
    assert_eq!(ops[3], DeviceOp::Flush);
    assert_eq!(ops[4], DeviceOp::Write(1));
    assert_eq!(ops[5], DeviceOp::Flush);

    let first_flush = ops.iter().position(|&op| op == DeviceOp::Flush).unwrap();
    for op in &ops[..first_flush] {
        assert!(!matches!(op, DeviceOp::Write(0) | DeviceOp::Write(1)));
    }
}

#[test]
fn power_loss_every_write_step_recovers_exact_g_or_g_plus_1() {
    let dev = FaultInjectingMemDevice::new(64);
    let mut store = CairnStore::format(dev, 0xA1B2_C3D4).unwrap();

    let obj100_old = make_pattern(0x10, 6000);
    let obj200_old = make_pattern(0x20, 300);
    let obj300_empty: [u8; 0] = [];

    {
        let mut tx = store.begin_tx();
        tx.put(100, &obj100_old).unwrap();
        tx.put(200, &obj200_old).unwrap();
        tx.put(300, &obj300_empty).unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }

    let snapshot = store.into_device();
    let obj100_new = make_pattern(0x55, 4500);
    let obj400_new = make_pattern(0x99, 5000);

    let total_writes = {
        let mut probe_dev = snapshot.clone();
        probe_dev.reset_power_and_faults();
        let mut s = CairnStore::mount(probe_dev).unwrap();
        let mut tx = s.begin_tx();
        tx.put(400, &obj400_new).unwrap();
        tx.put(100, &obj100_new).unwrap();
        tx.delete(200).unwrap();
        assert_eq!(tx.commit().unwrap(), 3);
        s.device().writes_done
    };
    assert!(total_writes >= 5);

    let verify_state_g2 = |s: &CairnStore<FaultInjectingMemDevice>| {
        assert_eq!(s.generation(), 2);
        assert_eq!(s.entry_count(), 3);
        let mut buf = vec![0u8; 8192];
        let n100 = s.read_object(100, &mut buf).unwrap();
        assert_eq!(&buf[..n100], obj100_old.as_slice());
        let n200 = s.read_object(200, &mut buf).unwrap();
        assert_eq!(&buf[..n200], obj200_old.as_slice());
        let n300 = s.read_object(300, &mut buf).unwrap();
        assert_eq!(n300, 0);
        assert_eq!(s.get_entry(400), None);
    };

    let verify_state_g3 = |s: &CairnStore<FaultInjectingMemDevice>| {
        assert_eq!(s.generation(), 3);
        assert_eq!(s.entry_count(), 3);
        let mut buf = vec![0u8; 8192];
        let n100 = s.read_object(100, &mut buf).unwrap();
        assert_eq!(&buf[..n100], obj100_new.as_slice());
        let n300 = s.read_object(300, &mut buf).unwrap();
        assert_eq!(n300, 0);
        let n400 = s.read_object(400, &mut buf).unwrap();
        assert_eq!(&buf[..n400], obj400_new.as_slice());
        assert_eq!(s.get_entry(200), None);
    };

    for k in 0..=total_writes {
        let mut cut_dev = snapshot.clone();
        cut_dev.cut_power_after_writes(k);
        let mut s = CairnStore::mount(cut_dev).unwrap();

        let res = (|| -> Result<u64, CairnError> {
            let mut tx = s.begin_tx();
            tx.put(400, &obj400_new)?;
            tx.put(100, &obj100_new)?;
            tx.delete(200)?;
            tx.commit()
        })();

        if k < total_writes {
            assert_eq!(res, Err(CairnError::IoError), "esperado corte en k={k}");
        } else {
            assert_eq!(res, Ok(3));
        }

        let mut recovered_dev = s.into_device();
        recovered_dev.reset_power_and_faults();
        let mounted = CairnStore::mount(recovered_dev)
            .unwrap_or_else(|e| panic!("falló mount tras corte en k={k}: {e:?}"));

        if k < total_writes {
            verify_state_g2(&mounted);
        } else {
            verify_state_g3(&mounted);
        }
    }

    for partial_bytes in [32usize, 512usize] {
        for w_idx in 0..total_writes {
            let mut torn_dev = snapshot.clone();
            torn_dev.inject_torn_write(w_idx, partial_bytes);
            let mut s = CairnStore::mount(torn_dev).unwrap();

            let res = (|| -> Result<u64, CairnError> {
                let mut tx = s.begin_tx();
                tx.put(400, &obj400_new)?;
                tx.put(100, &obj100_new)?;
                tx.delete(200)?;
                tx.commit()
            })();
            assert_eq!(res, Err(CairnError::IoError));

            let mut recovered_dev = s.into_device();
            recovered_dev.reset_power_and_faults();
            let mounted = CairnStore::mount(recovered_dev).unwrap_or_else(|e| {
                panic!("falló mount tras torn write ({partial_bytes} B) en w_idx={w_idx}: {e:?}")
            });

            if w_idx == total_writes - 1 && partial_bytes == 32 {
                assert_eq!(mounted.recovery_status(), RecoveryStatus::FallbackToOlderSlot);
                verify_state_g2(&mounted);
            } else if mounted.generation() == 2 {
                verify_state_g2(&mounted);
            } else {
                verify_state_g3(&mounted);
            }
        }
    }
}

#[test]
fn torn_write_on_new_superblock_and_shadow_index_triggers_fallback() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0x55AA_1234).unwrap();

    let payload_g2 = make_pattern(0x33, 1024);
    {
        let mut tx = store.begin_tx();
        tx.put(1, &payload_g2).unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }
    let snapshot = store.into_device();

    // Caso A: torn write de 512 bytes corrompiendo el nuevo superbloque (Slot A = LBA 0)
    {
        let mut torn_sb_dev = snapshot.clone();
        torn_sb_dev.reset_power_and_faults();
        let mut s = CairnStore::mount(torn_sb_dev).unwrap();
        let mut tx = s.begin_tx();
        tx.put(2, &make_pattern(0x44, 512)).unwrap();
        assert_eq!(tx.commit().unwrap(), 3);

        let mut d = s.into_device();
        for b in &mut d.blocks[0][0..512] {
            *b ^= 0x5A;
        }
        d.reset_power_and_faults();

        let recovered = CairnStore::mount(d).expect("debe recuperar Slot B (gen=2)");
        assert_eq!(recovered.generation(), 2);
        assert_eq!(recovered.active_slot(), 1);
        assert_eq!(
            recovered.recovery_status(),
            RecoveryStatus::FallbackToOlderSlot
        );
        let mut out = [0u8; 2048];
        let n = recovered.read_object(1, &mut out).unwrap();
        assert_eq!(&out[..n], payload_g2.as_slice());
        assert_eq!(recovered.get_entry(2), None);
    }

    // Caso B: torn write de 512 bytes sobre el nuevo CairnIndexBlock (gen=3)
    {
        let mut torn_idx_dev = snapshot.clone();
        torn_idx_dev.reset_power_and_faults();
        let mut s = CairnStore::mount(torn_idx_dev).unwrap();
        let mut tx = s.begin_tx();
        tx.put(2, &make_pattern(0x77, 512)).unwrap();
        assert_eq!(tx.commit().unwrap(), 3);

        let root_g3 = s.superblock().root_block as usize;
        let mut d = s.into_device();
        for b in &mut d.blocks[root_g3][0..512] {
            *b ^= 0xA5;
        }
        d.reset_power_and_faults();

        let recovered = CairnStore::mount(d).expect("debe descartar gen=3 y recuperar gen=2");
        assert_eq!(recovered.generation(), 2);
        assert_eq!(recovered.active_slot(), 1);
        assert_eq!(
            recovered.recovery_status(),
            RecoveryStatus::FallbackToOlderSlot
        );
        let mut out = [0u8; 2048];
        let n = recovered.read_object(1, &mut out).unwrap();
        assert_eq!(&out[..n], payload_g2.as_slice());
    }
}

#[test]
fn silent_data_bitflip_is_rejected_with_data_corrupted() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0x9999).unwrap();

    let payload = make_pattern(0xAB, 2048);
    {
        let mut tx = store.begin_tx();
        tx.put(7, &payload).unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }

    let entry = store.get_entry(7).unwrap();
    let data_lba = entry.start_block as usize;

    let mut d = store.into_device();
    d.blocks[data_lba][123] ^= 0x01;

    let mounted = CairnStore::mount(d).unwrap();
    let mut out = vec![0xFFu8; 2048];
    assert_eq!(
        mounted.read_object(7, &mut out),
        Err(CairnError::DataCorrupted)
    );
    assert!(out.iter().all(|&b| b == 0));
}

#[test]
fn safe_block_reuse_across_60_commits_on_small_32_block_volume() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0xC0DE_0060).unwrap();

    for step in 1..=60u64 {
        let data_a = make_pattern(step as u8, 5000);
        let data_b = make_pattern((step as u8).wrapping_add(7), 2000);
        {
            let mut tx = store.begin_tx();
            tx.put(1, &data_a).unwrap();
            tx.put(2, &data_b).unwrap();
            if step % 3 == 0 {
                let _ = tx.delete(3);
            } else {
                tx.put(3, &make_pattern((step as u8).wrapping_mul(3), 1024))
                    .unwrap();
            }
            assert_eq!(tx.commit().unwrap(), step + 1);
        }

        if step % 10 == 0 {
            let mut d = store.into_device();
            d.reset_power_and_faults();
            store = CairnStore::mount(d).unwrap();
            assert_eq!(store.generation(), step + 1);
            assert_eq!(store.recovery_status(), RecoveryStatus::Clean);
            let mut buf = vec![0u8; 8192];
            let n1 = store.read_object(1, &mut buf).unwrap();
            assert_eq!(&buf[..n1], data_a.as_slice());
            let n2 = store.read_object(2, &mut buf).unwrap();
            assert_eq!(&buf[..n2], data_b.as_slice());
        }
    }

    assert_eq!(store.generation(), 61);
}

#[test]
fn disk_full_index_full_and_abort_preserve_active_generation() {
    let dev = FaultInjectingMemDevice::new(8);
    let mut store = CairnStore::format(dev, 0x1111).unwrap();

    let baseline = make_pattern(0x42, 4096);
    {
        let mut tx = store.begin_tx();
        tx.put(1, &baseline).unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }

    {
        let mut tx = store.begin_tx();
        let too_big = make_pattern(0xEE, 4 * BLOCK_SIZE);
        assert_eq!(tx.put(2, &too_big), Err(CairnError::NoSpace));
        tx.abort();
    }

    assert_eq!(store.generation(), 2);
    let mut out = [0u8; 4096];
    let n = store.read_object(1, &mut out).unwrap();
    assert_eq!(&out[..n], baseline.as_slice());
    assert_eq!(store.get_entry(2), None);

    let big_dev = FaultInjectingMemDevice::new(32);
    let mut full_store = CairnStore::format(big_dev, 0x2222).unwrap();
    {
        let mut tx = full_store.begin_tx();
        for id in 1..=(MAX_ENTRIES as u64) {
            tx.put(id, &[]).unwrap();
        }
        assert_eq!(
            tx.put((MAX_ENTRIES as u64) + 1, &[]),
            Err(CairnError::IndexFull)
        );
        assert_eq!(tx.commit().unwrap(), 2);
    }
    assert_eq!(full_store.entry_count(), MAX_ENTRIES);

    let mut abort_tx = full_store.begin_tx();
    abort_tx.put(1, &[0x99u8; 1024]).unwrap();
    abort_tx.abort();
    assert_eq!(full_store.generation(), 2);
    let mut empty_buf = [0u8; 16];
    assert_eq!(full_store.read_object(1, &mut empty_buf).unwrap(), 0);
}

#[test]
fn mount_rejects_corrupt_unused_entries_and_truncated_device() {
    let dev = FaultInjectingMemDevice::new(16);
    let mut store = CairnStore::format(dev, 0x3333).unwrap();
    {
        let mut tx = store.begin_tx();
        tx.put(5, b"ermine-cairn").unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }

    let active_slot = store.active_slot() as usize;
    let root_lba = store.superblock().root_block as usize;
    let base_dev = store.into_device();

    // Subcaso 1: bytes no cero en una entrada inactiva (ranura 5 dentro de entry_count..126),
    // recalculando los CRCs de índice y superbloque para aislar la regla de entradas inactivas.
    {
        let mut dirty_unused = base_dev.clone();
        let unused_entry_off = INDEX_HEADER_SIZE + 5 * ENTRY_SIZE;
        dirty_unused.blocks[root_lba][unused_entry_off] = 0x42;
        resign_index_and_superblock(&mut dirty_unused, active_slot, root_lba);
        assert_eq!(
            CairnStore::mount(dirty_unused).err(),
            Some(CairnError::CorruptVolume)
        );
    }

    // Subcaso 2: dispositivo encogido por debajo de sb.total_blocks
    {
        let mut shrunk = base_dev;
        shrunk.blocks.truncate(12);
        assert_eq!(
            CairnStore::mount(shrunk).err(),
            Some(CairnError::CorruptVolume)
        );
    }
}

#[test]
fn mount_rejects_nonzero_superblock_flags() {
    let dev = FaultInjectingMemDevice::new(16);
    let store = CairnStore::format(dev, 0x4444).unwrap();
    let slot = store.active_slot() as usize;
    let root = store.superblock().root_block as usize;
    let mut d = store.into_device();

    // Escribir flags = 1 en offset 0x1C del superbloque y recalcular su CRC32
    d.blocks[slot][0x1C..0x20].copy_from_slice(&1u32.to_le_bytes());
    resign_index_and_superblock(&mut d, slot, root);

    assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
}

#[test]
fn mount_rejects_nonzero_entry_flags() {
    let dev = FaultInjectingMemDevice::new(16);
    let mut store = CairnStore::format(dev, 0x4445).unwrap();
    {
        let mut tx = store.begin_tx();
        tx.put(9, b"payload").unwrap();
        tx.commit().unwrap();
    }

    let slot = store.active_slot() as usize;
    let root = store.superblock().root_block as usize;
    let mut d = store.into_device();

    // Escribir flags = 1 en offset 0x1C de la entrada activa 0 y recalcular CRCs
    let flags_off = INDEX_HEADER_SIZE + 0x1C;
    d.blocks[root][flags_off..flags_off + 4].copy_from_slice(&1u32.to_le_bytes());
    resign_index_and_superblock(&mut d, slot, root);

    assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
}

#[test]
fn mount_rejects_equal_generation_slots() {
    let dev = FaultInjectingMemDevice::new(16);
    let store = CairnStore::format(dev, 0x5555).unwrap();
    let mut sb_a = *store.superblock();
    let mut d = store.into_device();

    // Construir dos slots válidos con el mismo volume_id y la misma generation = 2
    sb_a.generation = 2;
    sb_a.root_block = 2;
    let idx_a = CairnIndexBlock::empty(2, sb_a.volume_id);
    write_signed_index_and_sb(&mut d, 0, sb_a, idx_a);

    let mut sb_b = sb_a;
    sb_b.root_block = 3;
    let idx_b = CairnIndexBlock::empty(2, sb_b.volume_id);
    write_signed_index_and_sb(&mut d, 1, sb_b, idx_b);

    assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
}

#[test]
fn mount_rejects_mismatched_volume_id_slots() {
    let dev = FaultInjectingMemDevice::new(16);
    let store = CairnStore::format(dev, 0xAAAA_0001).unwrap();
    let sb_a = *store.superblock();
    let mut d = store.into_device();

    // Slot A válido con volume_id = 0xAAAA_0001 (gen 1) y Slot B válido con volume_id = 0xBBBB_0002 (gen 2)
    let mut sb_b = sb_a;
    sb_b.generation = 2;
    sb_b.volume_id = 0xBBBB_0002;
    sb_b.root_block = 3;
    let idx_b = CairnIndexBlock::empty(2, sb_b.volume_id);
    write_signed_index_and_sb(&mut d, 1, sb_b, idx_b);

    assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
}

#[test]
fn mount_rejects_duplicate_object_id() {
    let dev = FaultInjectingMemDevice::new(16);
    let store = CairnStore::format(dev, 0x6666).unwrap();
    let sb = *store.superblock();
    let mut d = store.into_device();

    let mut idx = CairnIndexBlock::empty(1, sb.volume_id);
    idx.header.entry_count = 2;
    idx.entries[0] = CairnEntry {
        object_id: 42,
        start_block: 4,
        block_count: 1,
        byte_len: 16,
        data_crc32: crc32_ieee(&[0u8; 16]),
        flags: 0,
    };
    idx.entries[1] = CairnEntry {
        object_id: 42, // duplicado intencional
        start_block: 5,
        block_count: 1,
        byte_len: 16,
        data_crc32: crc32_ieee(&[0u8; 16]),
        flags: 0,
    };

    write_signed_index_and_sb(&mut d, 0, sb, idx);
    d.blocks[1].fill(0);

    assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
}

#[test]
fn mount_rejects_overlapping_extents_and_root_overlap() {
    let dev = FaultInjectingMemDevice::new(16);
    let store = CairnStore::format(dev, 0x7778).unwrap();
    let sb = *store.superblock(); // root_block = 2
    let base_dev = store.into_device();

    // Subcaso A: extents solapados entre dos objetos activos ([4, 6) y [5, 6))
    {
        let mut d = base_dev.clone();
        let mut idx = CairnIndexBlock::empty(1, sb.volume_id);
        idx.header.entry_count = 2;
        idx.entries[0] = CairnEntry {
            object_id: 1,
            start_block: 4,
            block_count: 2,
            byte_len: 5000,
            data_crc32: 0,
            flags: 0,
        };
        idx.entries[1] = CairnEntry {
            object_id: 2,
            start_block: 5, // solapa con bloque 5 del objeto 1
            block_count: 1,
            byte_len: 100,
            data_crc32: 0,
            flags: 0,
        };
        write_signed_index_and_sb(&mut d, 0, sb, idx);
        d.blocks[1].fill(0);
        assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
    }

    // Subcaso B: extent solapado con sb.root_block (LBA 2)
    {
        let mut d = base_dev;
        let mut idx = CairnIndexBlock::empty(1, sb.volume_id);
        idx.header.entry_count = 1;
        idx.entries[0] = CairnEntry {
            object_id: 1,
            start_block: sb.root_block, // solapa con el bloque raíz
            block_count: 1,
            byte_len: 64,
            data_crc32: 0,
            flags: 0,
        };
        write_signed_index_and_sb(&mut d, 0, sb, idx);
        d.blocks[1].fill(0);
        assert_eq!(CairnStore::mount(d).err(), Some(CairnError::CorruptVolume));
    }
}

#[test]
fn read_object_empty_corrupt_crc_clears_out_buf() {
    let dev = FaultInjectingMemDevice::new(16);
    let mut store = CairnStore::format(dev, 0x8888).unwrap();
    {
        let mut tx = store.begin_tx();
        tx.put(99, &[]).unwrap();
        tx.commit().unwrap();
    }

    let slot = store.active_slot() as usize;
    let root = store.superblock().root_block as usize;
    let mut d = store.into_device();

    // Corromper data_crc32 (offset 0x18) del objeto vacío (byte_len == 0) y recalcular CRCs válidos
    let crc_off = INDEX_HEADER_SIZE + 0x18;
    d.blocks[root][crc_off..crc_off + 4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    resign_index_and_superblock(&mut d, slot, root);

    let mounted = CairnStore::mount(d).expect("índice y superbloque válidos");
    let mut out_buf = [0xAAu8; 32];
    assert_eq!(
        mounted.read_object(99, &mut out_buf),
        Err(CairnError::DataCorrupted)
    );
    assert!(
        out_buf.iter().all(|&b| b == 0),
        "out_buf debe limpiarse a ceros ante DataCorrupted en objeto vacío"
    );
}

#[test]
fn tx_repeated_put_put_delete_put_same_object_preserves_cow_and_final_state() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0x9990).unwrap();

    let v0 = make_pattern(0x10, 1024);
    {
        let mut tx = store.begin_tx();
        tx.put(10, &v0).unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }

    let v0_entry = store.get_entry(10).unwrap();
    let v0_block = v0_entry.start_block as usize;
    let v0_raw_block = store.device().blocks[v0_block];

    let v1 = make_pattern(0x21, 1500);
    let v2 = make_pattern(0x32, 2000);
    let v3 = make_pattern(0x43, 2500);

    {
        let mut tx = store.begin_tx();
        tx.put(10, &v1).unwrap();
        tx.put(10, &v2).unwrap();
        tx.delete(10).unwrap();
        tx.put(10, &v3).unwrap();
        assert_eq!(tx.commit().unwrap(), 3);
    }

    // Ningún bloque de la generación activa (gen 2) pudo haber sido sobreescrito durante la transacción
    assert_eq!(store.device().blocks[v0_block], v0_raw_block);
    let v3_entry = store.get_entry(10).unwrap();
    assert_ne!(v3_entry.start_block as usize, v0_block);
    assert_eq!(store.generation(), 3);
    assert_eq!(store.entry_count(), 1);

    let mut out = vec![0u8; 4096];
    let n = store.read_object(10, &mut out).unwrap();
    assert_eq!(&out[..n], v3.as_slice());

    // Confirmar también tras remontar desde disco
    let mounted = CairnStore::mount(store.into_device()).unwrap();
    assert_eq!(mounted.generation(), 3);
    assert_eq!(mounted.entry_count(), 1);
    let n2 = mounted.read_object(10, &mut out).unwrap();
    assert_eq!(&out[..n2], v3.as_slice());
}


#[test]
fn rollback_restores_previous_slot_cold_remount_and_entries_slice_is_clean() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0x4341_524E_0001).unwrap();
    assert_eq!(store.volume_id(), 0x4341_524E_0001);
    assert_eq!(store.block_count(), 32);
    assert_eq!(store.active_generation(), 1);
    assert!(store.entries().is_empty());

    // Gen 2: objeto multi-bloque (6000 B -> 2 bloques) + objeto 20
    let big_v1 = vec![0x5Au8; 6000];
    {
        let mut tx = store.begin_tx();
        tx.put(10, &big_v1).unwrap();
        tx.put(20, b"gen2-state").unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }
    assert_eq!(store.entries().len(), 2);

    // Gen 3: mutar objeto 10, borrar 20 y añadir 30
    {
        let mut tx = store.begin_tx();
        tx.put(10, b"gen3-small").unwrap();
        tx.delete(20).unwrap();
        tx.put(30, b"gen3-only").unwrap();
        assert_eq!(tx.commit().unwrap(), 3);
    }
    assert_eq!(store.entries().len(), 2);
    assert!(store.entries().iter().all(|e| e.object_id == 10 || e.object_id == 30));

    // Rollback monótono: Gen 3 -> Gen 4 restaurando exactamente el estado de Gen 2
    let gen_after = store.rollback_to_previous_slot().unwrap();
    assert_eq!(gen_after, 4);
    assert_eq!(store.active_generation(), 4);
    assert_eq!(store.entries().len(), 2);
    assert!(store.entries().iter().all(|e| e.object_id == 10 || e.object_id == 20));

    // Remonte frío verificando contenido completo e integridad CRC32
    let raw_dev = store.into_device();
    let mounted = CairnStore::mount(raw_dev).unwrap();
    assert_eq!(mounted.recovery_status(), RecoveryStatus::Clean);
    assert_eq!(mounted.active_generation(), 4);
    assert_eq!(mounted.entries().len(), 2);
    assert!(mounted.get_entry(30).is_none());

    let mut out_big = vec![0u8; 6000];
    assert_eq!(mounted.read_object(10, &mut out_big).unwrap(), 6000);
    assert_eq!(out_big, big_v1);
    let mut out_20 = [0u8; 32];
    let n20 = mounted.read_object(20, &mut out_20).unwrap();
    assert_eq!(&out_20[..n20], b"gen2-state");
}

#[test]
fn rollback_double_oscillates_monotonically_g_g1_g2() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0x05C1_11A7).unwrap();

    // Gen 2: estado A
    {
        let mut tx = store.begin_tx();
        tx.put(1, b"estado-A").unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }
    // Gen 3: estado B
    {
        let mut tx = store.begin_tx();
        tx.put(1, b"estado-B").unwrap();
        assert_eq!(tx.commit().unwrap(), 3);
    }

    // Primer rollback: G=3 -> G+1=4 (restaura estado A)
    assert_eq!(store.rollback_to_previous_slot().unwrap(), 4);
    let mut buf = [0u8; 16];
    let n = store.read_object(1, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"estado-A");

    // Segundo rollback: G+1=4 -> G+2=5 (oscila de vuelta al estado B)
    assert_eq!(store.rollback_to_previous_slot().unwrap(), 5);
    let n2 = store.read_object(1, &mut buf).unwrap();
    assert_eq!(&buf[..n2], b"estado-B");

    // Verificar persistencia tras remonte frío
    let mounted = CairnStore::mount(store.into_device()).unwrap();
    assert_eq!(mounted.active_generation(), 5);
    assert_eq!(mounted.recovery_status(), RecoveryStatus::Clean);
    let n3 = mounted.read_object(1, &mut buf).unwrap();
    assert_eq!(&buf[..n3], b"estado-B");
}

#[test]
fn rollback_rejected_after_format_or_when_previous_slot_or_data_corrupt() {
    // Caso 1: justo tras format() el slot B está vacío -> RollbackUnavailable sin tocar disco
    let dev = FaultInjectingMemDevice::new(24);
    let mut store = CairnStore::format(dev, 0xAAAA_1111).unwrap();
    assert_eq!(
        store.rollback_to_previous_slot(),
        Err(CairnError::RollbackUnavailable)
    );
    assert_eq!(store.active_generation(), 1);

    // Preparar Gen 2 (con objeto multi-bloque) y Gen 3
    let prev_payload = vec![0x33u8; 5000];
    {
        let mut tx = store.begin_tx();
        tx.put(11, &prev_payload).unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }
    let prev_entry_lba = store.get_entry(11).unwrap().start_block as usize;
    let prev_slot_lba = store.active_slot() as usize;
    {
        let mut tx = store.begin_tx();
        tx.put(11, b"gen3-new").unwrap();
        assert_eq!(tx.commit().unwrap(), 3);
    }
    let base_dev = store.into_device();

    // Caso 2: 1 bit corrompido en los datos del slot anterior (segundo bloque de 5000 B) -> RollbackUnavailable
    {
        let mut d = base_dev.clone();
        d.blocks[prev_entry_lba + 1][10] ^= 0x01;
        let mut s = CairnStore::mount(d).unwrap();
        assert_eq!(s.active_generation(), 3);
        assert_eq!(
            s.rollback_to_previous_slot(),
            Err(CairnError::RollbackUnavailable)
        );
        // La generación activa G=3 permanece 100% intacta
        let mut buf = [0u8; 16];
        let n = s.read_object(11, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"gen3-new");
    }

    // Caso 3: superbloque del slot anterior corrupto -> RollbackUnavailable
    {
        let mut d = base_dev;
        d.blocks[prev_slot_lba][4] ^= 0xFF;
        let mut s = CairnStore::mount(d).unwrap();
        assert_eq!(s.recovery_status(), RecoveryStatus::FallbackToOlderSlot);
        assert_eq!(
            s.rollback_to_previous_slot(),
            Err(CairnError::RollbackUnavailable)
        );
        assert_eq!(s.active_generation(), 3);
    }
}

#[test]
fn rollback_power_loss_every_write_step_and_torn_superblock() {
    let dev = FaultInjectingMemDevice::new(32);
    let mut store = CairnStore::format(dev, 0xFACE_B00C).unwrap();
    {
        let mut tx = store.begin_tx();
        tx.put(1, b"state-gen2").unwrap();
        tx.put(2, b"keep-gen2").unwrap();
        assert_eq!(tx.commit().unwrap(), 2);
    }
    {
        let mut tx = store.begin_tx();
        tx.put(1, b"state-gen3").unwrap();
        tx.delete(2).unwrap();
        tx.put(3, b"only-gen3").unwrap();
        assert_eq!(tx.commit().unwrap(), 3);
    }

    let snapshot = store.into_device();

    // Medir número exacto de escrituras y verificar orden de barreras (Write(idx) -> Flush -> Write(sb) -> Flush)
    let mut probe_dev = snapshot.clone();
    probe_dev.reset_power_and_faults();
    let mut probe_store = CairnStore::mount(probe_dev).unwrap();
    assert_eq!(probe_store.rollback_to_previous_slot().unwrap(), 4);
    let ops = probe_store.device().ops.clone();
    assert_eq!(ops.len(), 4);
    assert!(matches!(ops[0], DeviceOp::Write(lba) if lba >= 2));
    assert_eq!(ops[1], DeviceOp::Flush);
    assert!(matches!(ops[2], DeviceOp::Write(lba) if lba <= 1));
    assert_eq!(ops[3], DeviceOp::Flush);
    let total_writes = ops.iter().filter(|op| matches!(op, DeviceOp::Write(_))).count();
    assert_eq!(total_writes, 2);

    // Corte de energía tras k = 0..=total_writes escrituras
    for k in 0..=total_writes {
        let mut d = snapshot.clone();
        d.cut_power_after_writes(k);
        let mut s = CairnStore::mount(d).unwrap();
        let _ = s.rollback_to_previous_slot();

        let mut after_power = s.into_device();
        after_power.reset_power_and_faults();
        let recovered = CairnStore::mount(after_power).expect("mount siempre debe recuperar G o G+1");
        let mut buf = [0u8; 32];
        match recovered.active_generation() {
            3 => {
                let n1 = recovered.read_object(1, &mut buf).unwrap();
                assert_eq!(&buf[..n1], b"state-gen3");
                assert!(recovered.get_entry(2).is_none());
                let n3 = recovered.read_object(3, &mut buf).unwrap();
                assert_eq!(&buf[..n3], b"only-gen3");
            }
            4 => {
                let n1 = recovered.read_object(1, &mut buf).unwrap();
                assert_eq!(&buf[..n1], b"state-gen2");
                let n2 = recovered.read_object(2, &mut buf).unwrap();
                assert_eq!(&buf[..n2], b"keep-gen2");
                assert!(recovered.get_entry(3).is_none());
            }
            other => panic!("generación inesperada tras corte de energía en rollback: {other}"),
        }
    }

    // Torn write (32 bytes: corta los 64 B del superbloque dejando crc32 desfasado, write_index = 1)
    let mut torn_dev = snapshot;
    torn_dev.inject_torn_write(1, 32);
    let mut torn_store = CairnStore::mount(torn_dev).unwrap();
    assert_eq!(torn_store.rollback_to_previous_slot(), Err(CairnError::IoError));

    let mut after_torn = torn_store.into_device();
    after_torn.reset_power_and_faults();
    let recovered = CairnStore::mount(after_torn).unwrap();
    assert_eq!(recovered.recovery_status(), RecoveryStatus::FallbackToOlderSlot);
    assert_eq!(recovered.active_generation(), 3);
    let mut buf = [0u8; 32];
    let n1 = recovered.read_object(1, &mut buf).unwrap();
    assert_eq!(&buf[..n1], b"state-gen3");
}
