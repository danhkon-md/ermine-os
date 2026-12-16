//! Contratos binarios compartidos `#![no_std]` del kernel Ermine / NEST (NKCP v1).
//! Little-endian, cero padding implícito, cero dependencias POSIX, cero `alloc`.

#![cfg_attr(not(test), no_std)]

use core::mem::{offset_of, size_of};

pub const NKCP_MAGIC: [u8; 4] = *b"NKCP";
pub const NKCP_VERSION: u8 = 1;

pub const NKCP_MSG_BOOT_INFO: u8 = 1;
pub const NKCP_MSG_FORENSIC_REPORT: u8 = 2;

pub const NKCP_HEADER_SIZE: usize = 16;
pub const NKCP_BOOT_INFO_SIZE: usize = 32;
pub const NKCP_FORENSIC_REPORT_SIZE: usize = 64;

pub const NKCP_BOOT_INFO_FRAME_SIZE: usize = NKCP_HEADER_SIZE + NKCP_BOOT_INFO_SIZE; // 48 B
pub const NKCP_FORENSIC_REPORT_FRAME_SIZE: usize = NKCP_HEADER_SIZE + NKCP_FORENSIC_REPORT_SIZE; // 80 B

// Bits de `NkcpBootInfo.features`
pub const FEAT_SVM: u32 = 1 << 0;
pub const FEAT_NPT: u32 = 1 << 1;
pub const FEAT_VMX: u32 = 1 << 2;
pub const FEAT_LAPIC_WD: u32 = 1 << 3;
pub const FEAT_KVM_SYMBIOTIC: u32 = 1 << 4;

// Identificadores de arena y veredictos
pub const ARENA_ID_CLEAN: u32 = 1;
pub const ARENA_ID_HOSTILE_CLI: u32 = 2;
pub const ARENA_ID_NPF_VIOLATION: u32 = 3;
pub const ARENA_ID_INFINITE_SPIN: u32 = 4;
pub const ARENA_ID_HOSTILE_CLGI: u32 = 5;
pub const ARENA_ID_HOSTILE_IO: u32 = 6;
pub const ARENA_ID_HOSTILE_MSR: u32 = 7;
pub const ARENA_ID_HOSTILE_INVD: u32 = 8;
pub const ARENA_ID_SYMBIOTIC_CLEAN: u32 = 9;

pub const VERDICT_FAIL: u32 = 0;
pub const VERDICT_RESCUED_OK: u32 = 1;

/// Cabecera común NKCP v1 (16 bytes exactos, little-endian).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NkcpHeader {
    pub magic: [u8; 4],   // 0x00
    pub version: u8,      // 0x04
    pub msg_type: u8,     // 0x05
    pub payload_len: u16, // 0x06
    pub seq: u32,         // 0x08
    pub crc32: u32,       // 0x0C
}

/// Telemetría inicial de arranque del micro-monitor (32 bytes exactos, `msg_type = 1`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NkcpBootInfo {
    pub cpu_vendor: [u8; 12], // 0x00
    pub features: u32,        // 0x0C
    pub kernel_pa: u64,       // 0x10
    pub hhdm_offset: u64,     // 0x18
}

/// Reporte forense emitido por el Kaishakunin tras rescatar una arena (64 bytes exactos, `msg_type = 2`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NkcpForensicReport {
    pub arena_id: u32,       // 0x00
    pub verdict: u32,        // 0x04
    pub exit_code: u64,      // 0x08
    pub exit_info1: u64,     // 0x10
    pub exit_info2: u64,     // 0x18
    pub guest_rip: u64,      // 0x20
    pub guest_rax: u64,      // 0x28
    pub tsc_cycles: u64,     // 0x30
    pub watchdog_fires: u64, // 0x38
}

// Verificación estática en tiempo de compilación de tamaños y offsets exactos
const _: () = {
    assert!(size_of::<NkcpHeader>() == NKCP_HEADER_SIZE);
    assert!(offset_of!(NkcpHeader, magic) == 0x00);
    assert!(offset_of!(NkcpHeader, version) == 0x04);
    assert!(offset_of!(NkcpHeader, msg_type) == 0x05);
    assert!(offset_of!(NkcpHeader, payload_len) == 0x06);
    assert!(offset_of!(NkcpHeader, seq) == 0x08);
    assert!(offset_of!(NkcpHeader, crc32) == 0x0C);

    assert!(size_of::<NkcpBootInfo>() == NKCP_BOOT_INFO_SIZE);
    assert!(offset_of!(NkcpBootInfo, cpu_vendor) == 0x00);
    assert!(offset_of!(NkcpBootInfo, features) == 0x0C);
    assert!(offset_of!(NkcpBootInfo, kernel_pa) == 0x10);
    assert!(offset_of!(NkcpBootInfo, hhdm_offset) == 0x18);

    assert!(size_of::<NkcpForensicReport>() == NKCP_FORENSIC_REPORT_SIZE);
    assert!(offset_of!(NkcpForensicReport, arena_id) == 0x00);
    assert!(offset_of!(NkcpForensicReport, verdict) == 0x04);
    assert!(offset_of!(NkcpForensicReport, exit_code) == 0x08);
    assert!(offset_of!(NkcpForensicReport, exit_info1) == 0x10);
    assert!(offset_of!(NkcpForensicReport, exit_info2) == 0x18);
    assert!(offset_of!(NkcpForensicReport, guest_rip) == 0x20);
    assert!(offset_of!(NkcpForensicReport, guest_rax) == 0x28);
    assert!(offset_of!(NkcpForensicReport, tsc_cycles) == 0x30);
    assert!(offset_of!(NkcpForensicReport, watchdog_fires) == 0x38);
};

/// Estado inicial pre-invertido para cálculo incremental CRC-32/ISO-HDLC IEEE (`0xFFFF_FFFF`).
/// Convención explícita streaming: iniciar con `CRC32_IEEE_INIT`, acumular bloques con
/// `crc32_ieee_update(state, chunk)` y finalizar con `crc32_ieee_finalize(state)` (`!state`).
pub const CRC32_IEEE_INIT: u32 = 0xFFFF_FFFF;

/// Actualiza el estado interno pre-invertido del CRC-32 IEEE (sin tabla gigante).
pub fn crc32_ieee_update(mut state: u32, data: &[u8]) -> u32 {
    for &byte in data {
        state ^= byte as u32;
        for _ in 0..8 {
            let mask = (state & 1).wrapping_neg();
            state = (state >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    state
}

/// Finaliza el estado interno del CRC-32 IEEE aplicando la inversión final (`!state`).
#[inline]
pub const fn crc32_ieee_finalize(state: u32) -> u32 {
    !state
}

/// CRC-32/ISO-HDLC IEEE (polinomio reflejado `0xEDB8_8320`) bit a bit sin tabla
/// para preservar el presupuesto de 32 KiB del Kaishakunin. Compatible bit a bit con `zlib.crc32`.
pub fn crc32_ieee_chunks(chunks: &[&[u8]]) -> u32 {
    let mut state = CRC32_IEEE_INIT;
    for chunk in chunks {
        state = crc32_ieee_update(state, chunk);
    }
    crc32_ieee_finalize(state)
}

#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_chunks(&[data])
}

#[inline]
fn write_header_prefix(buf: &mut [u8], msg_type: u8, payload_len: u16, seq: u32) {
    buf[0..4].copy_from_slice(&NKCP_MAGIC);
    buf[4] = NKCP_VERSION;
    buf[5] = msg_type;
    buf[6..8].copy_from_slice(&payload_len.to_le_bytes());
    buf[8..12].copy_from_slice(&seq.to_le_bytes());
}

/// Serializa una trama `NkcpBootInfo` completa (16 B cabecera + 32 B payload = 48 B) en pila.
pub fn encode_boot_info(seq: u32, info: &NkcpBootInfo) -> [u8; NKCP_BOOT_INFO_FRAME_SIZE] {
    let mut frame = [0u8; NKCP_BOOT_INFO_FRAME_SIZE];
    write_header_prefix(
        &mut frame,
        NKCP_MSG_BOOT_INFO,
        NKCP_BOOT_INFO_SIZE as u16,
        seq,
    );

    let p = &mut frame[NKCP_HEADER_SIZE..];
    p[0x00..0x0C].copy_from_slice(&info.cpu_vendor);
    p[0x0C..0x10].copy_from_slice(&info.features.to_le_bytes());
    p[0x10..0x18].copy_from_slice(&info.kernel_pa.to_le_bytes());
    p[0x18..0x20].copy_from_slice(&info.hhdm_offset.to_le_bytes());

    let crc = crc32_ieee_chunks(&[&frame[0..12], &frame[NKCP_HEADER_SIZE..]]);
    frame[12..16].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// Serializa una trama `NkcpForensicReport` completa (16 B cabecera + 64 B payload = 80 B) en pila.
pub fn encode_forensic_report(
    seq: u32,
    rep: &NkcpForensicReport,
) -> [u8; NKCP_FORENSIC_REPORT_FRAME_SIZE] {
    let mut frame = [0u8; NKCP_FORENSIC_REPORT_FRAME_SIZE];
    write_header_prefix(
        &mut frame,
        NKCP_MSG_FORENSIC_REPORT,
        NKCP_FORENSIC_REPORT_SIZE as u16,
        seq,
    );

    let p = &mut frame[NKCP_HEADER_SIZE..];
    p[0x00..0x04].copy_from_slice(&rep.arena_id.to_le_bytes());
    p[0x04..0x08].copy_from_slice(&rep.verdict.to_le_bytes());
    p[0x08..0x10].copy_from_slice(&rep.exit_code.to_le_bytes());
    p[0x10..0x18].copy_from_slice(&rep.exit_info1.to_le_bytes());
    p[0x18..0x20].copy_from_slice(&rep.exit_info2.to_le_bytes());
    p[0x20..0x28].copy_from_slice(&rep.guest_rip.to_le_bytes());
    p[0x28..0x30].copy_from_slice(&rep.guest_rax.to_le_bytes());
    p[0x30..0x38].copy_from_slice(&rep.tsc_cycles.to_le_bytes());
    p[0x38..0x40].copy_from_slice(&rep.watchdog_fires.to_le_bytes());

    let crc = crc32_ieee_chunks(&[&frame[0..12], &frame[NKCP_HEADER_SIZE..]]);
    frame[12..16].copy_from_slice(&crc.to_le_bytes());
    frame
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NkcpError {
    Truncated,
    TrailingBytes,
    InvalidMagic,
    UnsupportedVersion,
    InvalidPayloadLen,
    CrcMismatch,
    UnknownMsgType,
}

/// Valida y decodifica una trama NKCP v1 exigiendo longitud exacta (`frame.len() == total_len`) y CRC-32 válido.
pub fn validate_frame(frame: &[u8]) -> Result<(NkcpHeader, &[u8]), NkcpError> {
    if frame.len() < NKCP_HEADER_SIZE {
        return Err(NkcpError::Truncated);
    }

    let magic = [frame[0], frame[1], frame[2], frame[3]];
    if magic != NKCP_MAGIC {
        return Err(NkcpError::InvalidMagic);
    }

    let version = frame[4];
    if version != NKCP_VERSION {
        return Err(NkcpError::UnsupportedVersion);
    }

    let msg_type = frame[5];
    let payload_len = u16::from_le_bytes([frame[6], frame[7]]);
    let seq = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
    let crc32 = u32::from_le_bytes([frame[12], frame[13], frame[14], frame[15]]);

    let expected_len = match msg_type {
        NKCP_MSG_BOOT_INFO => NKCP_BOOT_INFO_SIZE as u16,
        NKCP_MSG_FORENSIC_REPORT => NKCP_FORENSIC_REPORT_SIZE as u16,
        _ => return Err(NkcpError::UnknownMsgType),
    };
    if payload_len != expected_len {
        return Err(NkcpError::InvalidPayloadLen);
    }

    let total_len = NKCP_HEADER_SIZE + (payload_len as usize);
    if frame.len() < total_len {
        return Err(NkcpError::Truncated);
    }
    if frame.len() > total_len {
        return Err(NkcpError::TrailingBytes);
    }

    let payload = &frame[NKCP_HEADER_SIZE..total_len];
    let computed = crc32_ieee_chunks(&[&frame[0..12], payload]);
    if computed != crc32 {
        return Err(NkcpError::CrcMismatch);
    }

    Ok((
        NkcpHeader {
            magic,
            version,
            msg_type,
            payload_len,
            seq,
            crc32,
        },
        payload,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee_chunks(&[b"1234", b"56789"]), 0xCBF4_3926);
    }

    #[test]
    fn crc32_streaming_4k_blocks_matches_single_pass() {
        let mut data = [0u8; 10_000];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(73) ^ (i >> 3)) & 0xFF) as u8;
        }
        let single = crc32_ieee(&data);

        let mut state = CRC32_IEEE_INIT;
        for chunk in data.chunks(4096) {
            state = crc32_ieee_update(state, chunk);
        }
        let streamed = crc32_ieee_finalize(state);

        assert_eq!(streamed, single);
    }

    #[test]
    fn encode_and_validate_boot_info() {
        let info = NkcpBootInfo {
            cpu_vendor: *b"AuthenticAMD",
            features: FEAT_SVM | FEAT_NPT | FEAT_LAPIC_WD,
            kernel_pa: 0x0000_0000_0FEF_5000,
            hhdm_offset: 0xFFFF_8000_0000_0000,
        };
        let frame = encode_boot_info(0, &info);
        assert_eq!(frame.len(), 48);

        let (hdr, payload) = validate_frame(&frame).expect("trama BootInfo válida");
        assert_eq!(hdr.magic, NKCP_MAGIC);
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.msg_type, NKCP_MSG_BOOT_INFO);
        assert_eq!(hdr.payload_len, 32);
        assert_eq!(hdr.seq, 0);
        assert_eq!(&payload[0..12], b"AuthenticAMD");
    }

    #[test]
    fn encode_and_validate_forensic_report() {
        let rep = NkcpForensicReport {
            arena_id: ARENA_ID_HOSTILE_IO,
            verdict: VERDICT_RESCUED_OK,
            exit_code: 0x07B,
            exit_info1: 0x02F8_0010,
            exit_info2: 0,
            guest_rip: 0x1008,
            guest_rax: 0x4E,
            tsc_cycles: 14_000,
            watchdog_fires: 0,
        };
        let frame = encode_forensic_report(6, &rep);
        assert_eq!(frame.len(), 80);

        let (hdr, payload) = validate_frame(&frame).expect("trama ForensicReport válida");
        assert_eq!(hdr.msg_type, NKCP_MSG_FORENSIC_REPORT);
        assert_eq!(hdr.payload_len, 64);
        assert_eq!(hdr.seq, 6);
        assert_eq!(
            u32::from_le_bytes(payload[0..4].try_into().unwrap()),
            ARENA_ID_HOSTILE_IO
        );
        assert_eq!(
            u64::from_le_bytes(payload[8..16].try_into().unwrap()),
            0x07B
        );
    }

    #[test]
    fn rejects_bitflip_bad_magic_truncation_and_trailing_bytes() {
        let info = NkcpBootInfo {
            cpu_vendor: *b"AuthenticAMD",
            features: FEAT_SVM,
            kernel_pa: 0x1000,
            hhdm_offset: 0xFFFF_8000_0000_0000,
        };
        let mut frame = encode_boot_info(1, &info);

        frame[20] ^= 0x01;
        assert_eq!(validate_frame(&frame), Err(NkcpError::CrcMismatch));
        frame[20] ^= 0x01;

        frame[0] = b'X';
        assert_eq!(validate_frame(&frame), Err(NkcpError::InvalidMagic));
        frame[0] = b'N';

        assert_eq!(validate_frame(&frame[..47]), Err(NkcpError::Truncated));
        assert_eq!(validate_frame(&frame[..10]), Err(NkcpError::Truncated));

        let mut extended = [0u8; 49];
        extended[..48].copy_from_slice(&frame);
        extended[48] = 0xAA;
        assert_eq!(validate_frame(&extended), Err(NkcpError::TrailingBytes));
    }
}
