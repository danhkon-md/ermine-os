//! Formato binario de cápsulas `.nest` v1 (cabecera de 64 bytes, little-endian explícito).
//!
//! NOTA DE SEGURIDAD (honestidad técnica):
//! Los tres CRC-32/ISO-HDLC IEEE (`header_crc32`, `vellum_crc32`, `payload_crc32`) detectan
//! corrupción accidental o truncado en almacenamiento/transporte; **NO** proveen firma
//! criptográfica ni autenticidad frente a manipulación deliberada.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::path::Path;

use nest_core::crc32_ieee;
use nest_host::kvm::GUEST_STACK_RESERVE;
use nest_host::vellum::{VellumError, VellumManifest};
use nest_host::{official_arena_id, official_arena_name, OFFICIAL_ARENA_MAX_ID};

pub const NEST_MAGIC: [u8; 4] = *b"NST1";
pub const NEST_VERSION: u16 = 1;
pub const NEST_HEADER_SIZE: usize = 64;

pub const MAX_VELLUM_LEN: u32 = 65_536;
pub const MAX_PAYLOAD_LEN: u32 = 16_777_216;
/// Límite estricto anti-DoS de tamaño total de archivo `.nest` (`64 + 65_536 + 16_777_216`).
pub const MAX_NEST_FILE_SIZE: u64 =
    (NEST_HEADER_SIZE as u64) + (MAX_VELLUM_LEN as u64) + (MAX_PAYLOAD_LEN as u64);

/// Cabecera binaria `.nest` v1 (64 bytes exactos, little-endian, cero padding implícito).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NestHeader {
    pub magic: [u8; 4],     // 0x00 ("NST1")
    pub version: u16,       // 0x04 (1)
    pub flags: u16,         // 0x06 (0 en v1)
    pub arena_id: u32,      // 0x08 (!= 0; 1..=9 oficiales, >=10 custom)
    pub vellum_len: u32,    // 0x0C (1..=65536)
    pub payload_len: u32,   // 0x10 (1..=16777216)
    pub vellum_crc32: u32,  // 0x14 (CRC-32 IEEE sobre bytes `.vellum`)
    pub payload_crc32: u32, // 0x18 (CRC-32 IEEE sobre bytes payload)
    pub reserved: [u8; 32], // 0x1C (estrictamente ceros en v1)
    pub header_crc32: u32,  // 0x3C (CRC-32 IEEE sobre 0x00..0x3C)
}

// Verificación estática en tiempo de compilación de todos los offsets exactos de `.nest` v1
const _: () = {
    assert!(size_of::<NestHeader>() == NEST_HEADER_SIZE);
    assert!(offset_of!(NestHeader, magic) == 0x00);
    assert!(offset_of!(NestHeader, version) == 0x04);
    assert!(offset_of!(NestHeader, flags) == 0x06);
    assert!(offset_of!(NestHeader, arena_id) == 0x08);
    assert!(offset_of!(NestHeader, vellum_len) == 0x0C);
    assert!(offset_of!(NestHeader, payload_len) == 0x10);
    assert!(offset_of!(NestHeader, vellum_crc32) == 0x14);
    assert!(offset_of!(NestHeader, payload_crc32) == 0x18);
    assert!(offset_of!(NestHeader, reserved) == 0x1C);
    assert!(offset_of!(NestHeader, header_crc32) == 0x3C);
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NestError {
    Io(String),
    OutputExists(String),
    FileTooLarge { actual: u64, max: u64 },
    Truncated { expected: u64, actual: u64 },
    TrailingBytes { expected: u64, actual: u64 },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u16),
    NonZeroFlags(u16),
    NonZeroReserved,
    InvalidArenaId(u32),
    InvalidVellumLen(u32),
    InvalidPayloadLen(u32),
    HeaderCrcMismatch { expected: u32, actual: u32 },
    VellumCrcMismatch { expected: u32, actual: u32 },
    PayloadCrcMismatch { expected: u32, actual: u32 },
    InvalidUtf8Vellum,
    InvalidVellum(VellumError),
    ArenaIdentityMismatch { arena_id: u32, manifest_arena: String },
    PayloadExceedsStackReserve { payload_len: usize, max_code_len: usize },
}

impl fmt::Display for NestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "error de E/S: {msg}"),
            Self::OutputExists(path) => write!(
                f,
                "el archivo de salida '{path}' ya existe (usa --force para sobrescribir)"
            ),
            Self::FileTooLarge { actual, max } => write!(
                f,
                "archivo .nest excede el límite anti-DoS ({actual} B > {max} B)"
            ),
            Self::Truncated { expected, actual } => write!(
                f,
                "cápsula .nest truncada: esperados {expected} B, disponibles {actual} B"
            ),
            Self::TrailingBytes { expected, actual } => write!(
                f,
                "bytes sobrantes en cápsula .nest: esperados {expected} B, tamaño real {actual} B"
            ),
            Self::InvalidMagic(m) => write!(f, "magic .nest inválido: {m:?} (esperado NST1)"),
            Self::UnsupportedVersion(v) => write!(f, "versión .nest no soportada: {v}"),
            Self::NonZeroFlags(fl) => write!(f, "flags .nest v1 debe ser 0 (recibido {fl:#x})"),
            Self::NonZeroReserved => write!(f, "bytes reservados de cabecera .nest deben ser 0"),
            Self::InvalidArenaId(id) => write!(f, "arena_id inválido: {id} (debe ser != 0)"),
            Self::InvalidVellumLen(n) => write!(
                f,
                "vellum_len fuera de rango: {n} (permitido 1..={MAX_VELLUM_LEN})"
            ),
            Self::InvalidPayloadLen(n) => write!(
                f,
                "payload_len fuera de rango: {n} (permitido 1..={MAX_PAYLOAD_LEN})"
            ),
            Self::HeaderCrcMismatch { expected, actual } => write!(
                f,
                "header_crc32 inválido: cabecera={expected:#010x}, calculado={actual:#010x}"
            ),
            Self::VellumCrcMismatch { expected, actual } => write!(
                f,
                "vellum_crc32 inválido: cabecera={expected:#010x}, calculado={actual:#010x}"
            ),
            Self::PayloadCrcMismatch { expected, actual } => write!(
                f,
                "payload_crc32 inválido: cabecera={expected:#010x}, calculado={actual:#010x}"
            ),
            Self::InvalidUtf8Vellum => write!(f, "sección .vellum no es UTF-8 válido"),
            Self::InvalidVellum(e) => write!(f, "manifiesto .vellum inválido: {e}"),
            Self::ArenaIdentityMismatch {
                arena_id,
                manifest_arena,
            } => write!(
                f,
                "incoherencia de identidad: arena_id={arena_id} no coincide con manifest.arena='{manifest_arena}'"
            ),
            Self::PayloadExceedsStackReserve {
                payload_len,
                max_code_len,
            } => write!(
                f,
                "payload ({payload_len} B) excede el límite seguro de código ({max_code_len} B, reserva de pila {GUEST_STACK_RESERVE} B)"
            ),
        }
    }
}

impl std::error::Error for NestError {}

/// Cápsula `.nest` v1 decodificada y completamente verificada.
#[derive(Clone, Debug)]
pub struct NestPackage {
    pub header: NestHeader,
    pub vellum_raw: String,
    pub manifest: VellumManifest,
    pub payload: Vec<u8>,
}

/// Exige coherencia estricta entre `arena_id` y `manifest.arena`:
/// - `1..=9`: reservados para las 9 arenas oficiales (el nombre debe coincidir exactamente).
/// - `>= 10`: permitidos para payloads personalizados (no pueden usurpar un nombre oficial `1..=9`).
pub fn validate_arena_identity(arena_id: u32, manifest_arena: &str) -> Result<(), NestError> {
    if arena_id == 0 {
        return Err(NestError::InvalidArenaId(0));
    }
    if arena_id <= OFFICIAL_ARENA_MAX_ID {
        let Some(expected_name) = official_arena_name(arena_id) else {
            return Err(NestError::InvalidArenaId(arena_id));
        };
        if manifest_arena != expected_name {
            return Err(NestError::ArenaIdentityMismatch {
                arena_id,
                manifest_arena: manifest_arena.to_string(),
            });
        }
    } else if official_arena_id(manifest_arena).is_some() {
        return Err(NestError::ArenaIdentityMismatch {
            arena_id,
            manifest_arena: manifest_arena.to_string(),
        });
    }
    Ok(())
}

impl NestHeader {
    pub fn encode(&self) -> [u8; NEST_HEADER_SIZE] {
        let mut out = [0u8; NEST_HEADER_SIZE];
        out[0x00..0x04].copy_from_slice(&self.magic);
        out[0x04..0x06].copy_from_slice(&self.version.to_le_bytes());
        out[0x06..0x08].copy_from_slice(&self.flags.to_le_bytes());
        out[0x08..0x0C].copy_from_slice(&self.arena_id.to_le_bytes());
        out[0x0C..0x10].copy_from_slice(&self.vellum_len.to_le_bytes());
        out[0x10..0x14].copy_from_slice(&self.payload_len.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&self.vellum_crc32.to_le_bytes());
        out[0x18..0x1C].copy_from_slice(&self.payload_crc32.to_le_bytes());
        out[0x1C..0x3C].copy_from_slice(&self.reserved);
        let crc = crc32_ieee(&out[0x00..0x3C]);
        out[0x3C..0x40].copy_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8; NEST_HEADER_SIZE]) -> Result<Self, NestError> {
        let magic = [raw[0], raw[1], raw[2], raw[3]];
        if magic != NEST_MAGIC {
            return Err(NestError::InvalidMagic(magic));
        }

        let version = u16::from_le_bytes([raw[0x04], raw[0x05]]);
        if version != NEST_VERSION {
            return Err(NestError::UnsupportedVersion(version));
        }

        let flags = u16::from_le_bytes([raw[0x06], raw[0x07]]);
        if flags != 0 {
            return Err(NestError::NonZeroFlags(flags));
        }

        let arena_id = u32::from_le_bytes([raw[0x08], raw[0x09], raw[0x0A], raw[0x0B]]);
        if arena_id == 0 {
            return Err(NestError::InvalidArenaId(0));
        }

        let vellum_len = u32::from_le_bytes([raw[0x0C], raw[0x0D], raw[0x0E], raw[0x0F]]);
        if vellum_len == 0 || vellum_len > MAX_VELLUM_LEN {
            return Err(NestError::InvalidVellumLen(vellum_len));
        }

        let payload_len = u32::from_le_bytes([raw[0x10], raw[0x11], raw[0x12], raw[0x13]]);
        if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
            return Err(NestError::InvalidPayloadLen(payload_len));
        }

        let vellum_crc32 = u32::from_le_bytes([raw[0x14], raw[0x15], raw[0x16], raw[0x17]]);
        let payload_crc32 = u32::from_le_bytes([raw[0x18], raw[0x19], raw[0x1A], raw[0x1B]]);

        let mut reserved = [0u8; 32];
        reserved.copy_from_slice(&raw[0x1C..0x3C]);
        if reserved.iter().any(|&b| b != 0) {
            return Err(NestError::NonZeroReserved);
        }

        let header_crc32 = u32::from_le_bytes([raw[0x3C], raw[0x3D], raw[0x3E], raw[0x3F]]);
        let computed = crc32_ieee(&raw[0x00..0x3C]);
        if computed != header_crc32 {
            return Err(NestError::HeaderCrcMismatch {
                expected: header_crc32,
                actual: computed,
            });
        }

        Ok(Self {
            magic,
            version,
            flags,
            arena_id,
            vellum_len,
            payload_len,
            vellum_crc32,
            payload_crc32,
            reserved,
            header_crc32,
        })
    }

    pub fn expected_total_size(&self) -> Result<u64, NestError> {
        (NEST_HEADER_SIZE as u64)
            .checked_add(self.vellum_len as u64)
            .and_then(|v| v.checked_add(self.payload_len as u64))
            .ok_or(NestError::FileTooLarge {
                actual: u64::MAX,
                max: MAX_NEST_FILE_SIZE,
            })
    }
}

fn validate_body(
    header: NestHeader,
    vellum_bytes: &[u8],
    payload: Vec<u8>,
) -> Result<NestPackage, NestError> {
    let vellum_crc_calc = crc32_ieee(vellum_bytes);
    if vellum_crc_calc != header.vellum_crc32 {
        return Err(NestError::VellumCrcMismatch {
            expected: header.vellum_crc32,
            actual: vellum_crc_calc,
        });
    }

    let payload_crc_calc = crc32_ieee(&payload);
    if payload_crc_calc != header.payload_crc32 {
        return Err(NestError::PayloadCrcMismatch {
            expected: header.payload_crc32,
            actual: payload_crc_calc,
        });
    }

    let vellum_str =
        std::str::from_utf8(vellum_bytes).map_err(|_| NestError::InvalidUtf8Vellum)?;
    let manifest = VellumManifest::parse(vellum_str).map_err(NestError::InvalidVellum)?;

    validate_arena_identity(header.arena_id, &manifest.arena)?;

    let max_code_len = (manifest.max_mem_bytes as usize).saturating_sub(GUEST_STACK_RESERVE);
    if payload.len() > max_code_len {
        return Err(NestError::PayloadExceedsStackReserve {
            payload_len: payload.len(),
            max_code_len,
        });
    }

    Ok(NestPackage {
        header,
        vellum_raw: vellum_str.to_string(),
        manifest,
        payload,
    })
}

/// Empaqueta un manifiesto `.vellum` y un binario plano en una cápsula `.nest` v1 validada.
pub fn encode_nest(
    vellum_bytes: &[u8],
    payload: &[u8],
    arena_id: u32,
) -> Result<(NestHeader, VellumManifest, Vec<u8>), NestError> {
    if arena_id == 0 {
        return Err(NestError::InvalidArenaId(0));
    }
    let vellum_len = u32::try_from(vellum_bytes.len())
        .map_err(|_| NestError::InvalidVellumLen(u32::MAX))?;
    if vellum_len == 0 || vellum_len > MAX_VELLUM_LEN {
        return Err(NestError::InvalidVellumLen(vellum_len));
    }

    let payload_len = u32::try_from(payload.len())
        .map_err(|_| NestError::InvalidPayloadLen(u32::MAX))?;
    if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
        return Err(NestError::InvalidPayloadLen(payload_len));
    }

    let vellum_str =
        std::str::from_utf8(vellum_bytes).map_err(|_| NestError::InvalidUtf8Vellum)?;
    let manifest = VellumManifest::parse(vellum_str).map_err(NestError::InvalidVellum)?;

    validate_arena_identity(arena_id, &manifest.arena)?;

    let max_code_len = (manifest.max_mem_bytes as usize).saturating_sub(GUEST_STACK_RESERVE);
    if payload.len() > max_code_len {
        return Err(NestError::PayloadExceedsStackReserve {
            payload_len: payload.len(),
            max_code_len,
        });
    }

    let mut header = NestHeader {
        magic: NEST_MAGIC,
        version: NEST_VERSION,
        flags: 0,
        arena_id,
        vellum_len,
        payload_len,
        vellum_crc32: crc32_ieee(vellum_bytes),
        payload_crc32: crc32_ieee(payload),
        reserved: [0u8; 32],
        header_crc32: 0,
    };
    let hdr_bytes = header.encode();
    header.header_crc32 =
        u32::from_le_bytes([hdr_bytes[0x3C], hdr_bytes[0x3D], hdr_bytes[0x3E], hdr_bytes[0x3F]]);

    let total_len = NEST_HEADER_SIZE + vellum_bytes.len() + payload.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(vellum_bytes);
    out.extend_from_slice(payload);

    Ok((header, manifest, out))
}

/// Decodifica y verifica estrictamente una cápsula `.nest` v1 ya cargada en memoria.
pub fn decode_nest_bytes(raw: &[u8]) -> Result<NestPackage, NestError> {
    let actual_len = raw.len() as u64;
    if actual_len > MAX_NEST_FILE_SIZE {
        return Err(NestError::FileTooLarge {
            actual: actual_len,
            max: MAX_NEST_FILE_SIZE,
        });
    }
    if raw.len() < NEST_HEADER_SIZE {
        return Err(NestError::Truncated {
            expected: NEST_HEADER_SIZE as u64,
            actual: actual_len,
        });
    }

    let mut hdr_raw = [0u8; NEST_HEADER_SIZE];
    hdr_raw.copy_from_slice(&raw[..NEST_HEADER_SIZE]);
    let header = NestHeader::decode(&hdr_raw)?;
    let expected = header.expected_total_size()?;

    if actual_len < expected {
        return Err(NestError::Truncated {
            expected,
            actual: actual_len,
        });
    }
    if actual_len > expected {
        return Err(NestError::TrailingBytes {
            expected,
            actual: actual_len,
        });
    }

    let vellum_end = NEST_HEADER_SIZE + (header.vellum_len as usize);
    let vellum_bytes = &raw[NEST_HEADER_SIZE..vellum_end];
    let payload = raw[vellum_end..].to_vec();

    validate_body(header, vellum_bytes, payload)
}

/// Lee y verifica una cápsula `.nest` v1 desde disco con protección anti-DoS por metadatos:
/// 1. Comprueba `metadata.len() <= MAX_NEST_FILE_SIZE` antes de asignar memoria.
/// 2. Lee únicamente los 64 B de cabecera y valida `64 + vellum_len + payload_len == file_len`.
/// 3. Solo entonces asigna y lee el cuerpo exacto (`.vellum` + payload).
pub fn read_and_verify_nest_file(path: &Path) -> Result<NestPackage, NestError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nest_host::OS_O_NONBLOCK)
        .open(path)
        .map_err(|e| NestError::Io(format!("no se pudo abrir '{}': {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| NestError::Io(format!("error leyendo metadatos de '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(NestError::Io(format!(
            "'{}' no es un archivo regular (se rechazan FIFOs, dispositivos y directorios)",
            path.display()
        )));
    }
    let file_len = meta.len();

    if file_len > MAX_NEST_FILE_SIZE {
        return Err(NestError::FileTooLarge {
            actual: file_len,
            max: MAX_NEST_FILE_SIZE,
        });
    }
    if file_len < (NEST_HEADER_SIZE as u64) {
        return Err(NestError::Truncated {
            expected: NEST_HEADER_SIZE as u64,
            actual: file_len,
        });
    }

    let mut hdr_raw = [0u8; NEST_HEADER_SIZE];
    file.read_exact(&mut hdr_raw)
        .map_err(|e| NestError::Io(format!("error leyendo cabecera de '{}': {e}", path.display())))?;
    let header = NestHeader::decode(&hdr_raw)?;
    let expected = header.expected_total_size()?;

    if file_len < expected {
        return Err(NestError::Truncated {
            expected,
            actual: file_len,
        });
    }
    if file_len > expected {
        return Err(NestError::TrailingBytes {
            expected,
            actual: file_len,
        });
    }

    let mut vellum_bytes = vec![0u8; header.vellum_len as usize];
    file.read_exact(&mut vellum_bytes)
        .map_err(|e| NestError::Io(format!("error leyendo sección .vellum de '{}': {e}", path.display())))?;

    let mut payload = vec![0u8; header.payload_len as usize];
    file.read_exact(&mut payload)
        .map_err(|e| NestError::Io(format!("error leyendo payload de '{}': {e}", path.display())))?;

    validate_body(header, &vellum_bytes, payload)
}

/// Escribe un archivo respetando la guarda destructiva `--force` (`create_new(true)` por defecto).
pub fn write_file_guarded(path: &Path, data: &[u8], force: bool) -> Result<(), NestError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                NestError::Io(format!(
                    "no se pudo crear directorio '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }

    let open_res = if force {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    };

    let mut file = match open_res {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(NestError::OutputExists(path.display().to_string()));
        }
        Err(e) => {
            return Err(NestError::Io(format!(
                "no se pudo abrir salida '{}': {e}",
                path.display()
            )));
        }
    };

    file.write_all(data)
        .map_err(|e| NestError::Io(format!("error escribiendo '{}': {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| NestError::Io(format!("error sincronizando '{}': {e}", path.display())))?;
    Ok(())
}
