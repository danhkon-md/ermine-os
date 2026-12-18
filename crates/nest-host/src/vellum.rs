//! Parser y validador estricto de manifiestos de capacidades `.vellum` v1.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::Path;

pub const VELLUM_VERSION: u32 = 1;
pub const MIN_MEM_BYTES: u64 = 4096;
pub const MAX_MEM_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const MIN_TIMEOUT_MS: u64 = 1;
pub const MAX_TIMEOUT_MS: u64 = 5000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CairnAccess {
    None,
    Read,
    ReadWrite,
}

impl CairnAccess {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::ReadWrite => "read_write",
        }
    }

    pub fn allows_read(&self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    pub fn allows_write(&self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Manifiesto de capacidades `.vellum` v1 validado.
///
/// Nota de ejecución en Modo Simbiótico (`/dev/kvm`, Fase 3B):
/// - `allow_io = true` es parseado como booleano válido del esquema v1, pero rechazado en ejecución
///   por `kvm::run_arena_kvm` con `KvmError::UnsupportedCapability("allow_io")`.
/// - `allow_msr = true` es parseado como booleano válido del esquema v1, pero rechazado
///   incondicionalmente (*hard-deny*) por `kvm::run_arena_kvm` con
///   `KvmError::UnsupportedCapability("allow_msr")` hasta que exista una allowlist explícita de MSRs;
///   `KVM_X86_SET_MSR_FILTER` (`DEFAULT_DENY`) se instala siempre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VellumManifest {
    pub version: u32,
    pub name: String,
    pub arena: String,
    pub max_mem_bytes: u64,
    pub timeout_ms: u64,
    pub allow_io: bool,
    pub allow_msr: bool,
    pub cairn_access: CairnAccess,
    pub cairn_object_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VellumError {
    Io(String),
    Syntax { line: usize, detail: String },
    UnknownKey { line: usize, key: String },
    DuplicateKey { line: usize, key: String },
    MissingKey(&'static str),
    InvalidValue { key: &'static str, detail: String },
}

impl fmt::Display for VellumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Syntax { line, detail } => write!(f, "syntax error at line {line}: {detail}"),
            Self::UnknownKey { line, key } => write!(f, "unknown key '{key}' at line {line}"),
            Self::DuplicateKey { line, key } => write!(f, "duplicate key '{key}' at line {line}"),
            Self::MissingKey(key) => write!(f, "missing required key '{key}'"),
            Self::InvalidValue { key, detail } => {
                write!(f, "invalid value for '{key}': {detail}")
            }
        }
    }
}

impl std::error::Error for VellumError {}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &raw[..idx],
            _ => {}
        }
    }
    raw
}

fn parse_quoted_string(val: &str, key: &'static str) -> Result<String, VellumError> {
    let trimmed = val.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return Err(VellumError::InvalidValue {
            key,
            detail: "expected double-quoted string".to_string(),
        });
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if inner.contains('"') || inner.contains('\n') || inner.contains('\r') {
        return Err(VellumError::InvalidValue {
            key,
            detail: "unescaped quote or newline inside string".to_string(),
        });
    }
    Ok(inner.to_string())
}

fn validate_identifier(s: &str, key: &'static str) -> Result<(), VellumError> {
    if s.is_empty() || s.len() > 64 {
        return Err(VellumError::InvalidValue {
            key,
            detail: "identifier length must be 1..=64".to_string(),
        });
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(VellumError::InvalidValue {
            key,
            detail: "identifier must contain only [A-Za-z0-9_-]".to_string(),
        });
    }
    Ok(())
}

fn parse_bool(val: &str, key: &'static str) -> Result<bool, VellumError> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(VellumError::InvalidValue {
            key,
            detail: "expected 'true' or 'false'".to_string(),
        }),
    }
}

impl VellumManifest {
    pub fn from_file(path: &Path) -> Result<Self, VellumError> {
        let content = fs::read_to_string(path)
            .map_err(|e| VellumError::Io(format!("{}: {e}", path.display())))?;
        Self::parse(&content)
    }

    pub fn parse(input: &str) -> Result<Self, VellumError> {
        let mut version: Option<u32> = None;
        let mut name: Option<String> = None;
        let mut arena: Option<String> = None;
        let mut max_mem_bytes: Option<u64> = None;
        let mut timeout_ms: Option<u64> = None;
        let mut allow_io: Option<bool> = None;
        let mut allow_msr: Option<bool> = None;
        let mut cairn_access: Option<CairnAccess> = None;
        let mut cairn_object_id: Option<u64> = None;

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let cleaned = strip_inline_comment(raw_line).trim();
            if cleaned.is_empty() {
                continue;
            }

            let Some((raw_key, raw_val)) = cleaned.split_once('=') else {
                return Err(VellumError::Syntax {
                    line: line_no,
                    detail: "expected 'key = value'".to_string(),
                });
            };

            let key = raw_key.trim();
            let val = raw_val.trim();

            match key {
                "version" => {
                    if version.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let v = val.parse::<u32>().map_err(|_| VellumError::InvalidValue {
                        key: "version",
                        detail: "expected unsigned integer".to_string(),
                    })?;
                    version = Some(v);
                }
                "name" => {
                    if name.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let s = parse_quoted_string(val, "name")?;
                    validate_identifier(&s, "name")?;
                    name = Some(s);
                }
                "arena" => {
                    if arena.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let s = parse_quoted_string(val, "arena")?;
                    validate_identifier(&s, "arena")?;
                    arena = Some(s);
                }
                "max_mem_bytes" => {
                    if max_mem_bytes.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let v = val.parse::<u64>().map_err(|_| VellumError::InvalidValue {
                        key: "max_mem_bytes",
                        detail: "expected unsigned integer".to_string(),
                    })?;
                    max_mem_bytes = Some(v);
                }
                "timeout_ms" => {
                    if timeout_ms.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let v = val.parse::<u64>().map_err(|_| VellumError::InvalidValue {
                        key: "timeout_ms",
                        detail: "expected unsigned integer".to_string(),
                    })?;
                    timeout_ms = Some(v);
                }
                "allow_io" => {
                    if allow_io.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    allow_io = Some(parse_bool(val, "allow_io")?);
                }
                "allow_msr" => {
                    if allow_msr.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    allow_msr = Some(parse_bool(val, "allow_msr")?);
                }
                "cairn_access" => {
                    if cairn_access.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let s = parse_quoted_string(val, "cairn_access")?;
                    let parsed = match s.as_str() {
                        "none" => CairnAccess::None,
                        "read" => CairnAccess::Read,
                        "read_write" => CairnAccess::ReadWrite,
                        _ => {
                            return Err(VellumError::InvalidValue {
                                key: "cairn_access",
                                detail: "expected 'none', 'read', or 'read_write'".to_string(),
                            });
                        }
                    };
                    cairn_access = Some(parsed);
                }
                "cairn_object_id" => {
                    if cairn_object_id.is_some() {
                        return Err(VellumError::DuplicateKey {
                            line: line_no,
                            key: key.to_string(),
                        });
                    }
                    let v = val.parse::<u64>().map_err(|_| VellumError::InvalidValue {
                        key: "cairn_object_id",
                        detail: "expected u64".to_string(),
                    })?;
                    cairn_object_id = Some(v);
                }
                _ => {
                    return Err(VellumError::UnknownKey {
                        line: line_no,
                        key: key.to_string(),
                    });
                }
            }
        }

        let version = version.ok_or(VellumError::MissingKey("version"))?;
        let name = name.ok_or(VellumError::MissingKey("name"))?;
        let arena = arena.ok_or(VellumError::MissingKey("arena"))?;
        let max_mem_bytes = max_mem_bytes.ok_or(VellumError::MissingKey("max_mem_bytes"))?;
        let timeout_ms = timeout_ms.ok_or(VellumError::MissingKey("timeout_ms"))?;
        let allow_io = allow_io.ok_or(VellumError::MissingKey("allow_io"))?;
        let allow_msr = allow_msr.ok_or(VellumError::MissingKey("allow_msr"))?;
        let cairn_access = cairn_access.ok_or(VellumError::MissingKey("cairn_access"))?;
        let cairn_object_id = cairn_object_id.ok_or(VellumError::MissingKey("cairn_object_id"))?;

        if version != VELLUM_VERSION {
            return Err(VellumError::InvalidValue {
                key: "version",
                detail: format!("unsupported version {version}, expected {VELLUM_VERSION}"),
            });
        }
        if !(MIN_MEM_BYTES..=MAX_MEM_BYTES).contains(&max_mem_bytes) || max_mem_bytes % 4096 != 0 {
            return Err(VellumError::InvalidValue {
                key: "max_mem_bytes",
                detail: "must be a 4096-byte multiple in 4096..=16777216".to_string(),
            });
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(VellumError::InvalidValue {
                key: "timeout_ms",
                detail: "must be in 1..=5000".to_string(),
            });
        }
        match cairn_access {
            CairnAccess::None => {
                if cairn_object_id != 0 {
                    return Err(VellumError::InvalidValue {
                        key: "cairn_object_id",
                        detail: "must be 0 when cairn_access = \"none\"".to_string(),
                    });
                }
            }
            CairnAccess::Read | CairnAccess::ReadWrite => {
                if cairn_object_id == 0 {
                    return Err(VellumError::InvalidValue {
                        key: "cairn_object_id",
                        detail: "must be non-zero when cairn_access is 'read' or 'read_write'"
                            .to_string(),
                    });
                }
            }
        }

        Ok(Self {
            version,
            name,
            arena,
            max_mem_bytes,
            timeout_ms,
            allow_io,
            allow_msr,
            cairn_access,
            cairn_object_id,
        })
    }
}
