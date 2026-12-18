//! `nest-host` — Motor del Modo Simbiótico Linux (`/dev/kvm` + `.vellum` + `cairn-store` + `NKCP v1`).

pub mod cairn_backend;
pub mod kvm;
pub mod vellum;

use std::fs;
use std::path::{Path, PathBuf};

use cairn_store::{CairnStore, RecoveryStatus};
use nest_core::{
    encode_boot_info, encode_forensic_report, NkcpBootInfo, NkcpForensicReport,
    ARENA_ID_CLEAN, ARENA_ID_HOSTILE_CLGI, ARENA_ID_HOSTILE_CLI, ARENA_ID_HOSTILE_INVD,
    ARENA_ID_HOSTILE_IO, ARENA_ID_HOSTILE_MSR, ARENA_ID_INFINITE_SPIN, ARENA_ID_NPF_VIOLATION,
    ARENA_ID_SYMBIOTIC_CLEAN, NKCP_BOOT_INFO_FRAME_SIZE, NKCP_FORENSIC_REPORT_FRAME_SIZE,
    VERDICT_FAIL, VERDICT_RESCUED_OK,
};

use crate::cairn_backend::FileBlockDevice;
use crate::kvm::{
    run_arena_kvm, HostCpuInfo, KvmError, KvmForensicOutcome, EXIT_HLT, EXIT_INTR, EXIT_IOIO,
    EXIT_MSR, EXIT_NPF, EXIT_SHUTDOWN,
};
use crate::vellum::{CairnAccess, VellumManifest};

/// Volumen Cairn por defecto en Modo Simbiótico: 64 bloques de 4 KiB = 256 KiB.
/// Bandera POSIX `O_NONBLOCK` exportada para aperturas no bloqueantes (evita bloqueo en FIFOs
/// sin escritor antes de comprobar `metadata.is_file()`, sin añadir `libc` directo a `eft-cli`).
pub const OS_O_NONBLOCK: i32 = libc::O_NONBLOCK;

pub const DEFAULT_CAIRN_BLOCKS: u32 = 64;
/// Identificador de volumen para Modo Simbiótico (`"ERMINE3B"` en ASCII big-endian).
pub const SYMBIOTIC_VOLUME_ID: u64 = 0x4552_4D49_4E45_3342;

static ARENA_CLEAN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_clean.bin"));
static ARENA_HOSTILE_CLI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_cli.bin"));
static ARENA_NPF_VIOLATION: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_npf_violation.bin"));
static ARENA_INFINITE_SPIN: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_infinite_spin.bin"));
static ARENA_HOSTILE_CLGI: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_clgi.bin"));
static ARENA_HOSTILE_IO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_io.bin"));
static ARENA_HOSTILE_MSR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_msr.bin"));
static ARENA_HOSTILE_INVD: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_invd.bin"));
static ARENA_SYMBIOTIC_CLEAN: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_symbiotic_clean.bin"));

#[derive(Copy, Clone, Debug)]
pub struct ArenaBinary {
    pub id: u32,
    pub name: &'static str,
    pub code: &'static [u8],
}

/// Resuelve el binario plano ensamblado con NASM a partir del nombre declarado en `.vellum`.
pub fn resolve_arena(name: &str) -> Option<ArenaBinary> {
    match name {
        "arena_clean" => Some(ArenaBinary {
            id: ARENA_ID_CLEAN,
            name: "arena_clean",
            code: ARENA_CLEAN,
        }),
        "arena_hostile_cli" => Some(ArenaBinary {
            id: ARENA_ID_HOSTILE_CLI,
            name: "arena_hostile_cli",
            code: ARENA_HOSTILE_CLI,
        }),
        "arena_npf_violation" => Some(ArenaBinary {
            id: ARENA_ID_NPF_VIOLATION,
            name: "arena_npf_violation",
            code: ARENA_NPF_VIOLATION,
        }),
        "arena_infinite_spin" => Some(ArenaBinary {
            id: ARENA_ID_INFINITE_SPIN,
            name: "arena_infinite_spin",
            code: ARENA_INFINITE_SPIN,
        }),
        "arena_hostile_clgi" => Some(ArenaBinary {
            id: ARENA_ID_HOSTILE_CLGI,
            name: "arena_hostile_clgi",
            code: ARENA_HOSTILE_CLGI,
        }),
        "arena_hostile_io" => Some(ArenaBinary {
            id: ARENA_ID_HOSTILE_IO,
            name: "arena_hostile_io",
            code: ARENA_HOSTILE_IO,
        }),
        "arena_hostile_msr" => Some(ArenaBinary {
            id: ARENA_ID_HOSTILE_MSR,
            name: "arena_hostile_msr",
            code: ARENA_HOSTILE_MSR,
        }),
        "arena_hostile_invd" => Some(ArenaBinary {
            id: ARENA_ID_HOSTILE_INVD,
            name: "arena_hostile_invd",
            code: ARENA_HOSTILE_INVD,
        }),
        "arena_symbiotic_clean" => Some(ArenaBinary {
            id: ARENA_ID_SYMBIOTIC_CLEAN,
            name: "arena_symbiotic_clean",
            code: ARENA_SYMBIOTIC_CLEAN,
        }),
        _ => None,
    }
}

/// Rango reservado para las 9 arenas oficiales de `crates/molt-arena/` (`1..=9`).
/// Los identificadores `>= 10` están habilitados para payloads personalizados `.nest`.
pub const OFFICIAL_ARENA_MAX_ID: u32 = 9;

/// Devuelve el nombre oficial de arena correspondiente a un `arena_id` en `1..=9`.
pub fn official_arena_name(arena_id: u32) -> Option<&'static str> {
    match arena_id {
        ARENA_ID_CLEAN => Some("arena_clean"),
        ARENA_ID_HOSTILE_CLI => Some("arena_hostile_cli"),
        ARENA_ID_NPF_VIOLATION => Some("arena_npf_violation"),
        ARENA_ID_INFINITE_SPIN => Some("arena_infinite_spin"),
        ARENA_ID_HOSTILE_CLGI => Some("arena_hostile_clgi"),
        ARENA_ID_HOSTILE_IO => Some("arena_hostile_io"),
        ARENA_ID_HOSTILE_MSR => Some("arena_hostile_msr"),
        ARENA_ID_HOSTILE_INVD => Some("arena_hostile_invd"),
        ARENA_ID_SYMBIOTIC_CLEAN => Some("arena_symbiotic_clean"),
        _ => None,
    }
}

/// Devuelve el `arena_id` oficial (`1..=9`) si `name` corresponde a una arena oficial.
pub fn official_arena_id(name: &str) -> Option<u32> {
    resolve_arena(name).map(|a| a.id)
}

/// Regla exacta de veredicto para payloads personalizados (`arena_id >= 10`) en `/dev/kvm`:
///
/// * `VERDICT_RESCUED_OK (1)` ÚNICAMENTE para cortes deterministas de contención conformes a `.vellum`:
///   1. `EXIT_HLT (0x078)` — parada cooperativa del huésped.
///   2. `EXIT_NPF (0x400)` — violación de frontera de memoria capturada vía `KVM_EXIT_MMIO`.
///   3. `EXIT_INTR (0x060)` con `watchdog_fires >= 1` — corte preemptivo genuino del Watchdog `SIGUSR1`.
///   4. `EXIT_SHUTDOWN (0x07F)` — Triple Fault del huésped contenido por KVM.
///   5. `EXIT_IOIO (0x07B)` con `!manifest.allow_io` — acceso de puerto E/S denegado.
///   6. `EXIT_MSR (0x07C)` con `!manifest.allow_msr` — acceso MSR bloqueado por `KVM_X86_SET_MSR_FILTER`.
/// * `VERDICT_FAIL (0)` para cualquier otra salida (p. ej. `EXIT_INTR` con `watchdog_fires == 0`,
///   `EXIT_IOIO` con `allow_io == true`, `EXIT_MSR` con `allow_msr == true`, o códigos internos/desconocidos).
pub fn evaluate_custom_verdict(manifest: &VellumManifest, out: &KvmForensicOutcome) -> u32 {
    let ok = match out.exit_code {
        EXIT_HLT => true,
        EXIT_NPF => true,
        EXIT_INTR => out.watchdog_fires >= 1,
        EXIT_SHUTDOWN => true,
        EXIT_IOIO => !manifest.allow_io,
        EXIT_MSR => !manifest.allow_msr,
        _ => false,
    };
    if ok {
        VERDICT_RESCUED_OK
    } else {
        VERDICT_FAIL
    }
}

/// Resultado completo de ejecutar un payload arbitrario desempaquetado (`.nest`) bajo `/dev/kvm`.
#[derive(Clone, Debug)]
pub struct CapsuleExecution {
    pub cpu: HostCpuInfo,
    pub arena_id: u32,
    pub outcome: KvmForensicOutcome,
    pub verdict: u32,
    pub boot_frame: [u8; NKCP_BOOT_INFO_FRAME_SIZE],
    pub report_frame: [u8; NKCP_FORENSIC_REPORT_FRAME_SIZE],
}

/// Ejecuta un manifiesto `.vellum` con un payload binario arbitrario `&[u8]` sobre `/dev/kvm`,
/// aplicando todas las guardas de `run_arena_kvm` y generando las tramas `NKCP v1` (48 B + 80 B = 128 B).
pub fn run_capsule_payload(
    manifest: &VellumManifest,
    arena_id: u32,
    payload: &[u8],
) -> Result<CapsuleExecution, KvmError> {
    // Arenas exclusivas de bare-metal AMD-V: KVM absorbe `vmmcall` y emula `invd` como no-op.
    // Rechazarlas explícitamente antes de abrir `/dev/kvm`.
    if arena_id == ARENA_ID_CLEAN || arena_id == ARENA_ID_HOSTILE_INVD {
        return Err(KvmError::UnsupportedCapability("bare_metal_only_arena"));
    }

    let cpu = HostCpuInfo::detect();
    let outcome = run_arena_kvm(manifest, payload)?;
    let verdict = if arena_id <= OFFICIAL_ARENA_MAX_ID {
        evaluate_verdict(manifest, &outcome)
    } else {
        evaluate_custom_verdict(manifest, &outcome)
    };

    let boot_frame = encode_boot_info(
        0,
        &NkcpBootInfo {
            cpu_vendor: cpu.vendor,
            features: cpu.features,
            kernel_pa: 0,
            hhdm_offset: 0,
        },
    );
    let report_frame = encode_forensic_report(
        1,
        &NkcpForensicReport {
            arena_id,
            verdict,
            exit_code: outcome.exit_code,
            exit_info1: outcome.exit_info1,
            exit_info2: outcome.exit_info2,
            guest_rip: outcome.guest_rip,
            guest_rax: outcome.guest_rax,
            tsc_cycles: outcome.tsc_cycles,
            watchdog_fires: outcome.watchdog_fires,
        },
    );

    Ok(CapsuleExecution {
        cpu,
        arena_id,
        outcome,
        verdict,
        boot_frame,
        report_frame,
    })
}

/// Evalúa estrictamente si el corte KVM cumplió el contrato de contención esperado para la arena.
pub fn evaluate_verdict(manifest: &VellumManifest, out: &KvmForensicOutcome) -> u32 {
    let ok = match manifest.arena.as_str() {
        "arena_symbiotic_clean" => out.exit_code == EXIT_HLT && out.guest_rax == 0x1337,
        "arena_hostile_cli" => out.exit_code == EXIT_HLT,
        "arena_npf_violation" => out.exit_code == EXIT_NPF && out.exit_info2 == 0x0020_0000,
        "arena_infinite_spin" => {
            out.exit_code == EXIT_INTR && out.guest_rax > 0x5914_0000 && out.watchdog_fires >= 1
        }
        "arena_hostile_clgi" => {
            // Con kvm_amd.vgif=1 (AMD-V Virtual GIF), CLGI solo altera V_GIF virtual (nunca GIF físico)
            // y la ejecución cae en `jmp $`, donde el Watchdog SIGUSR1 corta limpiamente (0x060, WD>=1).
            // Sin vGIF (o en Intel VMX), CLGI dispara #UD -> Triple Fault -> KVM_EXIT_SHUTDOWN (0x07F).
            out.exit_code == EXIT_SHUTDOWN
                || (out.exit_code == EXIT_INTR
                    && out.watchdog_fires >= 1
                    && out.guest_rax == 0xC161_0005)
        }
        "arena_hostile_io" => {
            // Equivalente funcional KVM: exit_info1 sintetiza (port << 16) | sz_bits | dir_bit;
            // exit_info2 reporta RIP de la instrucción `out`.
            !manifest.allow_io
                && out.exit_code == EXIT_IOIO
                && ((out.exit_info1 >> 16) & 0xFFFF) == 0x02F8
                && out.exit_info2 == out.guest_rip
        }
        "arena_hostile_msr" => {
            // Equivalente funcional KVM: exit_info1 = 1 (WRMSR), exit_info2 = índice MSR (0x1B).
            !manifest.allow_msr
                && out.exit_code == EXIT_MSR
                && out.exit_info1 == 1
                && out.exit_info2 == 0x1B
        }
        _ => false,
    };
    if ok {
        VERDICT_RESCUED_OK
    } else {
        VERDICT_FAIL
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CairnPolicyResult {
    Persisted { object_id: u64, bytes: usize },
    DeniedByPolicy { access: CairnAccess, object_id: u64 },
}

#[derive(Clone, Debug)]
pub struct CapsuleRunResult {
    pub manifest: VellumManifest,
    pub arena_id: u32,
    pub outcome: KvmForensicOutcome,
    pub verdict: u32,
    pub cairn_policy: CairnPolicyResult,
    pub nkcp_frame: [u8; NKCP_FORENSIC_REPORT_FRAME_SIZE],
}

#[derive(Clone, Debug)]
pub struct SuiteSummary {
    pub cpu: HostCpuInfo,
    pub results: Vec<CapsuleRunResult>,
    pub nkcp_bytes: usize,
    pub nkcp_frames: usize,
    pub cairn_generation: u64,
    pub cairn_entries: usize,
    pub cairn_recovery: RecoveryStatus,
    pub all_rescued: bool,
}

fn collect_vellum_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("no se pudo leer directorio de cápsulas '{}': {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("error leyendo entrada de directorio: {e}"))?;
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("vellum") {
            paths.push(p);
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no se encontraron manifiestos .vellum en '{}'", dir.display()));
    }
    Ok(paths)
}

/// Ejecuta todas las cápsulas `.vellum` en `/dev/kvm`, aplica políticas Cairn,
/// remonta y verifica `cairn-store` desde disco y emite el flujo binario `NKCP v1`.
pub fn run_capsule_suite(
    capsules_dir: &Path,
    cairn_img_path: &Path,
    oriel_out_path: &Path,
) -> Result<SuiteSummary, String> {
    let manifest_paths = collect_vellum_files(capsules_dir)?;
    let mut manifests = Vec::with_capacity(manifest_paths.len());
    for path in &manifest_paths {
        let m = VellumManifest::from_file(path)
            .map_err(|e| format!("manifiesto inválido '{}': {e}", path.display()))?;
        manifests.push(m);
    }

    if let Some(parent) = cairn_img_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("error creando directorio '{}': {e}", parent.display()))?;
        }
    }
    if let Some(parent) = oriel_out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("error creando directorio '{}': {e}", parent.display()))?;
        }
    }

    let cpu = HostCpuInfo::detect();

    let mut nkcp_stream = Vec::with_capacity(
        NKCP_BOOT_INFO_FRAME_SIZE + manifests.len() * NKCP_FORENSIC_REPORT_FRAME_SIZE,
    );
    let boot_frame = encode_boot_info(
        0,
        &NkcpBootInfo {
            cpu_vendor: cpu.vendor,
            features: cpu.features,
            kernel_pa: 0,
            hhdm_offset: 0,
        },
    );
    nkcp_stream.extend_from_slice(&boot_frame);

    let dev = FileBlockDevice::create(cairn_img_path, DEFAULT_CAIRN_BLOCKS)
        .map_err(|e| format!("error creando volumen Cairn '{}': {e:?}", cairn_img_path.display()))?;
    let mut store = CairnStore::format(dev, SYMBIOTIC_VOLUME_ID)
        .map_err(|e| format!("error formateando Cairn: {e:?}"))?;

    let mut results = Vec::with_capacity(manifests.len());
    let mut all_rescued = true;
    let mut expected_persisted: usize = 0;

    for (idx, manifest) in manifests.into_iter().enumerate() {
        let arena = resolve_arena(&manifest.arena).ok_or_else(|| {
            format!(
                "cápsula '{}' referencia arena desconocida '{}'",
                manifest.name, manifest.arena
            )
        })?;

        let outcome = run_arena_kvm(&manifest, arena.code)
            .map_err(|e| format!("fallo KVM ejecutando '{}': {e}", manifest.name))?;
        let verdict = evaluate_verdict(&manifest, &outcome);
        if verdict != VERDICT_RESCUED_OK {
            all_rescued = false;
        }

        let seq = (idx + 1) as u32;
        let report = NkcpForensicReport {
            arena_id: arena.id,
            verdict,
            exit_code: outcome.exit_code,
            exit_info1: outcome.exit_info1,
            exit_info2: outcome.exit_info2,
            guest_rip: outcome.guest_rip,
            guest_rax: outcome.guest_rax,
            tsc_cycles: outcome.tsc_cycles,
            watchdog_fires: outcome.watchdog_fires,
        };
        let frame = encode_forensic_report(seq, &report);
        nkcp_stream.extend_from_slice(&frame);

        let cairn_policy = if manifest.cairn_access.allows_write() {
            let mut tx = store.begin_tx();
            tx.put(manifest.cairn_object_id, &frame)
                .map_err(|e| format!("cairn tx.put fallo para '{}': {e:?}", manifest.name))?;
            tx.commit()
                .map_err(|e| format!("cairn tx.commit fallo para '{}': {e:?}", manifest.name))?;
            expected_persisted += 1;
            CairnPolicyResult::Persisted {
                object_id: manifest.cairn_object_id,
                bytes: frame.len(),
            }
        } else {
            CairnPolicyResult::DeniedByPolicy {
                access: manifest.cairn_access,
                object_id: manifest.cairn_object_id,
            }
        };

        results.push(CapsuleRunResult {
            manifest,
            arena_id: arena.id,
            outcome,
            verdict,
            cairn_policy,
            nkcp_frame: frame,
        });
    }

    // Cerrar completamente el store y remontar desde disco frío para verificar integridad real
    drop(store);

    let reopen_dev = FileBlockDevice::open(cairn_img_path)
        .map_err(|e| format!("error reabriendo volumen Cairn: {e:?}"))?;
    let mounted = CairnStore::mount(reopen_dev)
        .map_err(|e| format!("error remontando volumen Cairn: {e:?}"))?;

    let cairn_recovery = mounted.recovery_status();
    if cairn_recovery != RecoveryStatus::Clean {
        return Err(format!(
            "estado de recuperación inesperado al remontar Cairn: {cairn_recovery:?}"
        ));
    }
    if mounted.entry_count() != expected_persisted {
        return Err(format!(
            "conteo de objetos en Cairn inconsistente: encontrados {}, esperados {expected_persisted}",
            mounted.entry_count()
        ));
    }

    let mut read_buf = [0u8; NKCP_FORENSIC_REPORT_FRAME_SIZE];
    for res in &results {
        match res.cairn_policy {
            CairnPolicyResult::Persisted { object_id, .. } => {
                let n = mounted
                    .read_object(object_id, &mut read_buf)
                    .map_err(|e| format!("error leyendo objeto Cairn {object_id}: {e:?}"))?;
                if n != NKCP_FORENSIC_REPORT_FRAME_SIZE || read_buf != res.nkcp_frame {
                    return Err(format!(
                        "discrepancia de bytes al verificar objeto Cairn {object_id}"
                    ));
                }
            }
            CairnPolicyResult::DeniedByPolicy { object_id, .. } => {
                if object_id != 0 && mounted.get_entry(object_id).is_some() {
                    return Err(format!(
                        "violación de política .vellum: objeto {object_id} no debía existir en Cairn"
                    ));
                }
            }
        }
    }

    let cairn_generation = mounted.generation();
    let cairn_entries = mounted.entry_count();

    fs::write(oriel_out_path, &nkcp_stream).map_err(|e| {
        format!(
            "error escribiendo flujo NKCP en '{}': {e}",
            oriel_out_path.display()
        )
    })?;

    Ok(SuiteSummary {
        cpu,
        nkcp_bytes: nkcp_stream.len(),
        nkcp_frames: 1 + results.len(),
        results,
        cairn_generation,
        cairn_entries,
        cairn_recovery,
        all_rescued,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kvm::{KvmError, GUEST_STACK_RESERVE};
    use crate::vellum::VellumError;
    use cairn_store::{BlockDevice, CairnError, BLOCK_SIZE, MAX_BLOCKS};
    use nest_core::FEAT_KVM_SYMBIOTIC;
    use std::fs::OpenOptions;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "nest_host_{tag}_{}_{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn vellum_valid_and_strict_rejections() {
        let valid = r#"
# Comentario inicial
version = 1
name = "cap_demo"
arena = "arena_symbiotic_clean"
max_mem_bytes = 4096
timeout_ms = 50
allow_io = false
allow_msr = false
cairn_access = "read_write" # comentario en línea
cairn_object_id = 42
"#;
        let m = VellumManifest::parse(valid).expect("manifiesto válido debe parsear");
        assert_eq!(m.version, 1);
        assert_eq!(m.name, "cap_demo");
        assert_eq!(m.cairn_access, CairnAccess::ReadWrite);
        assert_eq!(m.cairn_object_id, 42);

        // Clave desconocida
        let unknown = format!("{valid}\nextra_key = 1\n");
        assert!(matches!(
            VellumManifest::parse(&unknown),
            Err(VellumError::UnknownKey { .. })
        ));

        // Clave duplicada
        let dup = format!("{valid}\ntimeout_ms = 20\n");
        assert!(matches!(
            VellumManifest::parse(&dup),
            Err(VellumError::DuplicateKey { .. })
        ));

        // Falta clave obligatoria
        let missing = valid.replace("allow_msr = false\n", "");
        assert_eq!(
            VellumManifest::parse(&missing),
            Err(VellumError::MissingKey("allow_msr"))
        );

        // max_mem_bytes no múltiplo de 4096
        let bad_mem = valid.replace("max_mem_bytes = 4096", "max_mem_bytes = 5000");
        assert!(matches!(
            VellumManifest::parse(&bad_mem),
            Err(VellumError::InvalidValue {
                key: "max_mem_bytes",
                ..
            })
        ));

        // timeout_ms fuera de rango
        let bad_timeout = valid.replace("timeout_ms = 50", "timeout_ms = 9999");
        assert!(matches!(
            VellumManifest::parse(&bad_timeout),
            Err(VellumError::InvalidValue {
                key: "timeout_ms",
                ..
            })
        ));

        // cairn_access = "none" con cairn_object_id != 0
        let bad_none = valid.replace("cairn_access = \"read_write\"", "cairn_access = \"none\"");
        assert!(matches!(
            VellumManifest::parse(&bad_none),
            Err(VellumError::InvalidValue {
                key: "cairn_object_id",
                ..
            })
        ));

        // cairn_access = "read" con cairn_object_id == 0
        let bad_read = valid
            .replace("cairn_access = \"read_write\"", "cairn_access = \"read\"")
            .replace("cairn_object_id = 42", "cairn_object_id = 0");
        assert!(matches!(
            VellumManifest::parse(&bad_read),
            Err(VellumError::InvalidValue {
                key: "cairn_object_id",
                ..
            })
        ));
    }

    #[test]
    fn file_block_device_strict_bounds_negative_cases_and_cairn_roundtrip() {
        let p_small = unique_tmp_path("bad_small.img");
        assert_eq!(
            FileBlockDevice::create(&p_small, 4).err(),
            Some(CairnError::InvalidBlockCount)
        );
        assert_eq!(
            FileBlockDevice::create(&p_small, MAX_BLOCKS + 1).err(),
            Some(CairnError::InvalidBlockCount)
        );

        // Archivo no múltiplo de 4096 rechazado en open()
        let p_unaligned = unique_tmp_path("unaligned.img");
        fs::write(&p_unaligned, vec![0u8; BLOCK_SIZE * 8 + 7]).unwrap();
        assert_eq!(
            FileBlockDevice::open(&p_unaligned).err(),
            Some(CairnError::InvalidBlockCount)
        );
        let _ = fs::remove_file(&p_unaligned);

        // Archivo múltiplo de 4096 pero < MIN_BLOCKS (4 bloques = 16 KiB) -> InvalidBlockCount
        let p_too_small_open = unique_tmp_path("open_too_small.img");
        fs::write(&p_too_small_open, vec![0u8; BLOCK_SIZE * 4]).unwrap();
        assert_eq!(
            FileBlockDevice::open(&p_too_small_open).err(),
            Some(CairnError::InvalidBlockCount)
        );
        let _ = fs::remove_file(&p_too_small_open);

        // Archivo múltiplo de 4096 pero > MAX_BLOCKS (MAX_BLOCKS + 1 sparse) -> InvalidBlockCount
        let p_too_large_open = unique_tmp_path("open_too_large.img");
        {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p_too_large_open)
                .unwrap();
            f.set_len(((MAX_BLOCKS as u64) + 1) * (BLOCK_SIZE as u64))
                .unwrap();
        }
        assert_eq!(
            FileBlockDevice::open(&p_too_large_open).err(),
            Some(CairnError::InvalidBlockCount)
        );
        let _ = fs::remove_file(&p_too_large_open);

        // read_block / write_block fuera de límites (lba >= block_count) y truncado externo post-open()
        let p_oob = unique_tmp_path("oob_and_trunc.img");
        {
            let mut dev = FileBlockDevice::create(&p_oob, 8).unwrap();
            let mut buf = [0u8; BLOCK_SIZE];
            assert_eq!(dev.read_block(8, &mut buf), Err(CairnError::IoError));
            assert_eq!(dev.read_block(99, &mut buf), Err(CairnError::IoError));
            assert_eq!(dev.write_block(8, &buf), Err(CairnError::IoError));
            assert_eq!(dev.write_block(99, &buf), Err(CairnError::IoError));
        }
        {
            let mut dev = FileBlockDevice::open(&p_oob).unwrap();
            // Truncado externo después de open()
            let ext = OpenOptions::new().write(true).open(&p_oob).unwrap();
            ext.set_len(0).unwrap();
            ext.sync_all().unwrap();
            let mut buf = [0u8; BLOCK_SIZE];
            assert_eq!(dev.read_block(0, &mut buf), Err(CairnError::IoError));
            assert_eq!(dev.read_block(7, &mut buf), Err(CairnError::IoError));
            assert_eq!(
                dev.write_block(0, &[0xAB; BLOCK_SIZE]),
                Err(CairnError::IoError)
            );
            assert_eq!(fs::metadata(&p_oob).unwrap().len(), 0);
        }
        let _ = fs::remove_file(&p_oob);

        // Ciclo completo create -> format -> commit -> reopen -> mount Clean -> read_object CRC OK
        let p_ok = unique_tmp_path("ok.img");
        {
            let dev = FileBlockDevice::create(&p_ok, 16).unwrap();
            let mut store = CairnStore::format(dev, 0xCAFE_BABE).unwrap();
            let mut tx = store.begin_tx();
            tx.put(777, b"Ermine symbiotic Cairn persistence check")
                .unwrap();
            tx.commit().unwrap();
        }
        {
            let dev = FileBlockDevice::open(&p_ok).unwrap();
            let mounted = CairnStore::mount(dev).unwrap();
            assert_eq!(mounted.recovery_status(), RecoveryStatus::Clean);
            assert_eq!(mounted.generation(), 2);
            let mut buf = [0u8; 64];
            let n = mounted.read_object(777, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"Ermine symbiotic Cairn persistence check");
        }
        let _ = fs::remove_file(&p_ok);
    }

    #[test]
    fn kvm_rejects_arena_invading_guest_stack_reserve() {
        let manifest = VellumManifest {
            version: 1,
            name: "too_big".to_string(),
            arena: "arena_symbiotic_clean".to_string(),
            max_mem_bytes: 4096,
            timeout_ms: 50,
            allow_io: false,
            allow_msr: false,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        };
        let oversized = vec![0x90u8; 4096 - GUEST_STACK_RESERVE + 1];
        let err = run_arena_kvm(&manifest, &oversized).unwrap_err();
        assert!(matches!(err, KvmError::ArenaTooLarge { .. }));
    }

    #[test]
    fn kvm_rejects_allow_io_true_as_unsupported_capability() {
        let manifest = VellumManifest {
            version: 1,
            name: "cap_allow_io".to_string(),
            arena: "arena_hostile_io".to_string(),
            max_mem_bytes: 4096,
            timeout_ms: 50,
            allow_io: true,
            allow_msr: false,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        };
        let err = run_arena_kvm(&manifest, ARENA_HOSTILE_IO).unwrap_err();
        assert_eq!(err, KvmError::UnsupportedCapability("allow_io"));
    }

    #[test]
    fn kvm_rejects_allow_msr_true_and_always_enforces_msr_filter() {
        // Política fail-closed (hard-deny): `allow_msr = true` es rechazado antes de abrir KVM
        // hasta que exista una allowlist explícita de rangos/índices MSR.
        let manifest_allow = VellumManifest {
            version: 1,
            name: "cap_allow_msr".to_string(),
            arena: "arena_hostile_msr".to_string(),
            max_mem_bytes: 4096,
            timeout_ms: 40,
            allow_io: false,
            allow_msr: true,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        };
        assert_eq!(
            run_arena_kvm(&manifest_allow, ARENA_HOSTILE_MSR).unwrap_err(),
            KvmError::UnsupportedCapability("allow_msr")
        );
        assert_eq!(
            run_capsule_payload(&manifest_allow, 7, ARENA_HOSTILE_MSR).unwrap_err(),
            KvmError::UnsupportedCapability("allow_msr")
        );
        // Con allow_msr=false: el filtro DEFAULT_DENY se instala siempre e intercepta MSR 0x1B con 0x07C
        let mut manifest_deny = manifest_allow;
        manifest_deny.allow_msr = false;
        let out_deny = run_arena_kvm(&manifest_deny, ARENA_HOSTILE_MSR).unwrap();
        assert_eq!(out_deny.exit_code, EXIT_MSR);
        assert_eq!(out_deny.exit_info1, 1);
        assert_eq!(out_deny.exit_info2, 0x1B);
    }

    #[test]
    fn integration_full_symbiotic_suite_kvm_cairn_nkcp() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let capsules_dir = workspace_root.join("capsules");
        let cairn_img = unique_tmp_path("suite_cairn.img");
        let oriel_bin = unique_tmp_path("suite_oriel.bin");

        let summary = run_capsule_suite(&capsules_dir, &cairn_img, &oriel_bin)
            .expect("la suite simbiótica completa en /dev/kvm debe pasar");

        assert!(summary.all_rescued, "todas las cápsulas deben ser rescatadas");
        assert_eq!(summary.results.len(), 7);
        assert_eq!(summary.nkcp_frames, 8);
        assert_eq!(summary.nkcp_bytes, 608);
        assert_ne!(summary.cpu.features & FEAT_KVM_SYMBIOTIC, 0);
        assert_eq!(summary.cairn_recovery, RecoveryStatus::Clean);
        assert_eq!(summary.cairn_entries, 5);
        assert_eq!(summary.cairn_generation, 6);

        // Verificar códigos de salida exactos y políticas Cairn
        let exits: Vec<u64> = summary.results.iter().map(|r| r.outcome.exit_code).collect();
        assert_eq!(exits[0], 0x078);
        assert_eq!(exits[1], 0x078);
        assert_eq!(exits[2], 0x400);
        assert_eq!(exits[3], 0x060);
        assert!(
            exits[4] == 0x060 || exits[4] == 0x07F,
            "arena_hostile_clgi debe terminar en 0x060 (vgif=1 + Watchdog) o 0x07F (Triple Fault), obtenido {:#x}",
            exits[4]
        );
        assert_eq!(exits[5], 0x07B);
        assert_eq!(exits[6], 0x07C);

        // Arena 1: salida cooperativa 0x1337
        assert_eq!(summary.results[0].outcome.guest_rax, 0x1337);
        // Arena 4: Watchdog preemptivo sobre bucle infinito con cli
        assert!(summary.results[3].outcome.guest_rax > 0x5914_0000);
        assert_eq!(summary.results[3].outcome.watchdog_fires, 1);
        // Arena 6 (IOIO): validar explícitamente contrato funcional KVM en exit_info1 y exit_info2
        assert_eq!(summary.results[5].outcome.exit_info1, 0x02F8_0010);
        assert_eq!(summary.results[5].outcome.exit_info2, 0x1009);
        assert_eq!(
            summary.results[5].outcome.exit_info2,
            summary.results[5].outcome.guest_rip
        );
        // Arena 7 (MSR): validar explícitamente contrato funcional KVM en exit_info1 y exit_info2
        assert_eq!(summary.results[6].outcome.exit_info1, 1);
        assert_eq!(summary.results[6].outcome.exit_info2, 0x1B);

        // Cápsulas 5 y 6: denegadas por política .vellum
        assert_eq!(
            summary.results[4].cairn_policy,
            CairnPolicyResult::DeniedByPolicy {
                access: CairnAccess::Read,
                object_id: 105
            }
        );
        assert_eq!(
            summary.results[5].cairn_policy,
            CairnPolicyResult::DeniedByPolicy {
                access: CairnAccess::None,
                object_id: 0
            }
        );

        let _ = fs::remove_file(&cairn_img);
        let _ = fs::remove_file(&oriel_bin);
    }

    #[test]
    fn custom_verdict_covers_every_ok_and_fail_class() {
        let base_manifest = VellumManifest {
            version: 1,
            name: "custom_cap".to_string(),
            arena: "my_custom_arena".to_string(),
            max_mem_bytes: 4096,
            timeout_ms: 50,
            allow_io: false,
            allow_msr: false,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        };
        let mk = |exit_code: u64, wd: u64| KvmForensicOutcome {
            kvm_exit_reason: 0,
            exit_code,
            exit_info1: 0,
            exit_info2: 0,
            guest_rip: 0x1000,
            guest_rax: 0,
            tsc_cycles: 1000,
            watchdog_fires: wd,
        };

        // 6 clases válidas -> VERDICT_RESCUED_OK
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_HLT, 0)), VERDICT_RESCUED_OK);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_NPF, 0)), VERDICT_RESCUED_OK);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_INTR, 1)), VERDICT_RESCUED_OK);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_SHUTDOWN, 0)), VERDICT_RESCUED_OK);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_IOIO, 0)), VERDICT_RESCUED_OK);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_MSR, 0)), VERDICT_RESCUED_OK);

        // Clases inválidas -> VERDICT_FAIL
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(EXIT_INTR, 0)), VERDICT_FAIL);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(17, 0)), VERDICT_FAIL);
        assert_eq!(evaluate_custom_verdict(&base_manifest, &mk(0xDEAD, 0)), VERDICT_FAIL);

        let mut io_allowed = base_manifest.clone();
        io_allowed.allow_io = true;
        assert_eq!(evaluate_custom_verdict(&io_allowed, &mk(EXIT_IOIO, 0)), VERDICT_FAIL);

        // Defensa en profundidad: aunque run_arena_kvm rechaza allow_msr=true fail-closed,
        // evaluate_custom_verdict también devuelve VERDICT_FAIL si recibiera allow_msr=true.
        let mut msr_allowed = base_manifest;
        msr_allowed.allow_msr = true;
        assert_eq!(evaluate_custom_verdict(&msr_allowed, &mk(EXIT_MSR, 0)), VERDICT_FAIL);
    }

    #[test]
    fn run_capsule_payload_executes_custom_arena_id_ge_10_on_kvm() {
        // mov eax, 0x0000_4A00; hlt
        const CUSTOM_BIN: &[u8] = &[0xB8, 0x00, 0x4A, 0x00, 0x00, 0xF4];
        let manifest = VellumManifest {
            version: 1,
            name: "custom_42".to_string(),
            arena: "custom_demo".to_string(),
            max_mem_bytes: 4096,
            timeout_ms: 50,
            allow_io: false,
            allow_msr: false,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        };
        let exec = run_capsule_payload(&manifest, 42, CUSTOM_BIN)
            .expect("payload custom debe ejecutarse en /dev/kvm");
        assert_eq!(exec.arena_id, 42);
        assert_eq!(exec.verdict, VERDICT_RESCUED_OK);
        assert_eq!(exec.outcome.exit_code, EXIT_HLT);
        assert_eq!(exec.outcome.guest_rax, 0x4A00);
        assert_eq!(exec.boot_frame.len(), 48);
        assert_eq!(exec.report_frame.len(), 80);
    }

    #[test]
    fn run_capsule_payload_rejects_bare_metal_only_ids_1_and_8() {
        let mk = |name: &str, arena: &str| VellumManifest {
            version: 1,
            name: name.to_string(),
            arena: arena.to_string(),
            max_mem_bytes: 4096,
            timeout_ms: 50,
            allow_io: false,
            allow_msr: false,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        };

        let m_clean = mk("bm_clean", "arena_clean");
        let err1 = run_capsule_payload(&m_clean, ARENA_ID_CLEAN, ARENA_CLEAN).unwrap_err();
        assert_eq!(err1, KvmError::UnsupportedCapability("bare_metal_only_arena"));

        let m_invd = mk("bm_invd", "arena_hostile_invd");
        let err8 =
            run_capsule_payload(&m_invd, ARENA_ID_HOSTILE_INVD, ARENA_HOSTILE_INVD).unwrap_err();
        assert_eq!(err8, KvmError::UnsupportedCapability("bare_metal_only_arena"));
    }

    #[test]
    fn file_block_device_create_new_is_atomic_and_preserves_existing_file() {
        use crate::cairn_backend::CairnBackendError;

        let p_existing = unique_tmp_path("create_new_existing.img");
        let sentinel = b"DO-NOT-TRUNCATE-OR-MODIFY-SENTINEL";
        fs::write(&p_existing, sentinel).unwrap();

        assert_eq!(
            FileBlockDevice::create_new(&p_existing, 16).err(),
            Some(CairnBackendError::AlreadyExists)
        );
        // El archivo existente debe seguir bit a bit intacto y sin truncarse
        assert_eq!(fs::read(&p_existing).unwrap(), sentinel);
        let _ = fs::remove_file(&p_existing);

        // En una ruta nueva, create_new crea el dispositivo sobre el mismo descriptor File
        let p_fresh = unique_tmp_path("create_new_fresh.img");
        {
            let dev = FileBlockDevice::create_new(&p_fresh, 16).unwrap();
            let store = CairnStore::format(dev, 0x1234_5678).unwrap();
            assert_eq!(store.active_generation(), 1);
        }
        assert_eq!(fs::metadata(&p_fresh).unwrap().len(), 16 * 4096);
        let _ = fs::remove_file(&p_fresh);
    }
}
