//! `eft-cli` — Gestor de cápsulas `.nest` v1 y operaciones Cairn COW para Ermine / NEST.
//!
//! Sin dependencias externas directas en `Cargo.toml` (hereda `libc` transitivamente vía `nest-host`).

#![forbid(unsafe_code)]

pub mod json;
pub mod package;

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::io::Read;
use std::path::{Path, PathBuf};

use cairn_store::{CairnStore, MAX_BLOCKS, MIN_BLOCKS};
use nest_core::{
    NKCP_BOOT_INFO_FRAME_SIZE, NKCP_FORENSIC_REPORT_FRAME_SIZE, VERDICT_RESCUED_OK,
};
use nest_host::cairn_backend::{CairnBackendError, FileBlockDevice};
use nest_host::run_capsule_payload;

use crate::json::json_str;
use crate::package::{
    encode_nest, read_and_verify_nest_file, write_file_guarded, NestError, MAX_PAYLOAD_LEN,
    MAX_VELLUM_LEN,
};

/// Códigos de salida deterministas por clase de fallo (consistentes entre `stderr` y `--json`).
pub const EXIT_OK: u8 = 0;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_NEST_VERIFY: u8 = 3;
pub const EXIT_KVM: u8 = 4;
pub const EXIT_CAIRN: u8 = 5;

/// Identificador de volumen por defecto para `eft cairn init` (`"ERMINE4A"`).
pub const DEFAULT_EFT_VOLUME_ID: u64 = 0x4552_4D49_4E45_3441;

/// Captura de salida estándar/error y código de salida de una invocación CLI de `eft`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutput {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl CliOutput {
    fn ok(stdout: String) -> Self {
        Self {
            exit_code: EXIT_OK,
            stdout,
            stderr: String::new(),
        }
    }

    fn err(exit_code: u8, class: &'static str, msg: impl AsRef<str>, json_mode: bool) -> Self {
        let message = msg.as_ref();
        if json_mode {
            let body = format!(
                "{{\"status\":\"ERROR\",\"exit_code\":{exit_code},\"error_class\":{},\"message\":{}}}\n",
                json_str(class),
                json_str(message)
            );
            Self {
                exit_code,
                stdout: body,
                stderr: String::new(),
            }
        } else {
            Self {
                exit_code,
                stdout: String::new(),
                stderr: format!("[eft:{class}] {message}\n"),
            }
        }
    }
}

fn usage_text() -> &'static str {
    "Uso:\n\
  eft pack --vellum <file> --bin <file> --arena-id <u32> --out <file.nest> [--force] [--json]\n\
  eft verify <file.nest> [--json]\n\
  eft inspect <file.nest> [--json]\n\
  eft run <file.nest> [--cairn <img_path>] [--nkcp-out <file.bin>] [--force] [--json]\n\
  eft cairn init <img_path> --blocks <u32> [--volume-id <u64|0xHEX>] [--force] [--json]\n\
  eft cairn inspect <img_path> [--json]\n\
  eft cairn rollback <img_path> [--json]\n\
\n\
Códigos de salida:\n\
  0  Éxito\n\
  2  Error de uso / argumentos\n\
  3  Error de formato, verificación .nest o E/S de cápsula\n\
  4  Error de ejecución /dev/kvm, capacidad no soportada o veredicto FAIL\n\
  5  Error de almacenamiento Cairn (mount/init/rollback/E/S)\n\
\n\
Nota --nkcp-out:\n\
  Si se omite en `eft run`, no se escribe archivo de captura y `--json` reporta\n\
  \"nkcp_out\": null y \"nkcp_bytes\": 0 como ausencia solicitada (nunca como error de NKCP v1).\n"
}

fn has_json_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

fn parse_u64_auto(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| format!("entero hexadecimal u64 inválido: '{raw}'"))
    } else {
        raw.parse::<u64>()
            .map_err(|_| format!("entero u64 inválido: '{raw}'"))
    }
}

/// Ejecuta la línea de comandos de `eft` sobre `args` (sin `argv[0]`).
pub fn execute_cli(args: &[String]) -> CliOutput {
    let json_mode = has_json_flag(args);
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        if args.is_empty() {
            return CliOutput::err(EXIT_USAGE, "USAGE", usage_text(), json_mode);
        }
        return CliOutput::ok(usage_text().to_string());
    }

    match args[0].as_str() {
        "pack" => cmd_pack(&args[1..], json_mode),
        "verify" => cmd_verify(&args[1..], json_mode),
        "inspect" => cmd_inspect(&args[1..], json_mode),
        "run" => cmd_run(&args[1..], json_mode),
        "cairn" => cmd_cairn(&args[1..], json_mode),
        other => CliOutput::err(
            EXIT_USAGE,
            "USAGE",
            format!("subcomando desconocido '{other}'\n{}", usage_text()),
            json_mode,
        ),
    }
}

/// Lectura acotada anti-DoS para entradas de `eft pack`:
/// 1) Abre el archivo, 2) exige archivo regular (`metadata.is_file()`, rechazando `/dev/zero`, FIFOs o directorios),
/// 3) comprueba `metadata.len() <= max_len` antes de asignar, 4) lee acotadamente con `take(max_len + 1)`.
fn read_bounded_input(path: &Path, max_len: u32, label: &str) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nest_host::OS_O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("no se pudo abrir '{}' ({label}): {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("error leyendo metadatos de '{}' ({label}): {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "'{}' ({label}) no es un archivo regular (se rechazan dispositivos, FIFOs y directorios)",
            path.display()
        ));
    }
    let max_u64 = max_len as u64;
    if meta.len() > max_u64 {
        return Err(format!(
            "'{}' ({label}) excede el límite máximo anti-DoS ({} B > {max_len} B)",
            path.display(),
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("error leyendo '{}' ({label}): {e}", path.display()))?;
    if (buf.len() as u64) > max_u64 {
        return Err(format!(
            "'{}' ({label}) superó el límite máximo ({max_len} B) durante la lectura",
            path.display()
        ));
    }
    Ok(buf)
}

fn cmd_pack(args: &[String], json_mode: bool) -> CliOutput {
    let mut vellum_path: Option<PathBuf> = None;
    let mut bin_path: Option<PathBuf> = None;
    let mut arena_id: Option<u32> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vellum" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --vellum", json_mode);
                };
                vellum_path = Some(PathBuf::from(v));
            }
            "--bin" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --bin", json_mode);
                };
                bin_path = Some(PathBuf::from(v));
            }
            "--arena-id" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --arena-id", json_mode);
                };
                match v.parse::<u32>() {
                    Ok(id) => arena_id = Some(id),
                    Err(_) => {
                        return CliOutput::err(
                            EXIT_USAGE,
                            "USAGE",
                            format!("--arena-id inválido: '{v}'"),
                            json_mode,
                        );
                    }
                }
            }
            "--out" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --out", json_mode);
                };
                out_path = Some(PathBuf::from(v));
            }
            "--force" => force = true,
            "--json" => {}
            other => {
                return CliOutput::err(
                    EXIT_USAGE,
                    "USAGE",
                    format!("argumento inesperado en 'eft pack': '{other}'"),
                    json_mode,
                );
            }
        }
        i += 1;
    }

    let Some(vellum_path) = vellum_path else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta argumento obligatorio --vellum", json_mode);
    };
    let Some(bin_path) = bin_path else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta argumento obligatorio --bin", json_mode);
    };
    let Some(arena_id) = arena_id else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta argumento obligatorio --arena-id", json_mode);
    };
    let Some(out_path) = out_path else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta argumento obligatorio --out", json_mode);
    };

    let vellum_bytes = match read_bounded_input(&vellum_path, MAX_VELLUM_LEN, "--vellum") {
        Ok(b) => b,
        Err(e) => return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e, json_mode),
    };
    let payload = match read_bounded_input(&bin_path, MAX_PAYLOAD_LEN, "--bin") {
        Ok(b) => b,
        Err(e) => return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e, json_mode),
    };

    let (hdr, manifest, blob) = match encode_nest(&vellum_bytes, &payload, arena_id) {
        Ok(v) => v,
        Err(e) => return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e.to_string(), json_mode),
    };

    if let Err(e) = write_file_guarded(&out_path, &blob, force) {
        return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e.to_string(), json_mode);
    }

    if json_mode {
        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"pack\",\"out\":{},\"bytes\":{},\"arena_id\":{},\"name\":{},\"arena\":{},\"vellum_len\":{},\"payload_len\":{},\"header_crc32\":\"{:#010x}\",\"vellum_crc32\":\"{:#010x}\",\"payload_crc32\":\"{:#010x}\"}}\n",
            json_str(&out_path.display().to_string()),
            blob.len(),
            hdr.arena_id,
            json_str(&manifest.name),
            json_str(&manifest.arena),
            hdr.vellum_len,
            hdr.payload_len,
            hdr.header_crc32,
            hdr.vellum_crc32,
            hdr.payload_crc32
        );
        CliOutput::ok(out)
    } else {
        CliOutput::ok(format!(
            "[eft] PACK OK {} ({} B) name={} arena={} arena_id={} hdr_crc={:#010x}\n",
            out_path.display(),
            blob.len(),
            manifest.name,
            manifest.arena,
            hdr.arena_id,
            hdr.header_crc32
        ))
    }
}

fn parse_single_path_arg(
    cmd: &str,
    args: &[String],
    json_mode: bool,
) -> Result<PathBuf, CliOutput> {
    let mut path: Option<PathBuf> = None;
    for arg in args {
        if arg == "--json" {
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliOutput::err(
                EXIT_USAGE,
                "USAGE",
                format!("bandera desconocida en 'eft {cmd}': '{arg}'"),
                json_mode,
            ));
        }
        if path.is_some() {
            return Err(CliOutput::err(
                EXIT_USAGE,
                "USAGE",
                format!("argumento posicional sobrante en 'eft {cmd}': '{arg}'"),
                json_mode,
            ));
        }
        path = Some(PathBuf::from(arg));
    }
    path.ok_or_else(|| {
        CliOutput::err(
            EXIT_USAGE,
            "USAGE",
            format!("falta ruta obligatoria en 'eft {cmd}'"),
            json_mode,
        )
    })
}

fn cmd_verify(args: &[String], json_mode: bool) -> CliOutput {
    let path = match parse_single_path_arg("verify", args, json_mode) {
        Ok(p) => p,
        Err(out) => return out,
    };

    let pkg = match read_and_verify_nest_file(&path) {
        Ok(p) => p,
        Err(e) => return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e.to_string(), json_mode),
    };

    let total_bytes = 64 + (pkg.header.vellum_len as usize) + (pkg.header.payload_len as usize);
    if json_mode {
        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"verify\",\"path\":{},\"valid\":true,\"bytes\":{},\"version\":{},\"arena_id\":{},\"name\":{},\"arena\":{},\"header_crc32\":\"{:#010x}\",\"vellum_crc32\":\"{:#010x}\",\"payload_crc32\":\"{:#010x}\"}}\n",
            json_str(&path.display().to_string()),
            total_bytes,
            pkg.header.version,
            pkg.header.arena_id,
            json_str(&pkg.manifest.name),
            json_str(&pkg.manifest.arena),
            pkg.header.header_crc32,
            pkg.header.vellum_crc32,
            pkg.header.payload_crc32
        );
        CliOutput::ok(out)
    } else {
        CliOutput::ok(format!(
            "[eft] VERIFY OK {} ({} B) v{} arena_id={} name={} arena={} CRCs=OK\n",
            path.display(),
            total_bytes,
            pkg.header.version,
            pkg.header.arena_id,
            pkg.manifest.name,
            pkg.manifest.arena
        ))
    }
}

fn cmd_inspect(args: &[String], json_mode: bool) -> CliOutput {
    let path = match parse_single_path_arg("inspect", args, json_mode) {
        Ok(p) => p,
        Err(out) => return out,
    };

    let pkg = match read_and_verify_nest_file(&path) {
        Ok(p) => p,
        Err(e) => return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e.to_string(), json_mode),
    };

    let h = &pkg.header;
    let m = &pkg.manifest;
    let total_bytes = 64 + (h.vellum_len as usize) + (h.payload_len as usize);

    if json_mode {
        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"inspect\",\"path\":{},\"bytes\":{},\"header\":{{\"magic\":\"NST1\",\"version\":{},\"flags\":{},\"arena_id\":{},\"vellum_len\":{},\"payload_len\":{},\"header_crc32\":\"{:#010x}\",\"vellum_crc32\":\"{:#010x}\",\"payload_crc32\":\"{:#010x}\"}},\"manifest\":{{\"version\":{},\"name\":{},\"arena\":{},\"max_mem_bytes\":{},\"timeout_ms\":{},\"allow_io\":{},\"allow_msr\":{},\"cairn_access\":{},\"cairn_object_id\":{}}}}}\n",
            json_str(&path.display().to_string()),
            total_bytes,
            h.version,
            h.flags,
            h.arena_id,
            h.vellum_len,
            h.payload_len,
            h.header_crc32,
            h.vellum_crc32,
            h.payload_crc32,
            m.version,
            json_str(&m.name),
            json_str(&m.arena),
            m.max_mem_bytes,
            m.timeout_ms,
            m.allow_io,
            m.allow_msr,
            json_str(m.cairn_access.as_str()),
            m.cairn_object_id
        );
        CliOutput::ok(out)
    } else {
        CliOutput::ok(format!(
            "[eft] INSPECT {}\n  format: NST1 v{} flags={} total={} B\n  arena_id={} vellum={} B (crc={:#010x}) payload={} B (crc={:#010x}) hdr_crc={:#010x}\n  manifest: name={} arena={} mem={} B timeout={} ms allow_io={} allow_msr={} cairn={} (obj={})\n",
            path.display(),
            h.version,
            h.flags,
            total_bytes,
            h.arena_id,
            h.vellum_len,
            h.vellum_crc32,
            h.payload_len,
            h.payload_crc32,
            h.header_crc32,
            m.name,
            m.arena,
            m.max_mem_bytes,
            m.timeout_ms,
            m.allow_io,
            m.allow_msr,
            m.cairn_access.as_str(),
            m.cairn_object_id
        ))
    }
}

fn cmd_run(args: &[String], json_mode: bool) -> CliOutput {
    let mut nest_path: Option<PathBuf> = None;
    let mut cairn_path: Option<PathBuf> = None;
    let mut nkcp_out: Option<PathBuf> = None;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cairn" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --cairn", json_mode);
                };
                cairn_path = Some(PathBuf::from(v));
            }
            "--nkcp-out" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --nkcp-out", json_mode);
                };
                nkcp_out = Some(PathBuf::from(v));
            }
            "--force" => force = true,
            "--json" => {}
            other if other.starts_with('-') => {
                return CliOutput::err(
                    EXIT_USAGE,
                    "USAGE",
                    format!("bandera desconocida en 'eft run': '{other}'"),
                    json_mode,
                );
            }
            other => {
                if nest_path.is_some() {
                    return CliOutput::err(
                        EXIT_USAGE,
                        "USAGE",
                        format!("argumento posicional sobrante en 'eft run': '{other}'"),
                        json_mode,
                    );
                }
                nest_path = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }

    let Some(nest_path) = nest_path else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta ruta de cápsula .nest en 'eft run'", json_mode);
    };

    // 1. Verificar estrictamente la cápsula .nest ANTES de tocar KVM o Cairn
    let pkg = match read_and_verify_nest_file(&nest_path) {
        Ok(p) => p,
        Err(e) => return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e.to_string(), json_mode),
    };

    // 2. Comprobación temprana de --nkcp-out sin --force antes de lanzar KVM (y atómica al escribir)
    if let Some(ref out_p) = nkcp_out {
        if !force && out_p.exists() {
            return CliOutput::err(
                EXIT_NEST_VERIFY,
                "NEST_VERIFY",
                NestError::OutputExists(out_p.display().to_string()).to_string(),
                json_mode,
            );
        }
    }

    // 3. Si se pasa --cairn, abrir y montar EXCLUSIVAMENTE un volumen ya existente (sin magia)
    let mut cairn_store = if let Some(ref cpath) = cairn_path {
        let dev = match FileBlockDevice::open(cpath) {
            Ok(d) => d,
            Err(e) => {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!("no se pudo abrir volumen Cairn existente '{}': {e:?}", cpath.display()),
                    json_mode,
                );
            }
        };
        match CairnStore::mount(dev) {
            Ok(s) => Some(s),
            Err(e) => {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!("no se pudo montar volumen Cairn '{}': {e:?}", cpath.display()),
                    json_mode,
                );
            }
        }
    } else {
        None
    };

    // 4. Ejecutar el payload desempaquetado en /dev/kvm respetando el manifiesto .vellum
    let exec = match run_capsule_payload(&pkg.manifest, pkg.header.arena_id, &pkg.payload) {
        Ok(e) => e,
        Err(e) => return CliOutput::err(EXIT_KVM, "KVM", e.to_string(), json_mode),
    };

    // 5. Aplicar estrictamente la política cairn_access si se adjuntó --cairn
    let mut cairn_status = "unused".to_string();
    let mut cairn_new_gen: Option<u64> = None;
    if let Some(ref mut store) = cairn_store {
        if pkg.manifest.cairn_access.allows_write() {
            let mut tx = store.begin_tx();
            if let Err(e) = tx.put(pkg.manifest.cairn_object_id, &exec.report_frame) {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!("cairn tx.put falló para objeto {}: {e:?}", pkg.manifest.cairn_object_id),
                    json_mode,
                );
            }
            match tx.commit() {
                Ok(committed_gen) => {
                    cairn_new_gen = Some(committed_gen);
                    cairn_status = format!("written(id={}, gen={committed_gen})", pkg.manifest.cairn_object_id);
                }
                Err(e) => {
                    return CliOutput::err(
                        EXIT_CAIRN,
                        "CAIRN",
                        format!("cairn tx.commit falló: {e:?}"),
                        json_mode,
                    );
                }
            }
        } else {
            cairn_status = format!(
                "denied(access={}, id={})",
                pkg.manifest.cairn_access.as_str(),
                pkg.manifest.cairn_object_id
            );
        }
    }

    // 6. Emitir captura NKCP v1 de 2 tramas (48 B + 80 B = 128 B exactos) si se pidió --nkcp-out
    let mut nkcp_bytes_written: usize = 0;
    if let Some(ref out_p) = nkcp_out {
        let mut stream = Vec::with_capacity(
            NKCP_BOOT_INFO_FRAME_SIZE + NKCP_FORENSIC_REPORT_FRAME_SIZE,
        );
        stream.extend_from_slice(&exec.boot_frame);
        stream.extend_from_slice(&exec.report_frame);
        if let Err(e) = write_file_guarded(out_p, &stream, force) {
            return CliOutput::err(EXIT_NEST_VERIFY, "NEST_VERIFY", e.to_string(), json_mode);
        }
        nkcp_bytes_written = stream.len();
    }

    let verdict_ok = exec.verdict == VERDICT_RESCUED_OK;
    if !verdict_ok {
        return CliOutput::err(
            EXIT_KVM,
            "KVM",
            format!(
                "veredicto FAIL para '{}' (arena_id={}, exit={:#05x}, rip={:#x}, rax={:#x})",
                pkg.manifest.name,
                exec.arena_id,
                exec.outcome.exit_code,
                exec.outcome.guest_rip,
                exec.outcome.guest_rax
            ),
            json_mode,
        );
    }

    let gen_json = match cairn_new_gen {
        Some(g) => g.to_string(),
        None => "null".to_string(),
    };
    let nkcp_out_json = match &nkcp_out {
        Some(p) => json_str(&p.display().to_string()),
        None => "null".to_string(),
    };

    if json_mode {
        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"run\",\"capsule\":{},\"name\":{},\"arena\":{},\"arena_id\":{},\"verdict\":\"RESCUED_OK\",\"kvm_exit_reason\":{},\"exit_code\":{},\"exit_code_hex\":\"{:#05x}\",\"exit_info1\":{},\"exit_info2\":{},\"guest_rip\":{},\"guest_rax\":{},\"tsc_cycles\":{},\"watchdog_fires\":{},\"cairn_status\":{},\"cairn_generation\":{},\"nkcp_out\":{},\"nkcp_bytes\":{}}}\n",
            json_str(&nest_path.display().to_string()),
            json_str(&pkg.manifest.name),
            json_str(&pkg.manifest.arena),
            exec.arena_id,
            exec.outcome.kvm_exit_reason,
            exec.outcome.exit_code,
            exec.outcome.exit_code,
            exec.outcome.exit_info1,
            exec.outcome.exit_info2,
            exec.outcome.guest_rip,
            exec.outcome.guest_rax,
            exec.outcome.tsc_cycles,
            exec.outcome.watchdog_fires,
            json_str(&cairn_status),
            gen_json,
            nkcp_out_json,
            nkcp_bytes_written
        );
        CliOutput::ok(out)
    } else {
        CliOutput::ok(format!(
            "[eft] RUN OK name={} arena={} id={} EXIT={:#05x} INFO1={:#x} INFO2={:#x} RIP={:#x} RAX={:#x} CYCLES={} WD={} CAIRN={} NKCP={}B\n",
            pkg.manifest.name,
            pkg.manifest.arena,
            exec.arena_id,
            exec.outcome.exit_code,
            exec.outcome.exit_info1,
            exec.outcome.exit_info2,
            exec.outcome.guest_rip,
            exec.outcome.guest_rax,
            exec.outcome.tsc_cycles,
            exec.outcome.watchdog_fires,
            cairn_status,
            nkcp_bytes_written
        ))
    }
}

fn cmd_cairn(args: &[String], json_mode: bool) -> CliOutput {
    if args.is_empty() {
        return CliOutput::err(
            EXIT_USAGE,
            "USAGE",
            "falta subcomando de 'eft cairn' (init | inspect | rollback)",
            json_mode,
        );
    }
    match args[0].as_str() {
        "init" => cmd_cairn_init(&args[1..], json_mode),
        "inspect" => cmd_cairn_inspect(&args[1..], json_mode),
        "rollback" => cmd_cairn_rollback(&args[1..], json_mode),
        other => CliOutput::err(
            EXIT_USAGE,
            "USAGE",
            format!("subcomando desconocido 'eft cairn {other}' (esperado init|inspect|rollback)"),
            json_mode,
        ),
    }
}

fn cmd_cairn_init(args: &[String], json_mode: bool) -> CliOutput {
    let mut img_path: Option<PathBuf> = None;
    let mut blocks: Option<u32> = None;
    let mut volume_id: u64 = DEFAULT_EFT_VOLUME_ID;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--blocks" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --blocks", json_mode);
                };
                match v.parse::<u32>() {
                    Ok(n) => blocks = Some(n),
                    Err(_) => {
                        return CliOutput::err(
                            EXIT_USAGE,
                            "USAGE",
                            format!("--blocks inválido: '{v}'"),
                            json_mode,
                        );
                    }
                }
            }
            "--volume-id" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "USAGE", "falta valor para --volume-id", json_mode);
                };
                match parse_u64_auto(v) {
                    Ok(id) => volume_id = id,
                    Err(e) => return CliOutput::err(EXIT_USAGE, "USAGE", e, json_mode),
                }
            }
            "--force" => force = true,
            "--json" => {}
            other if other.starts_with('-') => {
                return CliOutput::err(
                    EXIT_USAGE,
                    "USAGE",
                    format!("bandera desconocida en 'eft cairn init': '{other}'"),
                    json_mode,
                );
            }
            other => {
                if img_path.is_some() {
                    return CliOutput::err(
                        EXIT_USAGE,
                        "USAGE",
                        format!("argumento posicional sobrante en 'eft cairn init': '{other}'"),
                        json_mode,
                    );
                }
                img_path = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }

    let Some(img_path) = img_path else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta <img_path> en 'eft cairn init'", json_mode);
    };
    let Some(blocks) = blocks else {
        return CliOutput::err(EXIT_USAGE, "USAGE", "falta --blocks <u32> en 'eft cairn init'", json_mode);
    };

    if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&blocks) {
        return CliOutput::err(
            EXIT_CAIRN,
            "CAIRN",
            format!("--blocks fuera de rango ({blocks}): permitido {MIN_BLOCKS}..={MAX_BLOCKS}"),
            json_mode,
        );
    }

    if let Some(parent) = img_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!("error creando directorio '{}': {e}", parent.display()),
                    json_mode,
                );
            }
        }
    }

    // Creación atómica de extremo a extremo sobre un único descriptor File (sin TOCTOU)
    let dev = if force {
        match FileBlockDevice::create(&img_path, blocks) {
            Ok(d) => d,
            Err(e) => {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!("error creando FileBlockDevice '{}': {e:?}", img_path.display()),
                    json_mode,
                );
            }
        }
    } else {
        match FileBlockDevice::create_new(&img_path, blocks) {
            Ok(d) => d,
            Err(CairnBackendError::AlreadyExists) => {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!(
                        "el volumen Cairn '{}' ya existe (usa --force para sobrescribir)",
                        img_path.display()
                    ),
                    json_mode,
                );
            }
            Err(e) => {
                return CliOutput::err(
                    EXIT_CAIRN,
                    "CAIRN",
                    format!("error creando '{}': {e}", img_path.display()),
                    json_mode,
                );
            }
        }
    };
    let store = match CairnStore::format(dev, volume_id) {
        Ok(s) => s,
        Err(e) => {
            if !force {
                let _ = fs::remove_file(&img_path);
            }
            return CliOutput::err(
                EXIT_CAIRN,
                "CAIRN",
                format!("error formateando Cairn: {e:?}"),
                json_mode,
            );
        }
    };

    if json_mode {
        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"cairn_init\",\"path\":{},\"volume_id\":\"{:#018x}\",\"blocks\":{},\"generation\":{},\"active_slot\":{}}}\n",
            json_str(&img_path.display().to_string()),
            store.volume_id(),
            store.block_count(),
            store.active_generation(),
            store.active_slot()
        );
        CliOutput::ok(out)
    } else {
        CliOutput::ok(format!(
            "[eft] CAIRN INIT OK {} blocks={} volume_id={:#018x} gen={} slot={}\n",
            img_path.display(),
            store.block_count(),
            store.volume_id(),
            store.active_generation(),
            store.active_slot()
        ))
    }
}

fn cmd_cairn_inspect(args: &[String], json_mode: bool) -> CliOutput {
    let img_path = match parse_single_path_arg("cairn inspect", args, json_mode) {
        Ok(p) => p,
        Err(out) => return out,
    };

    let dev = match FileBlockDevice::open(&img_path) {
        Ok(d) => d,
        Err(e) => {
            return CliOutput::err(
                EXIT_CAIRN,
                "CAIRN",
                format!("error abriendo '{}': {e:?}", img_path.display()),
                json_mode,
            );
        }
    };
    let store = match CairnStore::mount(dev) {
        Ok(s) => s,
        Err(e) => {
            return CliOutput::err(
                EXIT_CAIRN,
                "CAIRN",
                format!("error montando '{}': {e:?}", img_path.display()),
                json_mode,
            );
        }
    };

    if json_mode {
        let mut entries_json = String::from("[");
        for (idx, e) in store.entries().iter().enumerate() {
            if idx > 0 {
                entries_json.push(',');
            }
            let _ = write!(
                entries_json,
                "{{\"object_id\":{},\"start_block\":{},\"block_count\":{},\"byte_len\":{},\"data_crc32\":\"{:#010x}\"}}",
                e.object_id, e.start_block, e.block_count, e.byte_len, e.data_crc32
            );
        }
        entries_json.push(']');

        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"cairn_inspect\",\"path\":{},\"volume_id\":\"{:#018x}\",\"blocks\":{},\"active_generation\":{},\"active_slot\":{},\"recovery_status\":\"{:?}\",\"entry_count\":{},\"entries\":{}}}\n",
            json_str(&img_path.display().to_string()),
            store.volume_id(),
            store.block_count(),
            store.active_generation(),
            store.active_slot(),
            store.recovery_status(),
            store.entry_count(),
            entries_json
        );
        CliOutput::ok(out)
    } else {
        let mut out = format!(
            "[eft] CAIRN INSPECT {}\n  volume_id={:#018x} blocks={} gen={} slot={} recovery={:?} entries={}\n",
            img_path.display(),
            store.volume_id(),
            store.block_count(),
            store.active_generation(),
            store.active_slot(),
            store.recovery_status(),
            store.entry_count()
        );
        for e in store.entries() {
            let _ = writeln!(
                out,
                "  - object_id={} start_block={} blocks={} byte_len={} crc32={:#010x}",
                e.object_id, e.start_block, e.block_count, e.byte_len, e.data_crc32
            );
        }
        CliOutput::ok(out)
    }
}

fn cmd_cairn_rollback(args: &[String], json_mode: bool) -> CliOutput {
    let img_path = match parse_single_path_arg("cairn rollback", args, json_mode) {
        Ok(p) => p,
        Err(out) => return out,
    };

    let dev = match FileBlockDevice::open(&img_path) {
        Ok(d) => d,
        Err(e) => {
            return CliOutput::err(
                EXIT_CAIRN,
                "CAIRN",
                format!("error abriendo '{}': {e:?}", img_path.display()),
                json_mode,
            );
        }
    };
    let mut store = match CairnStore::mount(dev) {
        Ok(s) => s,
        Err(e) => {
            return CliOutput::err(
                EXIT_CAIRN,
                "CAIRN",
                format!("error montando '{}': {e:?}", img_path.display()),
                json_mode,
            );
        }
    };

    let prev_active_gen = store.active_generation();
    let new_gen = match store.rollback_to_previous_slot() {
        Ok(g) => g,
        Err(e) => {
            return CliOutput::err(
                EXIT_CAIRN,
                "CAIRN",
                format!("rollback rechazado en '{}': {e:?}", img_path.display()),
                json_mode,
            );
        }
    };

    if json_mode {
        let out = format!(
            "{{\"status\":\"OK\",\"command\":\"cairn_rollback\",\"path\":{},\"previous_generation\":{},\"new_generation\":{},\"active_slot\":{},\"entry_count\":{}}}\n",
            json_str(&img_path.display().to_string()),
            prev_active_gen,
            new_gen,
            store.active_slot(),
            store.entry_count()
        );
        CliOutput::ok(out)
    } else {
        CliOutput::ok(format!(
            "[eft] CAIRN ROLLBACK OK {} gen {} -> {} slot={} entries={}\n",
            img_path.display(),
            prev_active_gen,
            new_gen,
            store.active_slot(),
            store.entry_count()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::{
        decode_nest_bytes, MAX_NEST_FILE_SIZE, NEST_HEADER_SIZE,
    };
    use cairn_store::RecoveryStatus;
    use nest_host::resolve_arena;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "eft_cli_{tag}_{}_{nanos}",
            std::process::id()
        ))
    }

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|x| (*x).to_string()).collect()
    }

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn nest_package_roundtrip_bitflips_header_rules_identity_and_antidos() {
        let valid_vellum = br#"
version = 1
name = "cap_clean"
arena = "arena_symbiotic_clean"
max_mem_bytes = 4096
timeout_ms = 50
allow_io = false
allow_msr = false
cairn_access = "read_write"
cairn_object_id = 101
"#;
        let payload = resolve_arena("arena_symbiotic_clean").unwrap().code;

        // Round-trip válido (arena oficial ID 9)
        let (hdr, manifest, blob) = encode_nest(valid_vellum, payload, 9).unwrap();
        assert_eq!(hdr.arena_id, 9);
        assert_eq!(manifest.name, "cap_clean");
        let pkg = decode_nest_bytes(&blob).unwrap();
        assert_eq!(pkg.header, hdr);
        assert_eq!(pkg.payload, payload);

        // Bitflip en cabecera -> HeaderCrcMismatch
        let mut bad_hdr = blob.clone();
        bad_hdr[0x08] ^= 0x01;
        assert!(matches!(
            decode_nest_bytes(&bad_hdr),
            Err(NestError::HeaderCrcMismatch { .. })
        ));

        // Bitflip en sección .vellum -> VellumCrcMismatch
        let mut bad_vel = blob.clone();
        bad_vel[NEST_HEADER_SIZE + 2] ^= 0x01;
        assert!(matches!(
            decode_nest_bytes(&bad_vel),
            Err(NestError::VellumCrcMismatch { .. })
        ));

        // Bitflip en payload -> PayloadCrcMismatch
        let mut bad_pay = blob.clone();
        let last = bad_pay.len() - 1;
        bad_pay[last] ^= 0x01;
        assert!(matches!(
            decode_nest_bytes(&bad_pay),
            Err(NestError::PayloadCrcMismatch { .. })
        ));

        // flags != 0 (con header_crc32 recalculado para aislar la regla)
        let mut bad_flags = blob.clone();
        bad_flags[0x06] = 1;
        let crc = nest_core::crc32_ieee(&bad_flags[0..0x3C]);
        bad_flags[0x3C..0x40].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_nest_bytes(&bad_flags).unwrap_err(), NestError::NonZeroFlags(1));

        // reserved != 0 (con CRC recalculado)
        let mut bad_res = blob.clone();
        bad_res[0x20] = 0xFF;
        let crc = nest_core::crc32_ieee(&bad_res[0..0x3C]);
        bad_res[0x3C..0x40].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_nest_bytes(&bad_res).unwrap_err(), NestError::NonZeroReserved);

        // arena_id == 0 -> InvalidArenaId
        assert_eq!(
            encode_nest(valid_vellum, payload, 0).unwrap_err(),
            NestError::InvalidArenaId(0)
        );

        // Coherencia de identidad: ID oficial 2 con manifest "arena_symbiotic_clean" -> ArenaIdentityMismatch
        assert!(matches!(
            encode_nest(valid_vellum, payload, 2),
            Err(NestError::ArenaIdentityMismatch { arena_id: 2, .. })
        ));
        // Coherencia de identidad: nombre oficial empaquetado con ID custom 42 -> ArenaIdentityMismatch
        assert!(matches!(
            encode_nest(valid_vellum, payload, 42),
            Err(NestError::ArenaIdentityMismatch { arena_id: 42, .. })
        ));

        // Bytes sobrantes y truncado
        let mut with_trailing = blob.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            decode_nest_bytes(&with_trailing),
            Err(NestError::TrailingBytes { .. })
        ));
        assert!(matches!(
            decode_nest_bytes(&blob[..blob.len() - 1]),
            Err(NestError::Truncated { .. })
        ));

        // Manifiesto .vellum inválido
        assert!(matches!(
            encode_nest(b"version = 99\n", payload, 9),
            Err(NestError::InvalidVellum(_))
        ));

        // Payload que invade la reserva de pila (4096 - 256 + 1 = 3841 B)
        let too_big_payload = vec![0x90u8; 4096 - 256 + 1];
        assert!(matches!(
            encode_nest(valid_vellum, &too_big_payload, 9),
            Err(NestError::PayloadExceedsStackReserve { .. })
        ));

        // Anti-DoS: archivo sparse mayor a MAX_NEST_FILE_SIZE rechazado antes de asignar cuerpo
        let sparse_path = unique_tmp_path("antidos_sparse.nest");
        {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&sparse_path)
                .unwrap();
            f.set_len(MAX_NEST_FILE_SIZE + 4096).unwrap();
        }
        assert!(matches!(
            read_and_verify_nest_file(&sparse_path),
            Err(NestError::FileTooLarge { .. })
        ));
        let _ = fs::remove_file(&sparse_path);
    }

    #[test]
    fn cli_exit_codes_json_consistency_force_guards_and_no_cairn_magic() {
        // EXIT_USAGE (2) en stderr y --json
        let u_txt = execute_cli(&s(&["desconocido"]));
        assert_eq!(u_txt.exit_code, EXIT_USAGE);
        assert!(u_txt.stderr.contains("[eft:USAGE]"));
        let u_json = execute_cli(&s(&["desconocido", "--json"]));
        assert_eq!(u_json.exit_code, EXIT_USAGE);
        assert!(u_json.stdout.contains("\"error_class\":\"USAGE\""));
        assert!(u_json.stdout.contains("\"exit_code\":2"));

        // EXIT_NEST_VERIFY (3) en stderr y --json
        let missing_nest = unique_tmp_path("missing.nest");
        let v_txt = execute_cli(&s(&["verify", missing_nest.to_str().unwrap()]));
        assert_eq!(v_txt.exit_code, EXIT_NEST_VERIFY);
        assert!(v_txt.stderr.contains("[eft:NEST_VERIFY]"));
        let v_json = execute_cli(&s(&["verify", missing_nest.to_str().unwrap(), "--json"]));
        assert_eq!(v_json.exit_code, EXIT_NEST_VERIFY);
        assert!(v_json.stdout.contains("\"error_class\":\"NEST_VERIFY\""));
        assert!(v_json.stdout.contains("\"exit_code\":3"));

        // EXIT_KVM (4): allow_io = true en cápsula .nest válida -> UnsupportedCapability
        let vel_io = unique_tmp_path("allow_io.vellum");
        let bin_io = unique_tmp_path("allow_io.bin");
        let nest_io = unique_tmp_path("allow_io.nest");
        fs::write(
            &vel_io,
            "version = 1\nname = \"bad_io\"\narena = \"custom_io\"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = true\nallow_msr = false\ncairn_access = \"none\"\ncairn_object_id = 0\n",
        )
        .unwrap();
        fs::write(&bin_io, &[0xB8, 0x37, 0x13, 0x00, 0x00, 0xF4]).unwrap();
        assert_eq!(
            execute_cli(&s(&[
                "pack",
                "--vellum",
                vel_io.to_str().unwrap(),
                "--bin",
                bin_io.to_str().unwrap(),
                "--arena-id",
                "50",
                "--out",
                nest_io.to_str().unwrap()
            ]))
            .exit_code,
            EXIT_OK
        );
        let kvm_err = execute_cli(&s(&["run", nest_io.to_str().unwrap(), "--json"]));
        assert_eq!(kvm_err.exit_code, EXIT_KVM);
        assert!(kvm_err.stdout.contains("\"error_class\":\"KVM\""));
        assert!(kvm_err.stdout.contains("\"exit_code\":4"));

        // Guarda --force en `eft pack --out`: rechaza sin --force, sobrescribe con --force
        let orig_bytes = fs::read(&nest_io).unwrap();
        let pack_dup = execute_cli(&s(&[
            "pack",
            "--vellum",
            vel_io.to_str().unwrap(),
            "--bin",
            bin_io.to_str().unwrap(),
            "--arena-id",
            "50",
            "--out",
            nest_io.to_str().unwrap(),
        ]));
        assert_eq!(pack_dup.exit_code, EXIT_NEST_VERIFY);
        assert_eq!(fs::read(&nest_io).unwrap(), orig_bytes);
        let pack_force = execute_cli(&s(&[
            "pack",
            "--vellum",
            vel_io.to_str().unwrap(),
            "--bin",
            bin_io.to_str().unwrap(),
            "--arena-id",
            "50",
            "--out",
            nest_io.to_str().unwrap(),
            "--force",
        ]));
        assert_eq!(pack_force.exit_code, EXIT_OK);

        // --cairn sin magia: no existe -> EXIT_CAIRN (5) y jamás crea el archivo
        let nonexistent_cairn = unique_tmp_path("no_magic.img");
        let run_no_cairn = execute_cli(&s(&[
            "run",
            nest_io.to_str().unwrap(),
            "--cairn",
            nonexistent_cairn.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(run_no_cairn.exit_code, EXIT_CAIRN);
        assert!(run_no_cairn.stdout.contains("\"error_class\":\"CAIRN\""));
        assert!(!nonexistent_cairn.exists());

        // Guarda --force en `eft cairn init`
        let img_guard = unique_tmp_path("guard_cairn.img");
        assert_eq!(
            execute_cli(&s(&[
                "cairn",
                "init",
                img_guard.to_str().unwrap(),
                "--blocks",
                "16",
                "--volume-id",
                "0x1111"
            ]))
            .exit_code,
            EXIT_OK
        );
        let init_dup = execute_cli(&s(&[
            "cairn",
            "init",
            img_guard.to_str().unwrap(),
            "--blocks",
            "16",
            "--volume-id",
            "0x2222",
        ]));
        assert_eq!(init_dup.exit_code, EXIT_CAIRN);
        // Volumen original sigue siendo 0x1111 y sin truncar
        assert_eq!(fs::metadata(&img_guard).unwrap().len(), 16 * 4096);
        let insp1 = execute_cli(&s(&["cairn", "inspect", img_guard.to_str().unwrap(), "--json"]));
        assert!(insp1.stdout.contains("0x0000000000001111"));
        // Con --force sí sobrescribe a 0x2222
        assert_eq!(
            execute_cli(&s(&[
                "cairn",
                "init",
                img_guard.to_str().unwrap(),
                "--blocks",
                "16",
                "--volume-id",
                "0x2222",
                "--force"
            ]))
            .exit_code,
            EXIT_OK
        );
        let insp2 = execute_cli(&s(&["cairn", "inspect", img_guard.to_str().unwrap(), "--json"]));
        assert!(insp2.stdout.contains("0x0000000000002222"));

        let _ = fs::remove_file(&vel_io);
        let _ = fs::remove_file(&bin_io);
        let _ = fs::remove_file(&nest_io);
        let _ = fs::remove_file(&img_guard);
    }

    #[test]
    fn integration_eft_cli_pack_verify_run_kvm_cairn_nkcp_and_rollback() {
        let root = workspace_root();
        let tmp_bin1 = unique_tmp_path("clean.bin");
        let tmp_bin2 = unique_tmp_path("clgi.bin");
        let tmp_bin3 = unique_tmp_path("cli.bin");
        let tmp_bin_custom = unique_tmp_path("custom42.bin");
        let tmp_vel_custom = unique_tmp_path("custom42.vellum");

        fs::write(&tmp_bin1, resolve_arena("arena_symbiotic_clean").unwrap().code).unwrap();
        fs::write(&tmp_bin2, resolve_arena("arena_hostile_clgi").unwrap().code).unwrap();
        fs::write(&tmp_bin3, resolve_arena("arena_hostile_cli").unwrap().code).unwrap();
        fs::write(&tmp_bin_custom, &[0xB8, 0x00, 0x4A, 0x00, 0x00, 0xF4]).unwrap();
        fs::write(
            &tmp_vel_custom,
            "version = 1\nname = \"custom_42\"\narena = \"custom_payload\"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = \"none\"\ncairn_object_id = 0\n",
        )
        .unwrap();

        let nest1 = unique_tmp_path("cap1.nest");
        let nest2 = unique_tmp_path("cap2.nest");
        let nest3 = unique_tmp_path("cap3.nest");
        let nest_custom = unique_tmp_path("cap_custom.nest");
        let cairn_img = unique_tmp_path("e2e_cairn.img");
        let nkcp_out = unique_tmp_path("e2e_nkcp.bin");

        // 1. Pack 4 cápsulas reales
        for (vel, bin, id, out) in [
            (
                root.join("capsules/01_symbiotic_clean.vellum"),
                &tmp_bin1,
                "9",
                &nest1,
            ),
            (
                root.join("capsules/05_hostile_clgi.vellum"),
                &tmp_bin2,
                "5",
                &nest2,
            ),
            (
                root.join("capsules/02_hostile_cli.vellum"),
                &tmp_bin3,
                "2",
                &nest3,
            ),
            (tmp_vel_custom.clone(), &tmp_bin_custom, "42", &nest_custom),
        ] {
            let r = execute_cli(&s(&[
                "pack",
                "--vellum",
                vel.to_str().unwrap(),
                "--bin",
                bin.to_str().unwrap(),
                "--arena-id",
                id,
                "--out",
                out.to_str().unwrap(),
                "--json",
            ]));
            assert_eq!(r.exit_code, EXIT_OK, "pack falló: {} {}", r.stdout, r.stderr);
        }

        // 2. Verify & Inspect
        let ver = execute_cli(&s(&["verify", nest1.to_str().unwrap(), "--json"]));
        assert_eq!(ver.exit_code, EXIT_OK);
        assert!(ver.stdout.contains("\"valid\":true"));
        let ins = execute_cli(&s(&["inspect", nest1.to_str().unwrap(), "--json"]));
        assert_eq!(ins.exit_code, EXIT_OK);
        assert!(ins.stdout.contains("\"arena_id\":9"));

        // 3. Cairn init
        let init = execute_cli(&s(&[
            "cairn",
            "init",
            cairn_img.to_str().unwrap(),
            "--blocks",
            "32",
            "--json",
        ]));
        assert_eq!(init.exit_code, EXIT_OK);

        // 4. Run cápsula 1 (read_write, id=101) + --nkcp-out (128 B)
        let r1 = execute_cli(&s(&[
            "run",
            nest1.to_str().unwrap(),
            "--cairn",
            cairn_img.to_str().unwrap(),
            "--nkcp-out",
            nkcp_out.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r1.exit_code, EXIT_OK, "{} {}", r1.stdout, r1.stderr);
        assert!(r1.stdout.contains("\"verdict\":\"RESCUED_OK\""));
        assert!(r1.stdout.contains("\"nkcp_bytes\":128"));
        assert_eq!(fs::metadata(&nkcp_out).unwrap().len(), 128);

        // Guarda --force en --nkcp-out: sin --force debe fallar con EXIT_NEST_VERIFY (3)
        let r1_dup = execute_cli(&s(&[
            "run",
            nest1.to_str().unwrap(),
            "--nkcp-out",
            nkcp_out.to_str().unwrap(),
        ]));
        assert_eq!(r1_dup.exit_code, EXIT_NEST_VERIFY);

        // 5. Run cápsula 2 (read, id=105) -> política deniega escritura, gen sigue en 2
        let r2 = execute_cli(&s(&[
            "run",
            nest2.to_str().unwrap(),
            "--cairn",
            cairn_img.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r2.exit_code, EXIT_OK);
        assert!(r2.stdout.contains("denied(access=read, id=105)"));
        assert!(r2.stdout.contains("\"nkcp_out\":null"));
        assert!(r2.stdout.contains("\"nkcp_bytes\":0"));

        // 6. Run cápsula 3 (read_write, id=102) -> gen 3, objetos 101 y 102
        let r3 = execute_cli(&s(&[
            "run",
            nest3.to_str().unwrap(),
            "--cairn",
            cairn_img.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r3.exit_code, EXIT_OK);
        assert!(r3.stdout.contains("written(id=102, gen=3)"));

        // 7. Cairn inspect -> gen 3, 2 entradas
        let ci = execute_cli(&s(&["cairn", "inspect", cairn_img.to_str().unwrap(), "--json"]));
        assert_eq!(ci.exit_code, EXIT_OK);
        assert!(ci.stdout.contains("\"active_generation\":3"));
        assert!(ci.stdout.contains("\"entry_count\":2"));

        // 8. Cairn rollback -> gen 4, restaura estado gen 2 (101 presente, 102 ausente)
        let rb = execute_cli(&s(&["cairn", "rollback", cairn_img.to_str().unwrap(), "--json"]));
        assert_eq!(rb.exit_code, EXIT_OK);
        assert!(rb.stdout.contains("\"previous_generation\":3"));
        assert!(rb.stdout.contains("\"new_generation\":4"));
        assert!(rb.stdout.contains("\"entry_count\":1"));

        // Remonte frío independiente verificando Clean + CRC32
        let dev = FileBlockDevice::open(&cairn_img).unwrap();
        let mounted = CairnStore::mount(dev).unwrap();
        assert_eq!(mounted.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(mounted.active_generation(), 4);
        assert_eq!(mounted.entries().len(), 1);
        assert!(mounted.get_entry(101).is_some());
        assert!(mounted.get_entry(102).is_none());
        assert!(mounted.get_entry(105).is_none());
        let mut obj101 = [0u8; 80];
        assert_eq!(mounted.read_object(101, &mut obj101).unwrap(), 80);

        // 9. Run cápsula custom arena_id=42 con --nkcp-out --force (sobrescribe a 128 B válidos)
        let rc = execute_cli(&s(&[
            "run",
            nest_custom.to_str().unwrap(),
            "--nkcp-out",
            nkcp_out.to_str().unwrap(),
            "--force",
            "--json",
        ]));
        assert_eq!(rc.exit_code, EXIT_OK);
        assert!(rc.stdout.contains("\"arena_id\":42"));
        assert!(rc.stdout.contains("\"verdict\":\"RESCUED_OK\""));
        assert_eq!(fs::metadata(&nkcp_out).unwrap().len(), 128);

        for p in [
            &tmp_bin1,
            &tmp_bin2,
            &tmp_bin3,
            &tmp_bin_custom,
            &tmp_vel_custom,
            &nest1,
            &nest2,
            &nest3,
            &nest_custom,
            &cairn_img,
            &nkcp_out,
        ] {
            let _ = fs::remove_file(p);
        }
    }

    #[test]
    fn integration_eft_cairn_rollback_same_object_byte_for_byte_cold_remount() {
        let vel_v1 = unique_tmp_path("rb_v1.vellum");
        let vel_v2 = unique_tmp_path("rb_v2.vellum");
        let bin_v1 = unique_tmp_path("rb_v1.bin");
        let bin_v2 = unique_tmp_path("rb_v2.bin");
        let nest_v1 = unique_tmp_path("rb_v1.nest");
        let nest_v2 = unique_tmp_path("rb_v2.nest");
        let nkcp_v1 = unique_tmp_path("rb_nkcp_v1.bin");
        let nkcp_v2 = unique_tmp_path("rb_nkcp_v2.bin");
        let cairn_img = unique_tmp_path("rb_same_obj.img");

        // Dos cápsulas distintas compartiendo el mismo cairn_object_id = 101 (read_write)
        fs::write(
            &vel_v1,
            "version = 1\nname = \"rb_cap_v1\"\narena = \"custom_rb_v1\"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = \"read_write\"\ncairn_object_id = 101\n",
        )
        .unwrap();
        fs::write(
            &vel_v2,
            "version = 1\nname = \"rb_cap_v2\"\narena = \"custom_rb_v2\"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = \"read_write\"\ncairn_object_id = 101\n",
        )
        .unwrap();
        // mov eax, 0x1111_0001; hlt  vs  mov eax, 0x2222_0002; hlt
        fs::write(&bin_v1, &[0xB8, 0x01, 0x00, 0x11, 0x11, 0xF4]).unwrap();
        fs::write(&bin_v2, &[0xB8, 0x02, 0x00, 0x22, 0x22, 0xF4]).unwrap();

        assert_eq!(
            execute_cli(&s(&[
                "pack", "--vellum", vel_v1.to_str().unwrap(),
                "--bin", bin_v1.to_str().unwrap(),
                "--arena-id", "41",
                "--out", nest_v1.to_str().unwrap(),
            ]))
            .exit_code,
            EXIT_OK
        );
        assert_eq!(
            execute_cli(&s(&[
                "pack", "--vellum", vel_v2.to_str().unwrap(),
                "--bin", bin_v2.to_str().unwrap(),
                "--arena-id", "42",
                "--out", nest_v2.to_str().unwrap(),
            ]))
            .exit_code,
            EXIT_OK
        );
        assert_eq!(
            execute_cli(&s(&[
                "cairn", "init", cairn_img.to_str().unwrap(), "--blocks", "32",
            ]))
            .exit_code,
            EXIT_OK
        );

        // 1) Primera escritura bajo object_id = 101 -> guardar copia independiente expected_v1 (80 B)
        let r1 = execute_cli(&s(&[
            "run", nest_v1.to_str().unwrap(),
            "--cairn", cairn_img.to_str().unwrap(),
            "--nkcp-out", nkcp_v1.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r1.exit_code, EXIT_OK, "{} {}", r1.stdout, r1.stderr);
        let raw_v1 = fs::read(&nkcp_v1).unwrap();
        assert_eq!(raw_v1.len(), 128);
        let mut expected_v1 = [0u8; 80];
        expected_v1.copy_from_slice(&raw_v1[48..128]);

        // 2) Sobrescribir el mismo object_id = 101 con segunda ejecución -> expected_v2 (80 B)
        let r2 = execute_cli(&s(&[
            "run", nest_v2.to_str().unwrap(),
            "--cairn", cairn_img.to_str().unwrap(),
            "--nkcp-out", nkcp_v2.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r2.exit_code, EXIT_OK, "{} {}", r2.stdout, r2.stderr);
        let raw_v2 = fs::read(&nkcp_v2).unwrap();
        assert_eq!(raw_v2.len(), 128);
        let mut expected_v2 = [0u8; 80];
        expected_v2.copy_from_slice(&raw_v2[48..128]);
        assert_ne!(expected_v1, expected_v2);

        // Verificar que antes del rollback el objeto 101 contiene expected_v2
        {
            let dev = FileBlockDevice::open(&cairn_img).unwrap();
            let mounted = CairnStore::mount(dev).unwrap();
            let mut before = [0u8; 80];
            assert_eq!(mounted.read_object(101, &mut before).unwrap(), 80);
            assert_eq!(before, expected_v2);
        }

        // 3) Ejecutar `eft cairn rollback`
        let rb = execute_cli(&s(&["cairn", "rollback", cairn_img.to_str().unwrap(), "--json"]));
        assert_eq!(rb.exit_code, EXIT_OK, "{} {}", rb.stdout, rb.stderr);
        assert!(rb.stdout.contains("\"previous_generation\":3"));
        assert!(rb.stdout.contains("\"new_generation\":4"));

        // 4-5) Remonte frío independiente y comparación exacta byte a byte contra expected_v1
        let dev = FileBlockDevice::open(&cairn_img).unwrap();
        let mounted = CairnStore::mount(dev).unwrap();
        assert_eq!(mounted.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(mounted.active_generation(), 4);
        let mut leido = [0u8; 80];
        assert_eq!(mounted.read_object(101, &mut leido).unwrap(), 80);
        assert_eq!(leido, expected_v1);
        assert_ne!(leido, expected_v2);

        for p in [
            &vel_v1, &vel_v2, &bin_v1, &bin_v2, &nest_v1, &nest_v2, &nkcp_v1, &nkcp_v2, &cairn_img,
        ] {
            let _ = fs::remove_file(p);
        }
    }

    #[test]
    fn eft_pack_antidos_rejects_oversized_vellum_sparse_bin_and_special_files() {
        let big_vel = unique_tmp_path("oversized.vellum");
        let small_vel = unique_tmp_path("ok_small.vellum");
        let small_bin = unique_tmp_path("ok_small.bin");
        let big_sparse_bin = unique_tmp_path("oversized_sparse.bin");
        let out_nest = unique_tmp_path("should_not_exist.nest");

        // .vellum > 65_536 B
        fs::write(&big_vel, vec![0x23u8; (MAX_VELLUM_LEN as usize) + 1]).unwrap();
        fs::write(
            &small_vel,
            "version = 1\nname = \"ok\"\narena = \"custom_ok\"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = \"none\"\ncairn_object_id = 0\n",
        )
        .unwrap();
        fs::write(&small_bin, &[0xB8, 0x37, 0x13, 0x00, 0x00, 0xF4]).unwrap();

        // .bin sparse > 16_777_216 B
        {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&big_sparse_bin)
                .unwrap();
            f.set_len((MAX_PAYLOAD_LEN as u64) + 4096).unwrap();
        }

        // 1) .vellum > 65_536 B -> EXIT_NEST_VERIFY (3)
        let r_vel = execute_cli(&s(&[
            "pack", "--vellum", big_vel.to_str().unwrap(),
            "--bin", small_bin.to_str().unwrap(),
            "--arena-id", "60",
            "--out", out_nest.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r_vel.exit_code, EXIT_NEST_VERIFY);
        assert!(r_vel.stdout.contains("\"error_class\":\"NEST_VERIFY\""));
        assert!(!out_nest.exists());

        // 2) .bin sparse > 16_777_216 B -> EXIT_NEST_VERIFY (3) sin leer el cuerpo
        let r_bin = execute_cli(&s(&[
            "pack", "--vellum", small_vel.to_str().unwrap(),
            "--bin", big_sparse_bin.to_str().unwrap(),
            "--arena-id", "60",
            "--out", out_nest.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(r_bin.exit_code, EXIT_NEST_VERIFY);
        assert!(r_bin.stdout.contains("\"error_class\":\"NEST_VERIFY\""));
        assert!(!out_nest.exists());

        // 3) Archivo especial no regular (/dev/zero) -> EXIT_NEST_VERIFY (3) antes de leer
        let r_dev = execute_cli(&s(&[
            "pack", "--vellum", small_vel.to_str().unwrap(),
            "--bin", "/dev/zero",
            "--arena-id", "60",
            "--out", out_nest.to_str().unwrap(),
        ]));
        assert_eq!(r_dev.exit_code, EXIT_NEST_VERIFY);
        assert!(!out_nest.exists());

        // 4) FIFO real sin escritor (mkfifo) -> O_NONBLOCK evita bloqueo en open(2) y rechaza con EXIT_NEST_VERIFY (3)
        let fifo_path = unique_tmp_path("antidos.fifo");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo debe estar disponible en Linux");
        assert!(mkfifo_status.success());

        let r_fifo_pack = execute_cli(&s(&[
            "pack", "--vellum", small_vel.to_str().unwrap(),
            "--bin", fifo_path.to_str().unwrap(),
            "--arena-id", "60",
            "--out", out_nest.to_str().unwrap(),
        ]));
        assert_eq!(r_fifo_pack.exit_code, EXIT_NEST_VERIFY);
        assert!(!out_nest.exists());

        let r_fifo_verify = execute_cli(&s(&["verify", fifo_path.to_str().unwrap()]));
        assert_eq!(r_fifo_verify.exit_code, EXIT_NEST_VERIFY);

        for p in [&big_vel, &small_vel, &small_bin, &big_sparse_bin, &fifo_path] {
            let _ = fs::remove_file(p);
        }
    }

    #[test]
    fn eft_run_rejects_bare_metal_only_arenas_1_and_8_with_exit_kvm() {
        for (id, arena_name) in [(1u32, "arena_clean"), (8u32, "arena_hostile_invd")] {
            let vel = unique_tmp_path(&format!("bm_{id}.vellum"));
            let bin = unique_tmp_path(&format!("bm_{id}.bin"));
            let nest = unique_tmp_path(&format!("bm_{id}.nest"));

            fs::write(
                &vel,
                format!(
                    "version = 1\nname = \"bm_{id}\"\narena = \"{arena_name}\"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = \"none\"\ncairn_object_id = 0\n"
                ),
            )
            .unwrap();
            fs::write(&bin, resolve_arena(arena_name).unwrap().code).unwrap();

            let pk = execute_cli(&s(&[
                "pack", "--vellum", vel.to_str().unwrap(),
                "--bin", bin.to_str().unwrap(),
                "--arena-id", &id.to_string(),
                "--out", nest.to_str().unwrap(),
            ]));
            assert_eq!(pk.exit_code, EXIT_OK);

            let run = execute_cli(&s(&["run", nest.to_str().unwrap(), "--json"]));
            assert_eq!(run.exit_code, EXIT_KVM, "arena_id={id} debe devolver EXIT_KVM (4)");
            assert!(run.stdout.contains("\"error_class\":\"KVM\""));
            assert!(run.stdout.contains("bare_metal_only_arena"));

            for p in [&vel, &bin, &nest] {
                let _ = fs::remove_file(p);
            }
        }
    }
}
