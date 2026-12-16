//! CLI de `nest-host` — Ejecutor de cápsulas `.vellum` en Modo Simbiótico (`/dev/kvm` + `cairn-store` + `NKCP v1`).

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use nest_host::{run_capsule_suite, CairnPolicyResult};
use nest_core::VERDICT_RESCUED_OK;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let capsules_dir = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("capsules"));
    let cairn_img = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/cairn-host.img"));
    let oriel_out = args
        .get(3)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/oriel-host.bin"));

    println!("============================================================");
    println!("ERMINE // NEST-HOST — FASE 3B (MODO SIMBIOTICO /dev/kvm)");
    println!("============================================================");

    match run_capsule_suite(&capsules_dir, &cairn_img, &oriel_out) {
        Ok(summary) => {
            println!(
                "[HOST] CPU={} FEATURES={:#010x}",
                summary.cpu.vendor_str(),
                summary.cpu.features
            );
            println!(
                "[HOST] Capsules dir: {} ({} manifests)",
                capsules_dir.display(),
                summary.results.len()
            );

            for r in &summary.results {
                let verdict_str = if r.verdict == VERDICT_RESCUED_OK {
                    "RESCUED OK"
                } else {
                    "FAIL"
                };
                let cairn_str = match r.cairn_policy {
                    CairnPolicyResult::Persisted { object_id, bytes } => {
                        format!("CAIRN=WRITTEN(id={object_id}, {bytes}B)")
                    }
                    CairnPolicyResult::DeniedByPolicy { access, object_id } => {
                        format!("CAIRN=DENIED(access={}, id={object_id})", access.as_str())
                    }
                };
                println!(
                    "[KVM] {:<22} ID={} KVM_EXIT={:<2} EXIT={:#05x} INFO1={:#x} INFO2={:#x} RIP={:#x} RAX={:#x} CYCLES={} WD={} {} -> {}",
                    r.manifest.arena,
                    r.arena_id,
                    r.outcome.kvm_exit_reason,
                    r.outcome.exit_code,
                    r.outcome.exit_info1,
                    r.outcome.exit_info2,
                    r.outcome.guest_rip,
                    r.outcome.guest_rax,
                    r.outcome.tsc_cycles,
                    r.outcome.watchdog_fires,
                    cairn_str,
                    verdict_str
                );
            }

            println!(
                "[CAIRN] Remount {} -> status={:?} gen={} entries={} (CRC32 + policy VERIFIED)",
                cairn_img.display(),
                summary.cairn_recovery,
                summary.cairn_generation,
                summary.cairn_entries
            );
            println!(
                "[ORIEL] NKCP v1 emitted {} frames ({} bytes) -> {}",
                summary.nkcp_frames,
                summary.nkcp_bytes,
                oriel_out.display()
            );

            if summary.all_rescued {
                println!("[NEST-HOST] PHASE 3B OK — SYMBIOTIC MODE VERIFIED");
                ExitCode::SUCCESS
            } else {
                eprintln!("[NEST-HOST] ERROR: al menos una cápsula devolvió FAIL");
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("[NEST-HOST] FATAL: {err}");
            ExitCode::FAILURE
        }
    }
}
