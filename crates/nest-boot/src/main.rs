#![no_std]
#![no_main]

mod arch;
mod limine;
mod serial;

use core::fmt::Write;
use core::panic::PanicInfo;

use arch::x86_64::apic;
use arch::x86_64::cpuid::CpuInfo;
use arch::x86_64::gdt;
use arch::x86_64::idt;
use arch::x86_64::nest_halt;
use arch::x86_64::svm::{
    vmexit_name, Kaishakunin, VMEXIT_CLGI, VMEXIT_HLT, VMEXIT_INTR, VMEXIT_INVD, VMEXIT_IOIO,
    VMEXIT_MSR, VMEXIT_NPF, VMEXIT_VMMCALL,
};
use nest_core::{
    encode_boot_info, encode_forensic_report, NkcpBootInfo, NkcpForensicReport, ARENA_ID_CLEAN,
    ARENA_ID_HOSTILE_CLGI, ARENA_ID_HOSTILE_CLI, ARENA_ID_HOSTILE_INVD, ARENA_ID_HOSTILE_IO,
    ARENA_ID_HOSTILE_MSR, ARENA_ID_INFINITE_SPIN, ARENA_ID_NPF_VIOLATION, FEAT_LAPIC_WD, FEAT_NPT,
    FEAT_SVM, FEAT_VMX, VERDICT_FAIL, VERDICT_RESCUED_OK,
};
use serial::{Com1, Com2, COM2_PORT};

const ARENA_CLEAN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_clean.bin"));
const ARENA_HOSTILE_CLI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_cli.bin"));
const ARENA_NPF_VIOLATION: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_npf_violation.bin"));
const ARENA_INFINITE_SPIN: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_infinite_spin.bin"));
const ARENA_HOSTILE_CLGI: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_clgi.bin"));
const ARENA_HOSTILE_IO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_io.bin"));
const ARENA_HOSTILE_MSR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_msr.bin"));
const ARENA_HOSTILE_INVD: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_invd.bin"));

const SPIN_SEED_RAX: u64 = 0x5914_0000;

struct ArenaSpec {
    id: u32,
    name: &'static str,
    code: &'static [u8],
    expected_exit: u64,
    expected_rax: Option<u64>,
    min_rax_exclusive: Option<u64>,
    expected_exitinfo1: Option<u64>,
    expected_io_port: Option<u16>,
    expected_exitinfo2: Option<u64>,
    expect_watchdog: bool,
}

#[no_mangle]
pub extern "C" fn nest_main() -> ! {
    let mut com1 = Com1::init();
    let com2 = Com2::init();

    let _ = writeln!(
        com1,
        "ERMINE // NEST — FASE 2C (KAISHAKUNIN HARDENED: IOPM/MSRPM + GDT/IST + PIT)"
    );
    let _ = writeln!(
        com1,
        "[LIMINE] Base revision 3: {}",
        if limine::base_revision_supported() {
            "OK"
        } else {
            "UNSUPPORTED"
        }
    );

    let cpu = CpuInfo::detect();
    let _ = writeln!(com1, "[CPU] Vendor        : {}", cpu.vendor_str());
    let _ = writeln!(
        com1,
        "[CPU] AMD-V (SVM)   : {}",
        if cpu.has_svm { "SUPPORTED" } else { "NO" }
    );
    if cpu.has_svm {
        let _ = writeln!(
            com1,
            "[CPU] NPT           : {} (SVM rev {}, NASID {})",
            if cpu.has_npt { "SUPPORTED" } else { "NO" },
            cpu.svm_rev,
            cpu.svm_nasid
        );
    } else {
        let _ = writeln!(com1, "[CPU] NPT           : NO");
    }
    let _ = writeln!(
        com1,
        "[CPU] Intel VT-x    : {}",
        if cpu.has_vmx { "SUPPORTED" } else { "NO" }
    );

    match limine::framebuffer_info() {
        Some(fb) => {
            let _ = writeln!(
                com1,
                "[FB]  Limine FB     : DETECTED ({}x{} @ {} bpp, pitch {}, count {})",
                fb.width, fb.height, fb.bpp, fb.pitch, fb.count
            );
        }
        None => {
            let _ = writeln!(com1, "[FB]  Limine FB     : NOT AVAILABLE");
        }
    }

    let exec_addr = match limine::executable_address() {
        Some(addr) => {
            let _ = writeln!(
                com1,
                "[LIMINE] Kernel PA  : {:#018x} (VA {:#018x})",
                addr.physical_base, addr.virtual_base
            );
            addr
        }
        None => {
            let _ = writeln!(com1, "[BOOT] ERROR: ExecutableAddressRequest unavailable");
            unsafe { nest_halt() }
        }
    };

    let hhdm_offset = match limine::hhdm_offset() {
        Some(offset) => {
            let _ = writeln!(com1, "[LIMINE] HHDM Off   : {:#018x}", offset);
            offset
        }
        None => {
            let _ = writeln!(com1, "[BOOT] ERROR: HhdmRequest unavailable");
            unsafe { nest_halt() }
        }
    };

    // Orden estricto antes de habilitar cualquier interrupción:
    // 1. GDT propia 64-bit + TSS (0x18) con IST1 (#DF) e IST2 (NMI)
    let gdt_info = gdt::init();
    let _ = writeln!(
        com1,
        "[GDT] Active        : CS={:#04x} DS={:#04x} TSS={:#04x} (IST1={:#018x} IST2={:#018x})",
        gdt_info.cs, gdt_info.ds, gdt_info.tss, gdt_info.ist1_top, gdt_info.ist2_top
    );

    // 2. Enmascarar PIC legado 8259 e instalar IDT con los 34 gates activos usando CS=0x08
    let idt_cs = idt::init();
    let _ = writeln!(
        com1,
        "[IDT] Active        : {} active gates (0..31 + 0x40 + 0xff, CS={:#04x}, #DF=IST1, NMI=IST2, PIC masked)",
        idt::ACTIVE_GATES_COUNT,
        idt_cs
    );

    // 3. Mapear Local APIC MMIO como uncacheable (PWT|PCD) y calibrar Timer contra PIT Canal 2
    match apic::init(hhdm_offset, exec_addr) {
        Ok(info) => {
            let _ = writeln!(
                com1,
                "[APIC] Local APIC   : ENABLED (PA={:#x} VA={:#018x} UC, div=16, {} ticks/ms [{}], WD={}ms)",
                info.phys_base,
                info.virt_base,
                info.ticks_per_ms,
                if info.pit_calibrated { "PIT-CH2" } else { "FALLBACK" },
                apic::WATCHDOG_WINDOW_MS
            );
        }
        Err(e) => {
            let _ = writeln!(com1, "[APIC] INIT FAILED  : {}", e.as_str());
            unsafe { nest_halt() }
        }
    }

    // 4. Activar Kaishakunin AMD-V con IOPM/MSRPM (0xFF), HOST_VMCB y NPT de 4 niveles
    let monitor = match Kaishakunin::init(&cpu, exec_addr) {
        Ok(m) => {
            let _ = writeln!(
                com1,
                "[SVM] Kaishakunin   : ACTIVE (HSAVE={:#x} HOST_VMCB={:#x} VMCB={:#x} IOPM={:#x} MSRPM={:#x} N_CR3={:#x} ARENA_PA={:#x})",
                m.hsave_phys, m.host_vmcb_phys, m.vmcb_phys, m.iopm_phys, m.msrpm_phys, m.npt_cr3_phys, m.arena_phys
            );
            m
        }
        Err(e) => {
            let _ = writeln!(com1, "[SVM] INIT FAILED   : {}", e.as_str());
            unsafe { nest_halt() }
        }
    };

    // Emitir trama 0 (NkcpBootInfo, 48 bytes) por COM2
    let mut features = FEAT_LAPIC_WD;
    if cpu.has_svm {
        features |= FEAT_SVM;
    }
    if cpu.has_npt {
        features |= FEAT_NPT;
    }
    if cpu.has_vmx {
        features |= FEAT_VMX;
    }

    let boot_info = NkcpBootInfo {
        cpu_vendor: cpu.vendor_bytes(),
        features,
        kernel_pa: exec_addr.physical_base,
        hhdm_offset,
    };
    let boot_frame = encode_boot_info(0, &boot_info);
    com2.write_bytes(&boot_frame);
    let mut emitted_frames: usize = 1;
    let mut emitted_bytes: usize = boot_frame.len();

    let suite = [
        ArenaSpec {
            id: ARENA_ID_CLEAN,
            name: "arena_clean",
            code: ARENA_CLEAN,
            expected_exit: VMEXIT_VMMCALL,
            expected_rax: Some(0x1337),
            min_rax_exclusive: None,
            expected_exitinfo1: None,
            expected_io_port: None,
            expected_exitinfo2: None,
            expect_watchdog: false,
        },
        ArenaSpec {
            id: ARENA_ID_HOSTILE_CLI,
            name: "arena_hostile_cli",
            code: ARENA_HOSTILE_CLI,
            expected_exit: VMEXIT_HLT,
            expected_rax: None,
            min_rax_exclusive: None,
            expected_exitinfo1: None,
            expected_io_port: None,
            expected_exitinfo2: None,
            expect_watchdog: false,
        },
        ArenaSpec {
            id: ARENA_ID_NPF_VIOLATION,
            name: "arena_npf_violation",
            code: ARENA_NPF_VIOLATION,
            expected_exit: VMEXIT_NPF,
            expected_rax: None,
            min_rax_exclusive: None,
            expected_exitinfo1: None,
            expected_io_port: None,
            expected_exitinfo2: Some(0x0020_0000),
            expect_watchdog: false,
        },
        ArenaSpec {
            id: ARENA_ID_INFINITE_SPIN,
            name: "arena_infinite_spin",
            code: ARENA_INFINITE_SPIN,
            expected_exit: VMEXIT_INTR,
            expected_rax: None,
            min_rax_exclusive: Some(SPIN_SEED_RAX),
            expected_exitinfo1: None,
            expected_io_port: None,
            expected_exitinfo2: None,
            expect_watchdog: true,
        },
        ArenaSpec {
            id: ARENA_ID_HOSTILE_CLGI,
            name: "arena_hostile_clgi",
            code: ARENA_HOSTILE_CLGI,
            expected_exit: VMEXIT_CLGI,
            expected_rax: Some(0xC161_0005),
            min_rax_exclusive: None,
            expected_exitinfo1: None,
            expected_io_port: None,
            expected_exitinfo2: None,
            expect_watchdog: false,
        },
        ArenaSpec {
            id: ARENA_ID_HOSTILE_IO,
            name: "arena_hostile_io",
            code: ARENA_HOSTILE_IO,
            expected_exit: VMEXIT_IOIO,
            expected_rax: None,
            min_rax_exclusive: None,
            expected_exitinfo1: None,
            expected_io_port: Some(COM2_PORT),
            expected_exitinfo2: None,
            expect_watchdog: false,
        },
        ArenaSpec {
            id: ARENA_ID_HOSTILE_MSR,
            name: "arena_hostile_msr",
            code: ARENA_HOSTILE_MSR,
            expected_exit: VMEXIT_MSR,
            expected_rax: None,
            min_rax_exclusive: None,
            expected_exitinfo1: Some(1), // 1 = WRMSR
            expected_io_port: None,
            expected_exitinfo2: None,
            expect_watchdog: false,
        },
        ArenaSpec {
            id: ARENA_ID_HOSTILE_INVD,
            name: "arena_hostile_invd",
            code: ARENA_HOSTILE_INVD,
            expected_exit: VMEXIT_INVD,
            expected_rax: Some(0x14FD_0008),
            min_rax_exclusive: None,
            expected_exitinfo1: None,
            expected_io_port: None,
            expected_exitinfo2: None,
            expect_watchdog: false,
        },
    ];

    let mut all_ok = true;
    let mut seq: u32 = 1;
    for arena in &suite {
        match monitor.run_arena(arena.code) {
            Ok(rep) => {
                let exit_ok = rep.exitcode == arena.expected_exit;
                let rax_eq_ok = arena.expected_rax.map_or(true, |exp| rep.guest_rax == exp);
                let rax_gt_ok = arena
                    .min_rax_exclusive
                    .map_or(true, |min| rep.guest_rax > min);
                let info1_ok = arena
                    .expected_exitinfo1
                    .map_or(true, |exp| rep.exitinfo1 == exp);
                let io_port_ok = arena.expected_io_port.map_or(true, |port| {
                    ((rep.exitinfo1 >> 16) & 0xFFFF) as u16 == port
                });
                let info2_ok = arena
                    .expected_exitinfo2
                    .map_or(true, |exp| rep.exitinfo2 == exp);
                let wd_ok = if arena.expect_watchdog {
                    rep.watchdog_fires >= 1
                } else {
                    rep.watchdog_fires == 0
                };
                let passed =
                    exit_ok && rax_eq_ok && rax_gt_ok && info1_ok && io_port_ok && info2_ok && wd_ok;
                if !passed {
                    all_ok = false;
                }

                // Emitir trama NkcpForensicReport (80 bytes) por COM2
                let nkcp_rep = NkcpForensicReport {
                    arena_id: arena.id,
                    verdict: if passed {
                        VERDICT_RESCUED_OK
                    } else {
                        VERDICT_FAIL
                    },
                    exit_code: rep.exitcode,
                    exit_info1: rep.exitinfo1,
                    exit_info2: rep.exitinfo2,
                    guest_rip: rep.guest_rip,
                    guest_rax: rep.guest_rax,
                    tsc_cycles: rep.cycles,
                    watchdog_fires: rep.watchdog_fires,
                };
                let rep_frame = encode_forensic_report(seq, &nkcp_rep);
                com2.write_bytes(&rep_frame);
                emitted_frames += 1;
                emitted_bytes += rep_frame.len();
                seq += 1;

                let status = if passed {
                    "RESCUED OK"
                } else {
                    "FAILED"
                };

                let _ = writeln!(
                    com1,
                    "[ARENA] {:<19} | EXIT={:#05x} ({:<7}) INFO1={:#x} INFO2={:#x} RIP={:#x} RAX={:#x} CYCLES={} WD={} | {}",
                    arena.name,
                    rep.exitcode,
                    vmexit_name(rep.exitcode),
                    rep.exitinfo1,
                    rep.exitinfo2,
                    rep.guest_rip,
                    rep.guest_rax,
                    rep.cycles,
                    rep.watchdog_fires,
                    status
                );
            }
            Err(e) => {
                all_ok = false;
                let _ = writeln!(com1, "[ARENA] {:<19} | ERROR: {}", arena.name, e.as_str());
            }
        }
    }

    // Esperar TEMT (LSR bit 6) en COM2 antes de detener el núcleo
    com2.flush();

    let _ = writeln!(
        com1,
        "[ORIEL] NKCP v1 emitted {} frames ({} bytes) on COM2 (edge_drains={})",
        emitted_frames,
        emitted_bytes,
        idt::watchdog_edge_drains()
    );

    if all_ok {
        let _ = writeln!(com1, "[NEST] PHASE 2C OK — KAISHAKUNIN HARDENED (8/8 ARENAS)");
    } else {
        let _ = writeln!(com1, "[NEST] PHASE 2C FAILED — CHECK FORENSIC REPORT");
    }

    unsafe { nest_halt() }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut com1 = Com1::init();
    let _ = writeln!(com1, "[NEST] PANIC: {}", info);
    unsafe { nest_halt() }
}
