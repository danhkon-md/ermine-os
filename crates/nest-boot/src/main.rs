#![no_std]
#![no_main]

mod arch;
mod limine;
mod serial;

use core::fmt::Write;
use core::panic::PanicInfo;

use arch::x86_64::cpuid::CpuInfo;
use arch::x86_64::nest_halt;
use arch::x86_64::svm::{Kaishakunin, VMEXIT_HLT, VMEXIT_INVALID, VMEXIT_NPF, VMEXIT_VMMCALL};
use serial::Com1;

const ARENA_CLEAN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_clean.bin"));
const ARENA_HOSTILE_CLI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arena_hostile_cli.bin"));
const ARENA_NPF_VIOLATION: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/arena_npf_violation.bin"));

struct ArenaSpec {
    name: &'static str,
    code: &'static [u8],
    expected_exit: u64,
    expected_rax: Option<u64>,
    expected_exitinfo2: Option<u64>,
}

#[no_mangle]
pub extern "C" fn nest_main() -> ! {
    let mut com1 = Com1::init();

    let _ = writeln!(com1, "ERMINE // NEST — FASE 1 (KAISHAKUNIN SVM + NPT)");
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
            let _ = writeln!(com1, "[SVM] ERROR: ExecutableAddressRequest unavailable");
            unsafe { nest_halt() }
        }
    };

    let monitor = match Kaishakunin::init(&cpu, exec_addr) {
        Ok(m) => {
            let _ = writeln!(
                com1,
                "[SVM] Kaishakunin   : ACTIVE (HSAVE={:#x} VMCB={:#x} N_CR3={:#x} ARENA_PA={:#x})",
                m.hsave_phys, m.vmcb_phys, m.npt_cr3_phys, m.arena_phys
            );
            m
        }
        Err(e) => {
            let _ = writeln!(com1, "[SVM] INIT FAILED   : {}", e.as_str());
            unsafe { nest_halt() }
        }
    };

    let suite = [
        ArenaSpec {
            name: "arena_clean",
            code: ARENA_CLEAN,
            expected_exit: VMEXIT_VMMCALL,
            expected_rax: Some(0x1337),
            expected_exitinfo2: None,
        },
        ArenaSpec {
            name: "arena_hostile_cli",
            code: ARENA_HOSTILE_CLI,
            expected_exit: VMEXIT_HLT,
            expected_rax: None,
            expected_exitinfo2: None,
        },
        ArenaSpec {
            name: "arena_npf_violation",
            code: ARENA_NPF_VIOLATION,
            expected_exit: VMEXIT_NPF,
            expected_rax: None,
            expected_exitinfo2: Some(0x0020_0000),
        },
    ];

    let mut all_ok = true;
    for arena in &suite {
        match monitor.run_arena(arena.code) {
            Ok(rep) => {
                let exit_ok = rep.exitcode == arena.expected_exit;
                let rax_ok = arena
                    .expected_rax
                    .map_or(true, |exp| rep.guest_rax == exp);
                let info2_ok = arena
                    .expected_exitinfo2
                    .map_or(true, |exp| rep.exitinfo2 == exp);
                let passed = exit_ok && rax_ok && info2_ok;
                if !passed {
                    all_ok = false;
                }

                let status = if passed {
                    "RESCUED OK"
                } else if rep.exitcode == VMEXIT_INVALID {
                    "VMEXIT_INVALID"
                } else {
                    "FAILED"
                };

                let _ = writeln!(
                    com1,
                    "[ARENA] {:<19} | EXIT={:#05x} INFO1={:#x} INFO2={:#x} RIP={:#x} RAX={:#x} | {}",
                    arena.name,
                    rep.exitcode,
                    rep.exitinfo1,
                    rep.exitinfo2,
                    rep.guest_rip,
                    rep.guest_rax,
                    status
                );
            }
            Err(e) => {
                all_ok = false;
                let _ = writeln!(com1, "[ARENA] {:<19} | ERROR: {}", arena.name, e.as_str());
            }
        }
    }

    if all_ok {
        let _ = writeln!(com1, "[NEST] PHASE 1 OK — KAISHAKUNIN VERIFIED");
    } else {
        let _ = writeln!(com1, "[NEST] PHASE 1 FAILED — CHECK FORENSIC REPORT");
    }

    unsafe { nest_halt() }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut com1 = Com1::init();
    let _ = writeln!(com1, "[NEST] PANIC: {}", info);
    unsafe { nest_halt() }
}
