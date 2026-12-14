#![no_std]
#![no_main]

mod arch;
mod limine;
mod serial;

use core::fmt::Write;
use core::panic::PanicInfo;

use arch::x86_64::cpuid::CpuInfo;
use arch::x86_64::nest_halt;
use serial::Com1;

#[no_mangle]
pub extern "C" fn nest_main() -> ! {
    let mut com1 = Com1::init();

    let _ = writeln!(com1, "ERMINE // NEST — FASE 0 (BOOTSTRAP)");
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

    let _ = writeln!(com1, "[NEST] PHASE 0 OK — HALTING");

    unsafe { nest_halt() }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut com1 = Com1::init();
    let _ = writeln!(com1, "[NEST] PANIC: {}", info);
    unsafe { nest_halt() }
}
