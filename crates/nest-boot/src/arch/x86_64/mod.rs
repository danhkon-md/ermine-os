use core::arch::global_asm;

pub mod cpuid;

global_asm!(include_str!("entry.S"));

extern "C" {
    pub fn nest_halt() -> !;
}
