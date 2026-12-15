use core::arch::global_asm;

pub mod apic;
pub mod cpuid;
pub mod gdt;
pub mod idt;
pub mod svm;

global_asm!(include_str!("entry.S"));
global_asm!(include_str!("gdt_load.S"));
global_asm!(include_str!("idt_stubs.S"));
global_asm!(include_str!("svm_trampoline.S"));

extern "C" {
    pub fn nest_halt() -> !;
    pub fn svm_run_guest(guest_vmcb_pa: u64, host_vmcb_pa: u64);
}
