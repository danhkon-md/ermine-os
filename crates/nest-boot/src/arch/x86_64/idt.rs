//! IDT mínima de 256 entradas, enmascaramiento del PIC legado 8259 y handlers del Watchdog.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use super::apic::{self, VECTOR_SPURIOUS, VECTOR_WATCHDOG};
use super::nest_halt;
use crate::serial::Com1;

const PIC1_DATA: u16 = 0x21;
const PIC2_DATA: u16 = 0xA1;

const IDT_TYPE_INTERRUPT_GATE: u8 = 0x8E; // Present=1, DPL=0, Interrupt Gate 64-bit

extern "C" {
    fn isr_df();
    fn isr_gp();
    fn isr_pf();
    fn isr_apic_timer();
    fn isr_spurious();
}

#[repr(C)]
#[derive(Copy, Clone)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn interrupt_gate(handler_addr: u64, cs_selector: u16) -> Self {
        Self {
            offset_low: handler_addr as u16,
            selector: cs_selector,
            ist: 0,
            type_attr: IDT_TYPE_INTERRUPT_GATE,
            offset_mid: (handler_addr >> 16) as u16,
            offset_high: (handler_addr >> 32) as u32,
            zero: 0,
        }
    }
}

#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}

#[repr(C, align(4096))]
struct IdtTable {
    entries: [IdtEntry; 256],
}

impl IdtTable {
    const fn empty() -> Self {
        Self {
            entries: [IdtEntry::missing(); 256],
        }
    }
}

struct StaticIdt(UnsafeCell<IdtTable>);
unsafe impl Sync for StaticIdt {}

static IDT: StaticIdt = StaticIdt(UnsafeCell::new(IdtTable::empty()));

const _: () = {
    assert!(size_of::<IdtEntry>() == 16);
    assert!(size_of::<IdtTable>() == 4096);
};

/// Contador global de disparos del Watchdog del Local APIC Timer (vector 0x40).
pub static WATCHDOG_FIRES: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn outb(port: u16, val: u8) {
    asm!(
        "out dx, al",
        in("dx") port,
        in("al") val,
        options(nomem, nostack, preserves_flags),
    );
}

#[inline]
unsafe fn read_cs() -> u16 {
    let cs: u16;
    asm!("mov {:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
    cs
}

#[inline]
unsafe fn read_cr2() -> u64 {
    let cr2: u64;
    asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    cr2
}

/// Enmascara por completo ambos PICs legados 8259 para evitar IRQs heredadas.
pub fn mask_legacy_pic() {
    unsafe {
        outb(PIC1_DATA, 0xFF);
        outb(PIC2_DATA, 0xFF);
    }
}

/// Instala la IDT mínima de 256 entradas con excepciones críticas, Watchdog (0x40) y espurio (0xFF).
pub fn init() -> u16 {
    mask_legacy_pic();

    unsafe {
        let cs = read_cs();
        let table = &mut *IDT.0.get();

        table.entries[8] = IdtEntry::interrupt_gate(isr_df as *const () as u64, cs);
        table.entries[13] = IdtEntry::interrupt_gate(isr_gp as *const () as u64, cs);
        table.entries[14] = IdtEntry::interrupt_gate(isr_pf as *const () as u64, cs);
        table.entries[VECTOR_WATCHDOG as usize] =
            IdtEntry::interrupt_gate(isr_apic_timer as *const () as u64, cs);
        table.entries[VECTOR_SPURIOUS as usize] =
            IdtEntry::interrupt_gate(isr_spurious as *const () as u64, cs);

        let idtr = Idtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: table as *const IdtTable as u64,
        };

        asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
        cs
    }
}

#[inline]
pub fn watchdog_fires() -> u64 {
    WATCHDOG_FIRES.load(Ordering::Acquire)
}

#[no_mangle]
pub extern "C" fn nest_apic_timer_handler() {
    WATCHDOG_FIRES.fetch_add(1, Ordering::AcqRel);
    apic::send_eoi();
}

#[no_mangle]
pub extern "C" fn nest_exception_handler(vector: u64, error_code: u64, rip: u64) -> ! {
    let mut com1 = Com1::init();
    if vector == 14 {
        let cr2 = unsafe { read_cr2() };
        let _ = writeln!(
            com1,
            "[IDT] HOST EXCEPTION vec={} (#PF) err={:#x} RIP={:#018x} CR2={:#018x} — HALTING",
            vector, error_code, rip, cr2
        );
    } else {
        let _ = writeln!(
            com1,
            "[IDT] HOST EXCEPTION vec={} err={:#x} RIP={:#018x} — HALTING",
            vector, error_code, rip
        );
    }
    unsafe { nest_halt() }
}
