//! IDT con cobertura completa de excepciones (0..31), NMI sobre IST2, #DF sobre IST1,
//! Watchdog LAPIC (0x40) con drenado de borde limpio y vector espurio (0xFF).

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::apic::{self, VECTOR_SPURIOUS, VECTOR_WATCHDOG};
use super::gdt::KERNEL_CS;
use super::nest_halt;
use crate::serial::Com1;

const PIC1_DATA: u16 = 0x21;
const PIC2_DATA: u16 = 0xA1;

const IDT_TYPE_INTERRUPT_GATE: u8 = 0x8E; // Present=1, DPL=0, Interrupt Gate 64-bit
const IST_NONE: u8 = 0;
const IST_DF: u8 = 1;
const IST_NMI: u8 = 2;

pub const ACTIVE_GATES_COUNT: usize = 34; // 32 excepciones (0..31) + 0x40 Watchdog + 0xFF espurio

extern "C" {
    static isr_exception_table: [u64; 32];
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

    fn interrupt_gate(handler_addr: u64, cs_selector: u16, ist: u8) -> Self {
        Self {
            offset_low: handler_addr as u16,
            selector: cs_selector,
            ist: ist & 0x7,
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

/// Contador de disparos genuinos del Watchdog (rescate de `EXIT == 0x060`).
pub static WATCHDOG_FIRES: AtomicU64 = AtomicU64::new(0);

/// Contador de drenados de borde del Watchdog (IRQs pendientes fuera de `0x060`).
pub static WATCHDOG_EDGE_DRAINS: AtomicU64 = AtomicU64::new(0);

/// Bandera de drenado de borde para evitar contaminar `WATCHDOG_FIRES`.
static DRAINING_EDGE: AtomicBool = AtomicBool::new(false);

/// Contador de NMIs recibidas en el host (vector 2 sobre IST2).
pub static NMI_COUNT: AtomicU64 = AtomicU64::new(0);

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

/// Instala la IDT con los 34 gates activos (0..31, 0x40, 0xFF) usando `KERNEL_CS = 0x08`.
pub fn init() -> u16 {
    mask_legacy_pic();

    unsafe {
        let cs = KERNEL_CS;
        let table = &mut *IDT.0.get();

        for vec in 0..32usize {
            let ist = match vec {
                2 => IST_NMI,
                8 => IST_DF,
                _ => IST_NONE,
            };
            table.entries[vec] = IdtEntry::interrupt_gate(isr_exception_table[vec], cs, ist);
        }

        table.entries[VECTOR_WATCHDOG as usize] =
            IdtEntry::interrupt_gate(isr_apic_timer as *const () as u64, cs, IST_NONE);
        table.entries[VECTOR_SPURIOUS as usize] =
            IdtEntry::interrupt_gate(isr_spurious as *const () as u64, cs, IST_NONE);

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

#[inline]
pub fn watchdog_edge_drains() -> u64 {
    WATCHDOG_EDGE_DRAINS.load(Ordering::Acquire)
}

/// Drena una interrupción pendiente del Watchdog (vector 0x40) sin contaminar `WATCHDOG_FIRES`.
pub fn drain_edge_watchdog_irq() {
    DRAINING_EDGE.store(true, Ordering::Release);
    unsafe {
        asm!("sti", "nop", "nop", "cli", options(nomem, nostack));
    }
    DRAINING_EDGE.store(false, Ordering::Release);
}

/// Drena una interrupción genuina del Watchdog tras `EXITCODE == 0x060`.
pub fn drain_watchdog_irq() {
    DRAINING_EDGE.store(false, Ordering::Release);
    unsafe {
        asm!("sti", "nop", "nop", "cli", options(nomem, nostack));
    }
}

#[no_mangle]
pub extern "C" fn nest_apic_timer_handler() {
    if DRAINING_EDGE.load(Ordering::Acquire) {
        WATCHDOG_EDGE_DRAINS.fetch_add(1, Ordering::AcqRel);
    } else {
        WATCHDOG_FIRES.fetch_add(1, Ordering::AcqRel);
    }
    apic::send_eoi();
}

#[no_mangle]
pub extern "C" fn nest_nmi_handler() {
    NMI_COUNT.fetch_add(1, Ordering::AcqRel);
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
