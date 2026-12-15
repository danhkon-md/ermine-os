//! Mapeo seguro MMIO del Local APIC (caminata de tablas CR3 vía HHDM),
//! calibración PIT Canal 2, inspección de `LAPIC IRR` y Watchdog Timer.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::limine::ExecutableAddress;

const MSR_IA32_APIC_BASE: u32 = 0x1B;
const APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

// Flags de paginación x86_64
const PAGE_PRESENT: u64 = 1 << 0;
const PAGE_WRITABLE: u64 = 1 << 1;
const PAGE_PWT: u64 = 1 << 3;
const PAGE_PCD: u64 = 1 << 4;
const PAGE_PS: u64 = 1 << 7;
const PAGE_PAT_LARGE: u64 = 1 << 12;
const PAGE_PAT_4K: u64 = 1 << 7;
const PAGE_NX: u64 = 1 << 63;

const PAGE_FLAGS_INTERMEDIATE: u64 = PAGE_PRESENT | PAGE_WRITABLE;
const PAGE_FLAGS_MMIO_UC: u64 = PAGE_PRESENT | PAGE_WRITABLE | PAGE_PWT | PAGE_PCD;

// Offsets MMIO del Local APIC (xAPIC)
const LAPIC_REG_TPR: usize = 0x080;
const LAPIC_REG_EOI: usize = 0x0B0;
const LAPIC_REG_SVR: usize = 0x0F0;
const LAPIC_REG_IRR_BASE: usize = 0x200; // Vector 0x40 => 0x200 + (0x40/32)*0x10 = 0x220, bit 0
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INIT_CNT: usize = 0x380;
const LAPIC_REG_TIMER_CURR_CNT: usize = 0x390;
const LAPIC_REG_TIMER_DCR: usize = 0x3E0;

// Puertos PIT Canal 2 para calibración de 10 ms (1 193 182 Hz / 100 ≈ 11 932 ticks)
const PIT_CH2_DATA: u16 = 0x42;
const PIT_CMD_PORT: u16 = 0x43;
const PIT_GATE_PORT: u16 = 0x61;
const PIT_10MS_TICKS: u16 = 11_932;
const PIT_POLL_GUARD: u32 = 10_000_000;

// Vectores IDT del Local APIC
pub const VECTOR_WATCHDOG: u8 = 0x40;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

const LVT_MASKED: u32 = 1 << 16;
const SVR_APIC_ENABLE: u32 = 1 << 8;
const TIMER_DCR_DIV16: u32 = 0x03;

/// Fallback seguro (reloj APIC de 1 GHz / divisor 16 = 62 500 ticks/ms) si PIT devolviera 0.
const FALLBACK_TICKS_PER_MS: u32 = 62_500;

/// Ventana estándar del Watchdog por arena en milisegundos.
pub const WATCHDOG_WINDOW_MS: u32 = 50;

#[repr(C, align(4096))]
struct PageTable {
    entries: [u64; 512],
}

impl PageTable {
    const fn zeroed() -> Self {
        Self { entries: [0; 512] }
    }
}

struct StaticTable(UnsafeCell<PageTable>);
unsafe impl Sync for StaticTable {}

impl StaticTable {
    const fn new() -> Self {
        Self(UnsafeCell::new(PageTable::zeroed()))
    }

    #[inline]
    fn as_mut_ptr(&self) -> *mut PageTable {
        self.0.get()
    }
}

// Tablas estáticas en `.bss` usadas solo si faltan niveles intermedios o al dividir páginas enormes
static APIC_PDPT: StaticTable = StaticTable::new();
static APIC_PD: StaticTable = StaticTable::new();
static APIC_PT: StaticTable = StaticTable::new();

static LAPIC_VIRT_BASE: AtomicU64 = AtomicU64::new(0);
static TICKS_PER_MS: AtomicU32 = AtomicU32::new(FALLBACK_TICKS_PER_MS);

#[derive(Copy, Clone)]
pub enum ApicError {
    Paging5LevelUnsupported,
    X2ApicUnexpected,
    AddressTranslationFailed,
}

impl ApicError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Paging5LevelUnsupported => "5-level paging (LA57) not supported by mapper",
            Self::X2ApicUnexpected => "x2APIC mode already active (expected xAPIC MMIO)",
            Self::AddressTranslationFailed => "Failed to translate static APIC page table to PA",
        }
    }
}

#[derive(Copy, Clone)]
pub struct ApicInfo {
    pub phys_base: u64,
    pub virt_base: u64,
    pub ticks_per_ms: u32,
    pub pit_calibrated: bool,
}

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
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    asm!(
        "in al, dx",
        out("al") val,
        in("dx") port,
        options(nomem, nostack, preserves_flags),
    );
    val
}

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    asm!(
        "rdmsr",
        in("ecx") msr,
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack, preserves_flags),
    );
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") lo,
        in("edx") hi,
        options(nomem, nostack, preserves_flags),
    );
}

#[inline]
unsafe fn read_cr3() -> u64 {
    let val: u64;
    asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
    val
}

#[inline]
unsafe fn write_cr3(val: u64) {
    asm!("mov cr3, {}", in(reg) val, options(nostack, preserves_flags));
}

#[inline]
unsafe fn read_cr4() -> u64 {
    let val: u64;
    asm!("mov {}, cr4", out(reg) val, options(nomem, nostack, preserves_flags));
    val
}

#[inline]
unsafe fn invlpg(vaddr: u64) {
    asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
}

#[inline]
unsafe fn write_lapic_reg(offset: usize, val: u32) {
    let base = LAPIC_VIRT_BASE.load(Ordering::Relaxed);
    if base != 0 {
        ptr::write_volatile((base as usize + offset) as *mut u32, val);
    }
}

#[inline]
unsafe fn read_lapic_reg(offset: usize) -> u32 {
    let base = LAPIC_VIRT_BASE.load(Ordering::Relaxed);
    if base != 0 {
        ptr::read_volatile((base as usize + offset) as *const u32)
    } else {
        0
    }
}

/// Mapea la página MMIO de 4 KiB del Local APIC (`hhdm_offset + apic_phys`) con permisos UC (`PWT|PCD`)
/// preservando intactas las 512 entradas hermanas si es necesario dividir páginas de 1 GiB o 2 MiB.
unsafe fn map_lapic_mmio(
    apic_phys: u64,
    hhdm_offset: u64,
    exec_addr: ExecutableAddress,
) -> Result<u64, ApicError> {
    if (read_cr4() & (1 << 12)) != 0 {
        return Err(ApicError::Paging5LevelUnsupported);
    }

    let apic_virt = hhdm_offset.wrapping_add(apic_phys);
    let i4 = ((apic_virt >> 39) & 0x1FF) as usize;
    let i3 = ((apic_virt >> 30) & 0x1FF) as usize;
    let i2 = ((apic_virt >> 21) & 0x1FF) as usize;
    let i1 = ((apic_virt >> 12) & 0x1FF) as usize;

    let cr3_raw = read_cr3();
    let pml4_phys = cr3_raw & PHYS_ADDR_MASK;
    let pml4 = &mut *((hhdm_offset + pml4_phys) as *mut PageTable);

    let mut split_huge_page = false;

    // Nivel 4 -> Nivel 3 (PDPT)
    let pdpt_phys = if (pml4.entries[i4] & PAGE_PRESENT) == 0 {
        ptr::write_bytes(APIC_PDPT.as_mut_ptr(), 0, 1);
        let phys = exec_addr
            .virt_to_phys(APIC_PDPT.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pml4.entries[i4] = phys | PAGE_FLAGS_INTERMEDIATE;
        phys
    } else {
        pml4.entries[i4] &= !PAGE_NX;
        pml4.entries[i4] |= PAGE_WRITABLE;
        pml4.entries[i4] & PHYS_ADDR_MASK
    };

    let pdpt = &mut *((hhdm_offset + pdpt_phys) as *mut PageTable);

    // Nivel 3 -> Nivel 2 (PD), preservando las 512 entradas hermanas si se divide 1 GiB
    let pdpt_entry = pdpt.entries[i3];
    let pd_phys = if (pdpt_entry & PAGE_PRESENT) == 0 {
        ptr::write_bytes(APIC_PD.as_mut_ptr(), 0, 1);
        let phys = exec_addr
            .virt_to_phys(APIC_PD.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pdpt.entries[i3] = phys | PAGE_FLAGS_INTERMEDIATE;
        phys
    } else if (pdpt_entry & PAGE_PS) != 0 {
        let base_1g = pdpt_entry & 0x000F_FFFF_C000_0000;
        let orig_flags = pdpt_entry & (0x1FFF | PAGE_NX);
        let new_pd = &mut *APIC_PD.as_mut_ptr();
        for k in 0..512usize {
            new_pd.entries[k] = (base_1g + (k as u64) * 0x0020_0000) | orig_flags | PAGE_PS;
        }
        let phys = exec_addr
            .virt_to_phys(APIC_PD.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pdpt.entries[i3] = phys | PAGE_FLAGS_INTERMEDIATE;
        split_huge_page = true;
        phys
    } else {
        pdpt.entries[i3] |= PAGE_WRITABLE;
        pdpt_entry & PHYS_ADDR_MASK
    };

    let pd = &mut *((hhdm_offset + pd_phys) as *mut PageTable);

    // Nivel 2 -> Nivel 1 (PT), preservando las 512 entradas hermanas si se divide 2 MiB
    let pd_entry = pd.entries[i2];
    let pt_phys = if (pd_entry & PAGE_PRESENT) == 0 {
        ptr::write_bytes(APIC_PT.as_mut_ptr(), 0, 1);
        let phys = exec_addr
            .virt_to_phys(APIC_PT.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pd.entries[i2] = phys | PAGE_FLAGS_INTERMEDIATE;
        phys
    } else if (pd_entry & PAGE_PS) != 0 {
        let base_2m = pd_entry & 0x000F_FFFF_FFE0_0000;
        let mut orig_flags_4k = (pd_entry & (0x0FFF | PAGE_NX)) & !PAGE_PS;
        if (pd_entry & PAGE_PAT_LARGE) != 0 {
            orig_flags_4k |= PAGE_PAT_4K;
        }
        let new_pt = &mut *APIC_PT.as_mut_ptr();
        for k in 0..512usize {
            new_pt.entries[k] = (base_2m + (k as u64) * 0x1000) | orig_flags_4k;
        }
        let phys = exec_addr
            .virt_to_phys(APIC_PT.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pd.entries[i2] = phys | PAGE_FLAGS_INTERMEDIATE;
        split_huge_page = true;
        phys
    } else {
        pd.entries[i2] |= PAGE_WRITABLE;
        pd_entry & PHYS_ADDR_MASK
    };

    let pt = &mut *((hhdm_offset + pt_phys) as *mut PageTable);

    // Aplicar Present | Writable | PWT | PCD únicamente a la página de 4 KiB del Local APIC
    pt.entries[i1] = (apic_phys & PHYS_ADDR_MASK) | PAGE_FLAGS_MMIO_UC;

    if split_huge_page {
        write_cr3(cr3_raw);
    } else {
        invlpg(apic_virt);
    }

    Ok(apic_virt)
}

/// Calibra el Local APIC Timer (divisor 16) contra una ventana de 10 ms del PIT Canal 2.
/// Retorna `(ticks_per_ms, pit_calibrated)`.
unsafe fn calibrate_apic_timer_pit() -> (u32, bool) {
    // Preparar PIT Canal 2: habilitar gate (bit 0) y apagar altavoz (bit 1 = 0)
    let gate_base = (inb(PIT_GATE_PORT) & 0xFD) | 0x01;
    outb(PIT_GATE_PORT, gate_base & !0x01); // bajar gate antes de programar
    outb(PIT_CMD_PORT, 0xB0); // Canal 2, lobyte/hibyte, Modo 0 (one-shot terminal count), binario
    outb(PIT_CH2_DATA, (PIT_10MS_TICKS & 0xFF) as u8);
    outb(PIT_CH2_DATA, (PIT_10MS_TICKS >> 8) as u8);

    // Preparar LAPIC Timer enmascarado con divisor 16 y cuenta máxima
    write_lapic_reg(LAPIC_REG_TIMER_DCR, TIMER_DCR_DIV16);
    write_lapic_reg(
        LAPIC_REG_LVT_TIMER,
        LVT_MASKED | (VECTOR_WATCHDOG as u32),
    );
    write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, 0xFFFF_FFFF);

    // Subir gate del PIT Canal 2 para iniciar cuenta de 10 ms
    outb(PIT_GATE_PORT, gate_base);

    let mut polls = 0u32;
    let mut pit_done = false;
    while polls < PIT_POLL_GUARD {
        if (inb(PIT_GATE_PORT) & 0x20) != 0 {
            pit_done = true;
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }

    let remaining = read_lapic_reg(LAPIC_REG_TIMER_CURR_CNT);
    write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, 0);
    // Bajar gate del PIT Canal 2 tras calibración
    outb(PIT_GATE_PORT, gate_base & !0x01);

    if pit_done {
        let elapsed = 0xFFFF_FFFFu32.wrapping_sub(remaining);
        let tpm = elapsed / 10;
        if tpm > 0 {
            return (tpm, true);
        }
    }

    (FALLBACK_TICKS_PER_MS, false)
}

/// Inicializa el mapeo MMIO del Local APIC, habilita el APIC y calibra el Timer con PIT Canal 2.
pub fn init(hhdm_offset: u64, exec_addr: ExecutableAddress) -> Result<ApicInfo, ApicError> {
    unsafe {
        let mut apic_base_msr = rdmsr(MSR_IA32_APIC_BASE);
        if (apic_base_msr & APIC_BASE_X2APIC_ENABLE) != 0 {
            return Err(ApicError::X2ApicUnexpected);
        }

        if (apic_base_msr & APIC_BASE_GLOBAL_ENABLE) == 0 {
            apic_base_msr |= APIC_BASE_GLOBAL_ENABLE;
            wrmsr(MSR_IA32_APIC_BASE, apic_base_msr);
        }

        let apic_phys = apic_base_msr & PHYS_ADDR_MASK;
        let apic_virt = map_lapic_mmio(apic_phys, hhdm_offset, exec_addr)?;
        LAPIC_VIRT_BASE.store(apic_virt, Ordering::Release);

        write_lapic_reg(LAPIC_REG_TPR, 0);
        write_lapic_reg(LAPIC_REG_SVR, SVR_APIC_ENABLE | (VECTOR_SPURIOUS as u32));

        let (ticks_per_ms, pit_calibrated) = calibrate_apic_timer_pit();
        TICKS_PER_MS.store(ticks_per_ms, Ordering::Release);

        // Dejar el Timer inicialmente desarmado y enmascarado
        write_lapic_reg(LAPIC_REG_TIMER_DCR, TIMER_DCR_DIV16);
        write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, 0);
        write_lapic_reg(
            LAPIC_REG_LVT_TIMER,
            LVT_MASKED | (VECTOR_WATCHDOG as u32),
        );

        let _ = read_lapic_reg(LAPIC_REG_SVR);

        Ok(ApicInfo {
            phys_base: apic_phys,
            virt_base: apic_virt,
            ticks_per_ms,
            pit_calibrated,
        })
    }
}

/// Programa el Local APIC Timer en modo one-shot para `ms` milisegundos usando `ticks_per_ms` calibrados.
pub fn arm_watchdog_ms(ms: u32) {
    let tpm = TICKS_PER_MS.load(Ordering::Acquire);
    let initial_count = tpm.saturating_mul(ms).max(1);
    unsafe {
        write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, 0);
        write_lapic_reg(LAPIC_REG_TIMER_DCR, TIMER_DCR_DIV16);
        write_lapic_reg(LAPIC_REG_LVT_TIMER, VECTOR_WATCHDOG as u32);
        write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, initial_count);
    }
}

/// Desarma inmediatamente el Local APIC Timer (Initial Count = 0 y LVT Timer enmascarado).
pub fn disarm_watchdog() {
    unsafe {
        write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, 0);
        write_lapic_reg(
            LAPIC_REG_LVT_TIMER,
            LVT_MASKED | (VECTOR_WATCHDOG as u32),
        );
    }
}

/// Comprueba si el bit del vector Watchdog (`0x40`) está activo en `LAPIC IRR` (offset `0x220`, bit 0).
#[inline]
pub fn is_watchdog_irr_pending() -> bool {
    let reg_offset = LAPIC_REG_IRR_BASE + ((VECTOR_WATCHDOG as usize / 32) * 0x10);
    let bit = VECTOR_WATCHDOG % 32;
    unsafe { (read_lapic_reg(reg_offset) & (1u32 << bit)) != 0 }
}

/// Envía End-Of-Interrupt (EOI = 0) al Local APIC.
#[inline]
pub fn send_eoi() {
    unsafe {
        write_lapic_reg(LAPIC_REG_EOI, 0);
    }
}
