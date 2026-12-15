//! Mapeo seguro MMIO del Local APIC (caminata de tablas CR3 vía HHDM) y Watchdog Timer.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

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
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INIT_CNT: usize = 0x380;
const LAPIC_REG_TIMER_DCR: usize = 0x3E0;

// Vectores IDT del Local APIC
pub const VECTOR_WATCHDOG: u8 = 0x40;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

const LVT_MASKED: u32 = 1 << 16;
const SVR_APIC_ENABLE: u32 = 1 << 8;
const TIMER_DCR_DIV16: u32 = 0x03;

/// Cuenta inicial por defecto del Watchdog (~67 ms con reloj APIC KVM de 1 GHz y divisor 16).
pub const DEFAULT_WATCHDOG_TICKS: u32 = 0x0040_0000;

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

#[derive(Copy, Clone)]
pub enum ApicError {
    Paging5LevelUnsupported,
    X2ApicUnexpected,
    AddressTranslationFailed,
}

impl ApicError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Paging5LevelUnsupported => "5-level paging (LA57) not supported by Phase 2A mapper",
            Self::X2ApicUnexpected => "x2APIC mode already active (expected xAPIC MMIO)",
            Self::AddressTranslationFailed => "Failed to translate static APIC page table to PA",
        }
    }
}

#[derive(Copy, Clone)]
pub struct ApicInfo {
    pub phys_base: u64,
    pub virt_base: u64,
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
    // Verificar paginación de 4 niveles (CR4.LA57 = bit 12 en 0)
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

    // Nivel 3 -> Nivel 2 (PD), manejando ausencia o división de página enorme de 1 GiB
    let pdpt_entry = pdpt.entries[i3];
    let pd_phys = if (pdpt_entry & PAGE_PRESENT) == 0 {
        ptr::write_bytes(APIC_PD.as_mut_ptr(), 0, 1);
        let phys = exec_addr
            .virt_to_phys(APIC_PD.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pdpt.entries[i3] = phys | PAGE_FLAGS_INTERMEDIATE;
        phys
    } else if (pdpt_entry & PAGE_PS) != 0 {
        // Dividir página enorme de 1 GiB en 512 páginas hermanas de 2 MiB conservando todos sus flags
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

    // Nivel 2 -> Nivel 1 (PT), manejando ausencia o división de página enorme de 2 MiB
    let pd_entry = pd.entries[i2];
    let pt_phys = if (pd_entry & PAGE_PRESENT) == 0 {
        ptr::write_bytes(APIC_PT.as_mut_ptr(), 0, 1);
        let phys = exec_addr
            .virt_to_phys(APIC_PT.as_mut_ptr() as u64)
            .ok_or(ApicError::AddressTranslationFailed)?;
        pd.entries[i2] = phys | PAGE_FLAGS_INTERMEDIATE;
        phys
    } else if (pd_entry & PAGE_PS) != 0 {
        // Dividir página enorme de 2 MiB en 512 páginas hermanas de 4 KiB conservando sus mapeos originales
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
        // Recargar CR3 para purgar cualquier entrada TLB de página enorme previamente cacheada
        write_cr3(cr3_raw);
    } else {
        invlpg(apic_virt);
    }

    Ok(apic_virt)
}

/// Inicializa el mapeo MMIO del Local APIC, habilita el APIC y deja el Timer enmascarado.
pub fn init(hhdm_offset: u64, exec_addr: ExecutableAddress) -> Result<ApicInfo, ApicError> {
    unsafe {
        let mut apic_base_msr = rdmsr(MSR_IA32_APIC_BASE);
        if (apic_base_msr & APIC_BASE_X2APIC_ENABLE) != 0 {
            return Err(ApicError::X2ApicUnexpected);
        }

        // Asegurar habilitación global del Local APIC (bit 11)
        if (apic_base_msr & APIC_BASE_GLOBAL_ENABLE) == 0 {
            apic_base_msr |= APIC_BASE_GLOBAL_ENABLE;
            wrmsr(MSR_IA32_APIC_BASE, apic_base_msr);
        }

        let apic_phys = apic_base_msr & PHYS_ADDR_MASK;
        let apic_virt = map_lapic_mmio(apic_phys, hhdm_offset, exec_addr)?;
        LAPIC_VIRT_BASE.store(apic_virt, Ordering::Release);

        // Aceptar todas las prioridades de interrupción (TPR = 0)
        write_lapic_reg(LAPIC_REG_TPR, 0);

        // Habilitar Local APIC vía SVR (bit 8) con vector espurio 0xFF
        write_lapic_reg(LAPIC_REG_SVR, SVR_APIC_ENABLE | (VECTOR_SPURIOUS as u32));

        // Configurar divisor del Timer en 16 y dejarlo inicialmente desarmado/enmascarado
        write_lapic_reg(LAPIC_REG_TIMER_DCR, TIMER_DCR_DIV16);
        write_lapic_reg(LAPIC_REG_TIMER_INIT_CNT, 0);
        write_lapic_reg(
            LAPIC_REG_LVT_TIMER,
            LVT_MASKED | (VECTOR_WATCHDOG as u32),
        );

        // Lectura de confirmación MMIO para serializar escrituras al controlador APIC
        let _ = read_lapic_reg(LAPIC_REG_SVR);

        Ok(ApicInfo {
            phys_base: apic_phys,
            virt_base: apic_virt,
        })
    }
}

/// Programa el Local APIC Timer en modo one-shot (divisor 16, vector 0x40, unmasked).
pub fn arm_watchdog(initial_count: u32) {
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

/// Envía End-Of-Interrupt (EOI = 0) al Local APIC.
#[inline]
pub fn send_eoi() {
    unsafe {
        write_lapic_reg(LAPIC_REG_EOI, 0);
    }
}
