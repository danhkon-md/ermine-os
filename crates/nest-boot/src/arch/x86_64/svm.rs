//! Motor AMD-V (SVM), aislamiento NPT, confinamiento IOPM/MSRPM y Watchdog del Kaishakunin.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::{offset_of, size_of};
use core::ptr;

use super::apic;
use super::cpuid::CpuInfo;
use super::idt;
use super::svm_run_guest;
use crate::limine::ExecutableAddress;

// MSRs de arquitectura AMD64 / SVM
const MSR_EFER: u32 = 0xC000_0080;
const MSR_VM_CR: u32 = 0xC001_0114;
const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;

const EFER_SVME: u64 = 1 << 12;
const VM_CR_SVMDIS: u64 = 1 << 4;

// Intercepts del VMCB (Control Area)
// Offset 0x000 (intercept_cr): escrituras a CR0 (bit 16) y CR4 (bit 20)
const INTERCEPT_CR0_WRITE: u32 = 1 << 16;
const INTERCEPT_CR4_WRITE: u32 = 1 << 20;

// Offset 0x00C (intercept_misc1, base 0x60)
const INTERCEPT_INTR: u32 = 1 << 0; // 0x060
const INTERCEPT_NMI: u32 = 1 << 1; // 0x061
const INTERCEPT_INVD: u32 = 1 << 22; // 0x076
const INTERCEPT_HLT: u32 = 1 << 24; // 0x078
const INTERCEPT_IOIO_PROT: u32 = 1 << 27; // 0x07B
const INTERCEPT_MSR_PROT: u32 = 1 << 28; // 0x07C
const INTERCEPT_SHUTDOWN: u32 = 1 << 31; // 0x07F

// Offset 0x010 (intercept_misc2, base 0x80)
const INTERCEPT_VMRUN: u32 = 1 << 0; // 0x080 (obligatorio = 1)
const INTERCEPT_VMMCALL: u32 = 1 << 1; // 0x081
const INTERCEPT_VMLOAD: u32 = 1 << 2; // 0x082
const INTERCEPT_VMSAVE: u32 = 1 << 3; // 0x083
const INTERCEPT_STGI: u32 = 1 << 4; // 0x084
const INTERCEPT_CLGI: u32 = 1 << 5; // 0x085
const INTERCEPT_SKINIT: u32 = 1 << 6; // 0x086
const INTERCEPT_WBINVD: u32 = 1 << 9; // 0x089 (AMD64 APM Vol. 2 Tabla B-1)
const INTERCEPT_XSETBV: u32 = 1 << 13; // 0x08D

// Control de interrupciones virtuales en VMCB offset 0x060
const INT_CTL_V_INTR_MASKING: u64 = 1 << 24;

// Códigos VMEXIT oficiales (AMD64 APM Vol. 2, Apéndice C)
pub const VMEXIT_CR0_WRITE: u64 = 0x010;
pub const VMEXIT_CR4_WRITE: u64 = 0x014;
pub const VMEXIT_INTR: u64 = 0x060;
pub const VMEXIT_NMI: u64 = 0x061;
pub const VMEXIT_INVD: u64 = 0x076;
pub const VMEXIT_HLT: u64 = 0x078;
pub const VMEXIT_IOIO: u64 = 0x07B;
pub const VMEXIT_MSR: u64 = 0x07C;
pub const VMEXIT_SHUTDOWN: u64 = 0x07F;
pub const VMEXIT_VMRUN: u64 = 0x080;
pub const VMEXIT_VMMCALL: u64 = 0x081;
pub const VMEXIT_VMLOAD: u64 = 0x082;
pub const VMEXIT_VMSAVE: u64 = 0x083;
pub const VMEXIT_STGI: u64 = 0x084;
pub const VMEXIT_CLGI: u64 = 0x085;
pub const VMEXIT_SKINIT: u64 = 0x086;
pub const VMEXIT_WBINVD: u64 = 0x089;
pub const VMEXIT_XSETBV: u64 = 0x08D;
pub const VMEXIT_NPF: u64 = 0x400;
pub const VMEXIT_INVALID: u64 = u64::MAX;

pub fn vmexit_name(code: u64) -> &'static str {
    match code {
        VMEXIT_CR0_WRITE => "CR0_WRITE",
        VMEXIT_CR4_WRITE => "CR4_WRITE",
        VMEXIT_INTR => "INTR",
        VMEXIT_NMI => "NMI",
        VMEXIT_INVD => "INVD",
        VMEXIT_HLT => "HLT",
        VMEXIT_IOIO => "IOIO",
        VMEXIT_MSR => "MSR",
        VMEXIT_SHUTDOWN => "SHUTDOWN",
        VMEXIT_VMRUN => "VMRUN",
        VMEXIT_VMMCALL => "VMMCALL",
        VMEXIT_VMLOAD => "VMLOAD",
        VMEXIT_VMSAVE => "VMSAVE",
        VMEXIT_STGI => "STGI",
        VMEXIT_CLGI => "CLGI",
        VMEXIT_SKINIT => "SKINIT",
        VMEXIT_WBINVD => "WBINVD",
        VMEXIT_XSETBV => "XSETBV",
        VMEXIT_NPF => "NPF",
        VMEXIT_INVALID => "INVALID",
        _ => "UNKNOWN",
    }
}

// Flags de página NPT (AMD-V exige bit User en todos los niveles NPT)
const NPT_PRESENT: u64 = 1 << 0;
const NPT_WRITE: u64 = 1 << 1;
const NPT_USER: u64 = 1 << 2;
const NPT_RWU: u64 = NPT_PRESENT | NPT_WRITE | NPT_USER;

// Mapa físico de huésped (GPA) de la arena de 4 KiB
pub const ARENA_GPA: u64 = 0x0000_1000;
const ARENA_STACK_GPA: u64 = 0x0000_1FF0;

// Estado arquitectónico inicial para modo protegido plano de 32 bits sin paginación interna
const CR0_PE_ET: u64 = 0x0000_0011;
const DEFAULT_G_PAT: u64 = 0x0007_0406_0007_0406;
const SEG_ATTRIB_CODE32_R0: u16 = 0x0C9B;
const SEG_ATTRIB_DATA32_R0: u16 = 0x0C93;

#[repr(C, align(4096))]
struct Page4K {
    bytes: [u8; 4096],
}

impl Page4K {
    const fn zeroed() -> Self {
        Self { bytes: [0; 4096] }
    }
}

/// Bitmap físico IOPM de 12 KiB (3 páginas contiguas) en `.bss`, rellenado a `0xFF` en arranque.
#[repr(C, align(4096))]
struct Iopm {
    bytes: [u8; 3 * 4096],
}

impl Iopm {
    const fn zeroed() -> Self {
        Self {
            bytes: [0; 3 * 4096],
        }
    }
}

/// Bitmap físico MSRPM de 8 KiB (2 páginas contiguas) en `.bss`, rellenado a `0xFF` en arranque.
#[repr(C, align(4096))]
struct Msrpm {
    bytes: [u8; 2 * 4096],
}

impl Msrpm {
    const fn zeroed() -> Self {
        Self {
            bytes: [0; 2 * 4096],
        }
    }
}

#[repr(C, align(4096))]
struct NptTable {
    entries: [u64; 512],
}

impl NptTable {
    const fn zeroed() -> Self {
        Self { entries: [0; 512] }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VmcbSeg {
    pub selector: u16,
    pub attrib: u16,
    pub limit: u32,
    pub base: u64,
}

impl VmcbSeg {
    const fn zeroed() -> Self {
        Self {
            selector: 0,
            attrib: 0,
            limit: 0,
            base: 0,
        }
    }

    const fn flat32(selector: u16, attrib: u16) -> Self {
        Self {
            selector,
            attrib,
            limit: 0xFFFF_FFFF,
            base: 0,
        }
    }
}

#[repr(C)]
pub struct VmcbControlArea {
    pub intercept_cr: u32,           // 0x000
    pub intercept_dr: u32,           // 0x004
    pub intercept_exceptions: u32,   // 0x008
    pub intercept_misc1: u32,        // 0x00C
    pub intercept_misc2: u32,        // 0x010
    pub intercept_misc3: u32,        // 0x014
    _reserved1: [u8; 36],            // 0x018..0x03C
    pub pause_filter_threshold: u16, // 0x03C
    pub pause_filter_count: u16,     // 0x03E
    pub iopm_base_pa: u64,           // 0x040
    pub msrpm_base_pa: u64,          // 0x048
    pub tsc_offset: u64,             // 0x050
    pub guest_asid: u32,             // 0x058
    pub tlb_control: u8,             // 0x05C
    _reserved2: [u8; 3],             // 0x05D..0x060
    pub int_ctl: u64,                // 0x060
    pub int_vector: u64,             // 0x068
    pub exitcode: u64,               // 0x070
    pub exitinfo1: u64,              // 0x078
    pub exitinfo2: u64,              // 0x080
    pub exitintinfo: u64,            // 0x088
    pub np_enable: u64,              // 0x090
    _reserved3: [u8; 16],            // 0x098..0x0A8
    pub eventinj: u64,               // 0x0A8
    pub n_cr3: u64,                  // 0x0B0
    pub lbr_virt_enable: u64,        // 0x0B8
    pub clean_bits: u32,             // 0x0C0
    _reserved4: u32,                 // 0x0C4
    pub nrip: u64,                   // 0x0C8
    _reserved5: [u8; 0x330],         // 0x0D0..0x400
}

impl VmcbControlArea {
    const fn zeroed() -> Self {
        Self {
            intercept_cr: 0,
            intercept_dr: 0,
            intercept_exceptions: 0,
            intercept_misc1: 0,
            intercept_misc2: 0,
            intercept_misc3: 0,
            _reserved1: [0; 36],
            pause_filter_threshold: 0,
            pause_filter_count: 0,
            iopm_base_pa: 0,
            msrpm_base_pa: 0,
            tsc_offset: 0,
            guest_asid: 0,
            tlb_control: 0,
            _reserved2: [0; 3],
            int_ctl: 0,
            int_vector: 0,
            exitcode: 0,
            exitinfo1: 0,
            exitinfo2: 0,
            exitintinfo: 0,
            np_enable: 0,
            _reserved3: [0; 16],
            eventinj: 0,
            n_cr3: 0,
            lbr_virt_enable: 0,
            clean_bits: 0,
            _reserved4: 0,
            nrip: 0,
            _reserved5: [0; 0x330],
        }
    }
}

#[repr(C)]
pub struct VmcbSaveArea {
    pub es: VmcbSeg,             // 0x400 (+0x000)
    pub cs: VmcbSeg,             // 0x410 (+0x010)
    pub ss: VmcbSeg,             // 0x420 (+0x020)
    pub ds: VmcbSeg,             // 0x430 (+0x030)
    pub fs: VmcbSeg,             // 0x440 (+0x040)
    pub gs: VmcbSeg,             // 0x450 (+0x050)
    pub gdtr: VmcbSeg,           // 0x460 (+0x060)
    pub ldtr: VmcbSeg,           // 0x470 (+0x070)
    pub idtr: VmcbSeg,           // 0x480 (+0x080)
    pub tr: VmcbSeg,             // 0x490 (+0x090)
    _reserved1: [u8; 43],        // 0x4A0..0x4CB
    pub cpl: u8,                 // 0x4CB (+0x0CB)
    _reserved2: [u8; 4],         // 0x4CC..0x4D0
    pub efer: u64,               // 0x4D0 (+0x0D0)
    _reserved3: [u8; 112],       // 0x4D8..0x548
    pub cr4: u64,                // 0x548 (+0x148)
    pub cr3: u64,                // 0x550 (+0x150)
    pub cr0: u64,                // 0x558 (+0x158)
    pub dr7: u64,                // 0x560 (+0x160)
    pub dr6: u64,                // 0x568 (+0x168)
    pub rflags: u64,             // 0x570 (+0x170)
    pub rip: u64,                // 0x578 (+0x178)
    _reserved4: [u8; 88],        // 0x580..0x5D8
    pub rsp: u64,                // 0x5D8 (+0x1D8)
    _reserved5: [u8; 24],        // 0x5E0..0x5F8
    pub rax: u64,                // 0x5F8 (+0x1F8)
    pub star: u64,               // 0x600 (+0x200)
    pub lstar: u64,              // 0x608 (+0x208)
    pub cstar: u64,              // 0x610 (+0x210)
    pub sfmask: u64,             // 0x618 (+0x218)
    pub kernel_gs_base: u64,     // 0x620 (+0x220)
    pub sysenter_cs: u64,        // 0x628 (+0x228)
    pub sysenter_esp: u64,       // 0x630 (+0x230)
    pub sysenter_eip: u64,       // 0x638 (+0x238)
    pub cr2: u64,                // 0x640 (+0x240)
    _reserved6: [u8; 32],        // 0x648..0x668
    pub g_pat: u64,              // 0x668 (+0x268)
    _reserved7: [u8; 0x990],     // 0x670..0x1000
}

impl VmcbSaveArea {
    const fn zeroed() -> Self {
        Self {
            es: VmcbSeg::zeroed(),
            cs: VmcbSeg::zeroed(),
            ss: VmcbSeg::zeroed(),
            ds: VmcbSeg::zeroed(),
            fs: VmcbSeg::zeroed(),
            gs: VmcbSeg::zeroed(),
            gdtr: VmcbSeg::zeroed(),
            ldtr: VmcbSeg::zeroed(),
            idtr: VmcbSeg::zeroed(),
            tr: VmcbSeg::zeroed(),
            _reserved1: [0; 43],
            cpl: 0,
            _reserved2: [0; 4],
            efer: 0,
            _reserved3: [0; 112],
            cr4: 0,
            cr3: 0,
            cr0: 0,
            dr7: 0,
            dr6: 0,
            rflags: 0,
            rip: 0,
            _reserved4: [0; 88],
            rsp: 0,
            _reserved5: [0; 24],
            rax: 0,
            star: 0,
            lstar: 0,
            cstar: 0,
            sfmask: 0,
            kernel_gs_base: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            cr2: 0,
            _reserved6: [0; 32],
            g_pat: 0,
            _reserved7: [0; 0x990],
        }
    }
}

#[repr(C, align(4096))]
pub struct Vmcb {
    pub control: VmcbControlArea,
    pub save: VmcbSaveArea,
}

impl Vmcb {
    const fn zeroed() -> Self {
        Self {
            control: VmcbControlArea::zeroed(),
            save: VmcbSaveArea::zeroed(),
        }
    }
}

// Verificación en tiempo de compilación de todos los tamaños y offsets críticos
const _: () = {
    assert!(size_of::<Iopm>() == 3 * 4096);
    assert!(size_of::<Msrpm>() == 2 * 4096);
    assert!(size_of::<VmcbControlArea>() == 0x400);
    assert!(size_of::<VmcbSaveArea>() == 0xC00);
    assert!(size_of::<Vmcb>() == 0x1000);

    assert!(offset_of!(Vmcb, control) == 0x000);
    assert!(offset_of!(Vmcb, save) == 0x400);

    assert!(offset_of!(VmcbControlArea, intercept_cr) == 0x000);
    assert!(offset_of!(VmcbControlArea, intercept_dr) == 0x004);
    assert!(offset_of!(VmcbControlArea, intercept_exceptions) == 0x008);
    assert!(offset_of!(VmcbControlArea, intercept_misc1) == 0x00C);
    assert!(offset_of!(VmcbControlArea, intercept_misc2) == 0x010);
    assert!(offset_of!(VmcbControlArea, iopm_base_pa) == 0x040);
    assert!(offset_of!(VmcbControlArea, msrpm_base_pa) == 0x048);
    assert!(offset_of!(VmcbControlArea, guest_asid) == 0x058);
    assert!(offset_of!(VmcbControlArea, tlb_control) == 0x05C);
    assert!(offset_of!(VmcbControlArea, int_ctl) == 0x060);
    assert!(offset_of!(VmcbControlArea, exitcode) == 0x070);
    assert!(offset_of!(VmcbControlArea, exitinfo1) == 0x078);
    assert!(offset_of!(VmcbControlArea, exitinfo2) == 0x080);
    assert!(offset_of!(VmcbControlArea, np_enable) == 0x090);
    assert!(offset_of!(VmcbControlArea, n_cr3) == 0x0B0);
    assert!(offset_of!(VmcbControlArea, nrip) == 0x0C8);

    assert!(offset_of!(VmcbSaveArea, cpl) == 0x0CB);
    assert!(offset_of!(VmcbSaveArea, efer) == 0x0D0);
    assert!(offset_of!(VmcbSaveArea, cr4) == 0x148);
    assert!(offset_of!(VmcbSaveArea, cr3) == 0x150);
    assert!(offset_of!(VmcbSaveArea, cr0) == 0x158);
    assert!(offset_of!(VmcbSaveArea, rflags) == 0x170);
    assert!(offset_of!(VmcbSaveArea, rip) == 0x178);
    assert!(offset_of!(VmcbSaveArea, rsp) == 0x1D8);
    assert!(offset_of!(VmcbSaveArea, rax) == 0x1F8);
    assert!(offset_of!(VmcbSaveArea, g_pat) == 0x268);
};

// Buffers estáticos en `.bss` alineados a 4 KiB (cero bytes en el binario ejecutable en disco)
struct StaticCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for StaticCell<T> {}

impl<T> StaticCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    fn as_mut_ptr(&self) -> *mut T {
        self.0.get()
    }
}

static HSAVE_AREA: StaticCell<Page4K> = StaticCell::new(Page4K::zeroed());
static HOST_VMCB: StaticCell<Vmcb> = StaticCell::new(Vmcb::zeroed());
static VMCB_AREA: StaticCell<Vmcb> = StaticCell::new(Vmcb::zeroed());
static IOPM_AREA: StaticCell<Iopm> = StaticCell::new(Iopm::zeroed());
static MSRPM_AREA: StaticCell<Msrpm> = StaticCell::new(Msrpm::zeroed());
static NPT_PML4: StaticCell<NptTable> = StaticCell::new(NptTable::zeroed());
static NPT_PDPT: StaticCell<NptTable> = StaticCell::new(NptTable::zeroed());
static NPT_PD: StaticCell<NptTable> = StaticCell::new(NptTable::zeroed());
static NPT_PT: StaticCell<NptTable> = StaticCell::new(NptTable::zeroed());
static ARENA_PAGE: StaticCell<Page4K> = StaticCell::new(Page4K::zeroed());

#[derive(Copy, Clone)]
pub enum SvmError {
    UnsupportedSvm,
    UnsupportedNpt,
    DisabledInBios,
    AddressTranslationFailed,
    ArenaTooLarge,
}

impl SvmError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UnsupportedSvm => "CPU does not support AMD-V (SVM)",
            Self::UnsupportedNpt => "CPU does not support Nested Page Tables (NPT)",
            Self::DisabledInBios => "SVM disabled in BIOS/firmware (VM_CR.SVMDIS=1)",
            Self::AddressTranslationFailed => "Failed to translate static VMA to physical address",
            Self::ArenaTooLarge => "Arena image exceeds 4 KiB page boundary",
        }
    }
}

#[derive(Copy, Clone)]
pub struct ForensicReport {
    pub exitcode: u64,
    pub exitinfo1: u64,
    pub exitinfo2: u64,
    pub guest_rip: u64,
    pub guest_rax: u64,
    pub cycles: u64,
    pub watchdog_fires: u64,
}

pub struct Kaishakunin {
    pub hsave_phys: u64,
    pub host_vmcb_phys: u64,
    pub vmcb_phys: u64,
    pub iopm_phys: u64,
    pub msrpm_phys: u64,
    pub npt_cr3_phys: u64,
    pub arena_phys: u64,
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
unsafe fn rdtsc_serialized() -> u64 {
    let lo: u32;
    let hi: u32;
    asm!(
        "lfence",
        "rdtsc",
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack, preserves_flags),
    );
    ((hi as u64) << 32) | (lo as u64)
}

impl Kaishakunin {
    /// Inicializa AMD-V (SVM), bitmaps IOPM/MSRPM a `0xFF`, `HOST_VMCB` y jerarquía NPT de 4 niveles.
    pub fn init(cpu: &CpuInfo, exec_addr: ExecutableAddress) -> Result<Self, SvmError> {
        if !cpu.has_svm {
            return Err(SvmError::UnsupportedSvm);
        }
        if !cpu.has_npt {
            return Err(SvmError::UnsupportedNpt);
        }

        let vm_cr = unsafe { rdmsr(MSR_VM_CR) };
        if (vm_cr & VM_CR_SVMDIS) != 0 {
            return Err(SvmError::DisabledInBios);
        }

        // Traducir direcciones virtuales de todos los buffers estáticos alineados a 4 KiB
        let hsave_phys = exec_addr
            .virt_to_phys(HSAVE_AREA.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let host_vmcb_phys = exec_addr
            .virt_to_phys(HOST_VMCB.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let vmcb_phys = exec_addr
            .virt_to_phys(VMCB_AREA.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let iopm_phys = exec_addr
            .virt_to_phys(IOPM_AREA.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let msrpm_phys = exec_addr
            .virt_to_phys(MSRPM_AREA.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let pml4_phys = exec_addr
            .virt_to_phys(NPT_PML4.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let pdpt_phys = exec_addr
            .virt_to_phys(NPT_PDPT.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let pd_phys = exec_addr
            .virt_to_phys(NPT_PD.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let pt_phys = exec_addr
            .virt_to_phys(NPT_PT.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;
        let arena_phys = exec_addr
            .virt_to_phys(ARENA_PAGE.as_mut_ptr() as u64)
            .ok_or(SvmError::AddressTranslationFailed)?;

        // Activar EFER.SVME y registrar VM_HSAVE_PA
        unsafe {
            let efer = rdmsr(MSR_EFER);
            wrmsr(MSR_EFER, efer | EFER_SVME);
            wrmsr(MSR_VM_HSAVE_PA, hsave_phys);

            // Rellenar IOPM (12 KiB) y MSRPM (8 KiB) a 0xFF en tiempo de ejecución (denegar todo I/O y MSR)
            ptr::write_bytes(IOPM_AREA.as_mut_ptr() as *mut u8, 0xFF, size_of::<Iopm>());
            ptr::write_bytes(MSRPM_AREA.as_mut_ptr() as *mut u8, 0xFF, size_of::<Msrpm>());
            ptr::write_bytes(HOST_VMCB.as_mut_ptr(), 0, 1);
        }

        // Construir jerarquía NPT de 4 niveles mapeando ÚNICAMENTE GPA 0x1000 -> arena_phys
        let pml4_idx = ((ARENA_GPA >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((ARENA_GPA >> 30) & 0x1FF) as usize;
        let pd_idx = ((ARENA_GPA >> 21) & 0x1FF) as usize;
        let pt_idx = ((ARENA_GPA >> 12) & 0x1FF) as usize;

        unsafe {
            ptr::write_bytes(NPT_PML4.as_mut_ptr(), 0, 1);
            ptr::write_bytes(NPT_PDPT.as_mut_ptr(), 0, 1);
            ptr::write_bytes(NPT_PD.as_mut_ptr(), 0, 1);
            ptr::write_bytes(NPT_PT.as_mut_ptr(), 0, 1);

            (*NPT_PML4.as_mut_ptr()).entries[pml4_idx] = pdpt_phys | NPT_RWU;
            (*NPT_PDPT.as_mut_ptr()).entries[pdpt_idx] = pd_phys | NPT_RWU;
            (*NPT_PD.as_mut_ptr()).entries[pd_idx] = pt_phys | NPT_RWU;
            (*NPT_PT.as_mut_ptr()).entries[pt_idx] = arena_phys | NPT_RWU;
        }

        Ok(Self {
            hsave_phys,
            host_vmcb_phys,
            vmcb_phys,
            iopm_phys,
            msrpm_phys,
            npt_cr3_phys: pml4_phys,
            arena_phys,
        })
    }

    /// Resetea la página de la arena y el VMCB, drena residuos IRR, arma el Watchdog calibrado,
    /// ejecuta el huésped preservando TR en `HOST_VMCB` y retorna el reporte forense completo.
    pub fn run_arena(&self, code: &[u8]) -> Result<ForensicReport, SvmError> {
        if code.len() > 2048 {
            return Err(SvmError::ArenaTooLarge);
        }

        unsafe {
            // Drenar cualquier residuo previo del vector 0x40 en LAPIC IRR antes de armar la arena
            if apic::is_watchdog_irr_pending() {
                idt::drain_edge_watchdog_irq();
            }

            // Limpiar página de arena y copiar el binario plano en GPA 0x1000
            let arena_ptr = ARENA_PAGE.as_mut_ptr();
            ptr::write_bytes(arena_ptr, 0, 1);
            ptr::copy_nonoverlapping(code.as_ptr(), (*arena_ptr).bytes.as_mut_ptr(), code.len());

            // Reset completo del VMCB antes de cada ejecución
            let vmcb = &mut *VMCB_AREA.as_mut_ptr();
            ptr::write_bytes(vmcb as *mut Vmcb, 0, 1);

            // Control Area: confinamiento total Ring 0 (CR0/CR4 write, NMI, INVD, HLT, IOIO, MSR, SVM ops, WBINVD, XSETBV)
            vmcb.control.intercept_cr = INTERCEPT_CR0_WRITE | INTERCEPT_CR4_WRITE;
            vmcb.control.intercept_misc1 = INTERCEPT_INTR
                | INTERCEPT_NMI
                | INTERCEPT_INVD
                | INTERCEPT_HLT
                | INTERCEPT_IOIO_PROT
                | INTERCEPT_MSR_PROT
                | INTERCEPT_SHUTDOWN;
            vmcb.control.intercept_misc2 = INTERCEPT_VMRUN
                | INTERCEPT_VMMCALL
                | INTERCEPT_VMLOAD
                | INTERCEPT_VMSAVE
                | INTERCEPT_STGI
                | INTERCEPT_CLGI
                | INTERCEPT_SKINIT
                | INTERCEPT_WBINVD
                | INTERCEPT_XSETBV;
            vmcb.control.iopm_base_pa = self.iopm_phys;
            vmcb.control.msrpm_base_pa = self.msrpm_phys;
            vmcb.control.guest_asid = 1;
            vmcb.control.tlb_control = 1;
            vmcb.control.int_ctl = INT_CTL_V_INTR_MASKING;
            vmcb.control.np_enable = 1;
            vmcb.control.n_cr3 = self.npt_cr3_phys;

            // State Save Area: modo protegido plano de 32 bits (Ring 0) sin paginación interna
            let code_seg = VmcbSeg::flat32(0x0008, SEG_ATTRIB_CODE32_R0);
            let data_seg = VmcbSeg::flat32(0x0010, SEG_ATTRIB_DATA32_R0);
            vmcb.save.cs = code_seg;
            vmcb.save.ds = data_seg;
            vmcb.save.es = data_seg;
            vmcb.save.ss = data_seg;
            vmcb.save.fs = data_seg;
            vmcb.save.gs = data_seg;

            vmcb.save.cpl = 0;
            vmcb.save.efer = EFER_SVME;
            vmcb.save.cr0 = CR0_PE_ET;
            vmcb.save.cr3 = 0;
            vmcb.save.cr4 = 0;
            vmcb.save.dr6 = 0xFFFF_0FF0;
            vmcb.save.dr7 = 0x0000_0400;
            vmcb.save.rflags = 0x2;
            vmcb.save.rip = ARENA_GPA;
            vmcb.save.rsp = ARENA_STACK_GPA;
            vmcb.save.rax = 0;
            vmcb.save.g_pat = DEFAULT_G_PAT;

            let wd_before = idt::watchdog_fires();

            // Armar Watchdog calibrado (50 ms) y ejecutar huésped rodeado por RDTSC serializado
            apic::arm_watchdog_ms(apic::WATCHDOG_WINDOW_MS);
            let t0 = rdtsc_serialized();
            svm_run_guest(self.vmcb_phys, self.host_vmcb_phys);
            let t1 = rdtsc_serialized();
            apic::disarm_watchdog();

            let exitcode = ptr::read_volatile(&vmcb.control.exitcode);

            if exitcode == VMEXIT_INTR {
                // Drenar interrupción genuina del Watchdog hacia WATCHDOG_FIRES + EOI
                idt::drain_watchdog_irq();
            } else if apic::is_watchdog_irr_pending() {
                // Drenar vencimiento en el borde sin contaminar WATCHDOG_FIRES ni la siguiente arena
                idt::drain_edge_watchdog_irq();
            }

            let wd_after = idt::watchdog_fires();

            Ok(ForensicReport {
                exitcode,
                exitinfo1: ptr::read_volatile(&vmcb.control.exitinfo1),
                exitinfo2: ptr::read_volatile(&vmcb.control.exitinfo2),
                guest_rip: ptr::read_volatile(&vmcb.save.rip),
                guest_rax: ptr::read_volatile(&vmcb.save.rax),
                cycles: t1.wrapping_sub(t0),
                watchdog_fires: wd_after.saturating_sub(wd_before),
            })
        }
    }
}
