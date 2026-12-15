//! GDT propia de 64 bits, TSS de 104 bytes y pilas dedicadas IST1 (`#DF`) / IST2 (`NMI`).

use core::cell::UnsafeCell;
use core::mem::size_of;

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const KERNEL_TSS: u16 = 0x18;

const GDT_KERNEL_CODE64: u64 = 0x00AF_9A00_0000_FFFF;
const GDT_KERNEL_DATA64: u64 = 0x00CF_9200_0000_FFFF;
const TSS_TYPE_AVAILABLE_64: u64 = 0x89; // Present=1, DPL=0, System=0, Type=0x9 (Available 64-bit TSS)

const IST_STACK_SIZE: usize = 8192;

extern "C" {
    fn gdt_load_and_reload(gdtr: *const Gdtr, tss_selector: u16);
}

#[repr(C, packed)]
pub struct Gdtr {
    limit: u16,
    base: u64,
}

#[repr(C, packed)]
struct Tss64 {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}

impl Tss64 {
    const fn zeroed() -> Self {
        Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: 0,
        }
    }
}

#[repr(C, align(16))]
struct IstStack {
    bytes: [u8; IST_STACK_SIZE],
}

impl IstStack {
    const fn zeroed() -> Self {
        Self {
            bytes: [0; IST_STACK_SIZE],
        }
    }
}

#[repr(C, align(8))]
struct GdtTable {
    entries: [u64; 5], // 0x00 Null, 0x08 Code64, 0x10 Data64, 0x18..0x27 TSS (16 bytes)
}

impl GdtTable {
    const fn zeroed() -> Self {
        Self { entries: [0; 5] }
    }
}

struct StaticCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for StaticCell<T> {}

static GDT: StaticCell<GdtTable> = StaticCell(UnsafeCell::new(GdtTable::zeroed()));
static TSS: StaticCell<Tss64> = StaticCell(UnsafeCell::new(Tss64::zeroed()));
static DF_IST1_STACK: StaticCell<IstStack> = StaticCell(UnsafeCell::new(IstStack::zeroed()));
static NMI_IST2_STACK: StaticCell<IstStack> = StaticCell(UnsafeCell::new(IstStack::zeroed()));

const _: () = {
    assert!(size_of::<Tss64>() == 104);
    assert!(size_of::<GdtTable>() == 40);
};

#[derive(Copy, Clone)]
pub struct GdtInfo {
    pub cs: u16,
    pub ds: u16,
    pub tss: u16,
    pub ist1_top: u64,
    pub ist2_top: u64,
}

/// Instala la GDT propia de 64 bits, configura el TSS con IST1 (`#DF`) e IST2 (`NMI`),
/// recarga `CS=0x08` vía `retfq` y carga `TR=0x18` con `ltr`.
pub fn init() -> GdtInfo {
    unsafe {
        // Tope de cada pila de 8 KiB en `.bss`, alineado estrictamente a 16 bytes
        let ist1_top = ((DF_IST1_STACK.0.get() as u64) + (IST_STACK_SIZE as u64)) & !0xFu64;
        let ist2_top = ((NMI_IST2_STACK.0.get() as u64) + (IST_STACK_SIZE as u64)) & !0xFu64;

        let tss = &mut *TSS.0.get();
        tss.ist[0] = ist1_top; // IST1 -> vector 8 (#DF)
        tss.ist[1] = ist2_top; // IST2 -> vector 2 (NMI)
        tss.iomap_base = size_of::<Tss64>() as u16;

        let tss_base = tss as *const Tss64 as u64;
        let tss_limit = (size_of::<Tss64>() - 1) as u64;

        // Descriptor TSS de 16 bytes en selector 0x18 (tipo 0x89: Available 64-bit TSS)
        let tss_low = (tss_limit & 0xFFFF)
            | ((tss_base & 0x00FF_FFFF) << 16)
            | (TSS_TYPE_AVAILABLE_64 << 40)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_base >> 24) & 0xFF) << 56);
        let tss_high = tss_base >> 32;

        let gdt = &mut *GDT.0.get();
        gdt.entries[0] = 0;
        gdt.entries[1] = GDT_KERNEL_CODE64;
        gdt.entries[2] = GDT_KERNEL_DATA64;
        gdt.entries[3] = tss_low;
        gdt.entries[4] = tss_high;

        let gdtr = Gdtr {
            limit: (size_of::<GdtTable>() - 1) as u16,
            base: gdt as *const GdtTable as u64,
        };

        gdt_load_and_reload(&gdtr as *const Gdtr, KERNEL_TSS);

        GdtInfo {
            cs: KERNEL_CS,
            ds: KERNEL_DS,
            tss: KERNEL_TSS,
            ist1_top,
            ist2_top,
        }
    }
}
