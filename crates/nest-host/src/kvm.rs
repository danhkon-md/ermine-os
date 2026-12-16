//! Motor Linux `/dev/kvm` con aislamiento equivalente a Kaishakunin y Watchdog preemptivo `SIGUSR1`.
//! Todo el código `unsafe` de `crates/nest-host` vive estrictamente confinado en este módulo con RAII.

use std::arch::asm;
use std::arch::x86_64::__cpuid;
use std::ffi::CString;
use std::fmt;
use std::mem::{offset_of, size_of};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use nest_core::{FEAT_KVM_SYMBIOTIC, FEAT_NPT, FEAT_SVM, FEAT_VMX};

use crate::vellum::VellumManifest;

pub const ARENA_GPA: u64 = 0x0000_1000;
/// Reserva mínima de pila al final de la región mapeada para que el código nunca invada `RSP`.
pub const GUEST_STACK_RESERVE: usize = 256;

// Constantes ioctl exactas verificadas contra `<linux/kvm.h>` en Linux 6.12 x86_64
const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
const KVM_CREATE_VM: libc::c_ulong = 0xAE01;
const KVM_GET_VCPU_MMAP_SIZE: libc::c_ulong = 0xAE04;
const KVM_CREATE_VCPU: libc::c_ulong = 0xAE41;
const KVM_SET_USER_MEMORY_REGION: libc::c_ulong = 0x4020_AE46;
const KVM_RUN: libc::c_ulong = 0xAE80;
const KVM_GET_REGS: libc::c_ulong = 0x8090_AE81;
const KVM_SET_REGS: libc::c_ulong = 0x4090_AE82;
const KVM_GET_SREGS: libc::c_ulong = 0x8138_AE83;
const KVM_SET_SREGS: libc::c_ulong = 0x4138_AE84;
const KVM_SET_SIGNAL_MASK: libc::c_ulong = 0x4004_AE8B;
const KVM_ENABLE_CAP: libc::c_ulong = 0x4068_AEA3;
const KVM_X86_SET_MSR_FILTER: libc::c_ulong = 0x4188_AEC6;

const KVM_API_VERSION_EXPECTED: i32 = 12;
const KVM_CAP_X86_USER_SPACE_MSR: u32 = 188;
const KVM_MSR_EXIT_REASON_FILTER: u64 = 1 << 2; // 4
const KVM_MSR_FILTER_DEFAULT_DENY: u32 = 1;
const KVM_MSR_FILTER_READ: u32 = 1 << 0;
const KVM_MSR_FILTER_WRITE: u32 = 1 << 1;

// Códigos `kvm_run.exit_reason`
const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_INTR: u32 = 10;
const KVM_EXIT_X86_RDMSR: u32 = 29;
const KVM_EXIT_X86_WRMSR: u32 = 30;

// Códigos normalizados compatibles con el contrato forense NKCP v1 (equivalencia AMD-V SVM)
pub const EXIT_INTR: u64 = 0x060;
pub const EXIT_HLT: u64 = 0x078;
pub const EXIT_IOIO: u64 = 0x07B;
pub const EXIT_MSR: u64 = 0x07C;
pub const EXIT_SHUTDOWN: u64 = 0x07F;
pub const EXIT_NPF: u64 = 0x400;

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct KvmRegs {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KvmMsrFilterRange {
    flags: u32,
    nmsrs: u32,
    base: u32,
    _pad: u32,
    bitmap: *mut u8,
}

impl Default for KvmMsrFilterRange {
    fn default() -> Self {
        Self {
            flags: 0,
            nmsrs: 0,
            base: 0,
            _pad: 0,
            bitmap: ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KvmMsrFilter {
    flags: u32,
    _pad: u32,
    ranges: [KvmMsrFilterRange; 16],
}

impl Default for KvmMsrFilter {
    fn default() -> Self {
        Self {
            flags: 0,
            _pad: 0,
            ranges: [KvmMsrFilterRange::default(); 16],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KvmEnableCap {
    cap: u32,
    flags: u32,
    args: [u64; 4],
    pad: [u8; 64],
}

#[repr(C)]
struct KvmSignalMask64 {
    len: u32,
    sigset: [u8; 8],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KvmRunIo {
    direction: u8,
    size: u8,
    port: u16,
    count: u32,
    data_offset: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KvmRunMmio {
    phys_addr: u64,
    data: [u8; 8],
    len: u32,
    is_write: u8,
    _pad: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KvmRunMsr {
    error: u8,
    _pad: [u8; 7],
    reason: u32,
    index: u32,
    data: u64,
}

/// Prefijo ABI de los primeros 288 bytes de `struct kvm_run` (Linux 6.12 x86_64).
/// El tamaño real del mapeo compartido con el kernel se obtiene siempre vía `KVM_GET_VCPU_MMAP_SIZE`.
/// Jamás se crea una referencia `&mut KvmRunPrefix` viva durante `KVM_RUN`; todo acceso se realiza
/// mediante puntero crudo (`*mut u8`) y `AtomicU8::from_ptr` para evitar UB de aliasing.
#[repr(C)]
struct KvmRunPrefix {
    request_interrupt_window: u8,
    immediate_exit: u8,
    padding1: [u8; 6],
    exit_reason: u32,
    ready_for_interrupt_injection: u8,
    if_flag: u8,
    flags: u16,
    cr8: u64,
    apic_base: u64,
    payload: [u8; 256],
}

const OFFSET_IMMEDIATE_EXIT: usize = offset_of!(KvmRunPrefix, immediate_exit);
const OFFSET_EXIT_REASON: usize = offset_of!(KvmRunPrefix, exit_reason);
const OFFSET_PAYLOAD: usize = offset_of!(KvmRunPrefix, payload);

// Aserciones ABI en tiempo de compilación verificadas frente a `<linux/kvm.h>` de Linux 6.12 x86_64
const _: () = {
    assert!(size_of::<KvmUserspaceMemoryRegion>() == 32);
    assert!(size_of::<KvmSegment>() == 24);
    assert!(size_of::<KvmDtable>() == 16);

    assert!(size_of::<KvmRegs>() == 144);
    assert!(offset_of!(KvmRegs, rip) == 128);
    assert!(offset_of!(KvmRegs, rflags) == 136);

    assert!(size_of::<KvmSregs>() == 312);
    assert!(offset_of!(KvmSregs, cs) == 0);
    assert!(offset_of!(KvmSregs, cr0) == 224);
    assert!(offset_of!(KvmSregs, efer) == 264);

    assert!(size_of::<KvmMsrFilterRange>() == 24);
    assert!(size_of::<KvmMsrFilter>() == 392);
    assert!(offset_of!(KvmMsrFilter, flags) == 0);
    assert!(offset_of!(KvmMsrFilter, ranges) == 8);

    assert!(size_of::<KvmEnableCap>() == 104);
    assert!(offset_of!(KvmEnableCap, cap) == 0);
    assert!(offset_of!(KvmEnableCap, args) == 8);

    assert!(size_of::<KvmRunPrefix>() == 288);
    assert!(OFFSET_IMMEDIATE_EXIT == 1);
    assert!(OFFSET_EXIT_REASON == 8);
    assert!(OFFSET_PAYLOAD == 32);

    assert!(offset_of!(KvmRunIo, direction) == 0);
    assert!(offset_of!(KvmRunIo, size) == 1);
    assert!(offset_of!(KvmRunIo, port) == 2);
    assert!(offset_of!(KvmRunIo, count) == 4);
    assert!(offset_of!(KvmRunIo, data_offset) == 8);

    assert!(offset_of!(KvmRunMmio, phys_addr) == 0);
    assert!(offset_of!(KvmRunMmio, data) == 8);
    assert!(offset_of!(KvmRunMmio, len) == 16);
    assert!(offset_of!(KvmRunMmio, is_write) == 20);

    assert!(offset_of!(KvmRunMsr, error) == 0);
    assert!(offset_of!(KvmRunMsr, reason) == 8);
    assert!(offset_of!(KvmRunMsr, index) == 12);
    assert!(offset_of!(KvmRunMsr, data) == 16);
};

#[derive(Debug, PartialEq, Eq)]
pub enum KvmError {
    OpenFailed(i32),
    UnsupportedApiVersion(i32),
    UnsupportedCapability(&'static str),
    IoctlFailed(&'static str, i32),
    MmapFailed(i32),
    ArenaTooLarge { code_len: usize, max_code_len: usize },
    SignalSetupFailed(i32),
}

impl fmt::Display for KvmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenFailed(e) => write!(f, "failed to open /dev/kvm (errno={e})"),
            Self::UnsupportedApiVersion(v) => write!(f, "unexpected KVM API version {v}"),
            Self::UnsupportedCapability(cap) => write!(
                f,
                "unsupported capability '{cap}' in symbiotic /dev/kvm mode"
            ),
            Self::IoctlFailed(op, e) => write!(f, "KVM ioctl {op} failed (errno={e})"),
            Self::MmapFailed(e) => write!(f, "mmap failed (errno={e})"),
            Self::ArenaTooLarge {
                code_len,
                max_code_len,
            } => write!(
                f,
                "arena size {code_len} B exceeds safe code limit {max_code_len} B (stack reserve {GUEST_STACK_RESERVE} B)"
            ),
            Self::SignalSetupFailed(e) => write!(f, "SIGUSR1 watchdog setup failed (err={e})"),
        }
    }
}

impl std::error::Error for KvmError {}

#[derive(Copy, Clone, Debug)]
pub struct HostCpuInfo {
    pub vendor: [u8; 12],
    pub features: u32,
}

impl HostCpuInfo {
    pub fn detect() -> Self {
        let basic = __cpuid(0x0000_0000);
        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&basic.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&basic.edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&basic.ecx.to_le_bytes());

        let mut features = FEAT_KVM_SYMBIOTIC;
        if basic.eax >= 1 && (__cpuid(0x0000_0001).ecx & (1 << 5)) != 0 {
            features |= FEAT_VMX;
        }
        let max_ext = __cpuid(0x8000_0000).eax;
        if max_ext >= 0x8000_0001 && (__cpuid(0x8000_0001).ecx & (1 << 2)) != 0 {
            features |= FEAT_SVM;
            if max_ext >= 0x8000_000A && (__cpuid(0x8000_000A).edx & 1) != 0 {
                features |= FEAT_NPT;
            }
        }

        Self { vendor, features }
    }

    pub fn vendor_str(&self) -> &str {
        std::str::from_utf8(&self.vendor).unwrap_or("<invalid>")
    }
}

#[derive(Copy, Clone, Debug)]
pub struct KvmForensicOutcome {
    pub kvm_exit_reason: u32,
    pub exit_code: u64,
    pub exit_info1: u64,
    pub exit_info2: u64,
    pub guest_rip: u64,
    pub guest_rax: u64,
    pub tsc_cycles: u64,
    pub watchdog_fires: u64,
}

// Wrappers RAII para garantizar cierre de FDs y munmap en cualquier ruta de salida
struct OwnedFd(libc::c_int);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

struct MmapRegion {
    ptr: *mut libc::c_void,
    len: usize,
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.ptr != libc::MAP_FAILED && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }
}

#[inline]
fn last_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

#[inline]
fn rdtsc_serialized() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Resultado persistente de la instalación única del handler `SIGUSR1` a nivel de proceso.
/// El handler `sigusr1_noop` tiene alcance de proceso (POSIX `sigaction`), por lo que se instala
/// una sola vez vía `OnceLock` evitando carreras entre ejecuciones o tests concurrentes y
/// preservando cualquier error de `sigaction` en llamadas subsecuentes.
static SIGUSR1_HANDLER_INIT: OnceLock<Result<(), i32>> = OnceLock::new();

extern "C" fn sigusr1_noop(_sig: libc::c_int) {}

fn ensure_sigusr1_handler() -> Result<(), KvmError> {
    let res = *SIGUSR1_HANDLER_INIT.get_or_init(|| unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigusr1_noop as *const () as usize;
        sa.sa_flags = 0; // SIN SA_RESTART: KVM_RUN debe retornar inmediatamente con EINTR
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(libc::SIGUSR1, &sa, ptr::null_mut()) != 0 {
            Err(last_errno())
        } else {
            Ok(())
        }
    });
    res.map_err(KvmError::SignalSetupFailed)
}

fn flat32_segment(selector: u16, is_code: bool) -> KvmSegment {
    KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector,
        type_: if is_code { 0xB } else { 0x3 },
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

fn default_tss32_segment() -> KvmSegment {
    KvmSegment {
        base: 0,
        limit: 0xFFFF,
        selector: 0x18,
        type_: 0xB, // 32-bit busy TSS
        present: 1,
        dpl: 0,
        db: 0,
        s: 0,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

/// Ejecuta una arena en binario plano bajo `/dev/kvm` respetando estrictamente su manifiesto `.vellum`.
///
/// Políticas de capacidades en Modo Simbiótico Fase 3B:
/// - `allow_io = true`: **rechazado** explícitamente con `KvmError::UnsupportedCapability("allow_io")`
///   (el Modo Simbiótico nunca concede acceso directo a puertos de E/S x86 físicos a una cápsula).
/// - `allow_msr = false`: activa `KVM_CAP_X86_USER_SPACE_MSR` + `KVM_X86_SET_MSR_FILTER` (`DEFAULT_DENY`),
///   interceptando accesos MSR en userspace (`EXIT_MSR = 0x07C`).
/// - `allow_msr = true`: permitido explícitamente omitiendo `KVM_X86_SET_MSR_FILTER`, delegando el manejo
///   al filtro estándar en-kernel de KVM sin salida `KVM_EXIT_X86_WRMSR`/`RDMSR` a userspace.
pub fn run_arena_kvm(
    manifest: &VellumManifest,
    code: &[u8],
) -> Result<KvmForensicOutcome, KvmError> {
    if manifest.allow_io {
        return Err(KvmError::UnsupportedCapability("allow_io"));
    }

    let mem_size = manifest.max_mem_bytes as usize;
    let max_code_len = mem_size.saturating_sub(GUEST_STACK_RESERVE);
    if code.len() > max_code_len {
        return Err(KvmError::ArenaTooLarge {
            code_len: code.len(),
            max_code_len,
        });
    }

    ensure_sigusr1_handler()?;

    unsafe {
        let kvm_path = CString::new("/dev/kvm").unwrap();
        let raw_kvm = libc::open(kvm_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if raw_kvm < 0 {
            return Err(KvmError::OpenFailed(last_errno()));
        }
        let kvm_fd = OwnedFd(raw_kvm);

        let api_ver = libc::ioctl(kvm_fd.0, KVM_GET_API_VERSION, 0);
        if api_ver != KVM_API_VERSION_EXPECTED {
            return Err(KvmError::UnsupportedApiVersion(api_ver));
        }

        let raw_vm = libc::ioctl(kvm_fd.0, KVM_CREATE_VM, 0);
        if raw_vm < 0 {
            return Err(KvmError::IoctlFailed("KVM_CREATE_VM", last_errno()));
        }
        let vm_fd = OwnedFd(raw_vm);

        // Si `.vellum` deniega MSRs (`allow_msr = false`), activar filtro MSR DEFAULT_DENY -> userspace.
        // Si `allow_msr = true`, se omite el filtro y KVM aplica su emulación estándar en-kernel.
        if !manifest.allow_msr {
            let mut cap = KvmEnableCap {
                cap: KVM_CAP_X86_USER_SPACE_MSR,
                flags: 0,
                args: [KVM_MSR_EXIT_REASON_FILTER, 0, 0, 0],
                pad: [0; 64],
            };
            if libc::ioctl(vm_fd.0, KVM_ENABLE_CAP, &mut cap) < 0 {
                return Err(KvmError::IoctlFailed(
                    "KVM_ENABLE_CAP(USER_SPACE_MSR)",
                    last_errno(),
                ));
            }
            // Linux KVM rechaza DEFAULT_DENY con 0 rangos (EINVAL); un rango de 8 MSRs con bitmap=0x00
            // mantiene denegación total (bit 0 = deny) en todo el espacio MSR.
            let mut deny_bitmap: [u8; 1] = [0x00];
            let mut ranges = [KvmMsrFilterRange::default(); 16];
            ranges[0] = KvmMsrFilterRange {
                flags: KVM_MSR_FILTER_READ | KVM_MSR_FILTER_WRITE,
                nmsrs: 8,
                base: 0,
                _pad: 0,
                bitmap: deny_bitmap.as_mut_ptr(),
            };
            let filter = KvmMsrFilter {
                flags: KVM_MSR_FILTER_DEFAULT_DENY,
                _pad: 0,
                ranges,
            };
            if libc::ioctl(vm_fd.0, KVM_X86_SET_MSR_FILTER, &filter) < 0 {
                return Err(KvmError::IoctlFailed(
                    "KVM_X86_SET_MSR_FILTER",
                    last_errno(),
                ));
            }
        }

        // Reservar memoria anónima alineada a página para la arena (`max_mem_bytes`)
        let guest_mem_ptr = libc::mmap(
            ptr::null_mut(),
            mem_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if guest_mem_ptr == libc::MAP_FAILED {
            return Err(KvmError::MmapFailed(last_errno()));
        }
        let guest_mem = MmapRegion {
            ptr: guest_mem_ptr,
            len: mem_size,
        };
        ptr::copy_nonoverlapping(code.as_ptr(), guest_mem.ptr as *mut u8, code.len());

        let mem_region = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: ARENA_GPA,
            memory_size: manifest.max_mem_bytes,
            userspace_addr: guest_mem.ptr as u64,
        };
        if libc::ioctl(vm_fd.0, KVM_SET_USER_MEMORY_REGION, &mem_region) < 0 {
            return Err(KvmError::IoctlFailed(
                "KVM_SET_USER_MEMORY_REGION",
                last_errno(),
            ));
        }

        let raw_vcpu = libc::ioctl(vm_fd.0, KVM_CREATE_VCPU, 0);
        if raw_vcpu < 0 {
            return Err(KvmError::IoctlFailed("KVM_CREATE_VCPU", last_errno()));
        }
        let vcpu_fd = OwnedFd(raw_vcpu);

        let mmap_size = libc::ioctl(kvm_fd.0, KVM_GET_VCPU_MMAP_SIZE, 0);
        if mmap_size < (size_of::<KvmRunPrefix>() as i32) {
            return Err(KvmError::IoctlFailed(
                "KVM_GET_VCPU_MMAP_SIZE",
                last_errno(),
            ));
        }

        let run_ptr = libc::mmap(
            ptr::null_mut(),
            mmap_size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            vcpu_fd.0,
            0,
        );
        if run_ptr == libc::MAP_FAILED {
            return Err(KvmError::MmapFailed(last_errno()));
        }
        let kvm_run_map = MmapRegion {
            ptr: run_ptr,
            len: mmap_size as usize,
        };
        // Puntero crudo compartido (jamás creamos `&mut KvmRunPrefix` durante KVM_RUN)
        let kvm_run_ptr: *mut u8 = kvm_run_map.ptr as *mut u8;

        // Configurar vCPU en modo protegido plano de 32 bits sin paginación interna (idéntico a nest-boot)
        let mut sregs = KvmSregs::default();
        if libc::ioctl(vcpu_fd.0, KVM_GET_SREGS, &mut sregs) < 0 {
            return Err(KvmError::IoctlFailed("KVM_GET_SREGS", last_errno()));
        }
        sregs.cs = flat32_segment(0x0008, true);
        sregs.ds = flat32_segment(0x0010, false);
        sregs.es = flat32_segment(0x0010, false);
        sregs.fs = flat32_segment(0x0010, false);
        sregs.gs = flat32_segment(0x0010, false);
        sregs.ss = flat32_segment(0x0010, false);
        sregs.tr = default_tss32_segment();
        sregs.idt = KvmDtable::default();
        sregs.gdt = KvmDtable::default();
        sregs.cr0 = 0x0000_0011; // PE | ET, sin PG
        sregs.cr3 = 0;
        sregs.cr4 = 0;
        sregs.efer = 0;
        if libc::ioctl(vcpu_fd.0, KVM_SET_SREGS, &sregs) < 0 {
            return Err(KvmError::IoctlFailed("KVM_SET_SREGS", last_errno()));
        }

        let regs = KvmRegs {
            rip: ARENA_GPA,
            rsp: ARENA_GPA + manifest.max_mem_bytes - 0x10,
            rflags: 0x2,
            ..KvmRegs::default()
        };
        if libc::ioctl(vcpu_fd.0, KVM_SET_REGS, &regs) < 0 {
            return Err(KvmError::IoctlFailed("KVM_SET_REGS", last_errno()));
        }

        // Bloquear SIGUSR1 en el hilo vCPU (`pthread_sigmask` devuelve el código de error directamente)
        let mut usr1_set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut usr1_set);
        libc::sigaddset(&mut usr1_set, libc::SIGUSR1);

        let mut old_mask: libc::sigset_t = std::mem::zeroed();
        let block_rc = libc::pthread_sigmask(libc::SIG_BLOCK, &usr1_set, &mut old_mask);
        if block_rc != 0 {
            return Err(KvmError::SignalSetupFailed(block_rc));
        }

        let mut run_sigset = old_mask;
        libc::sigdelset(&mut run_sigset, libc::SIGUSR1);
        let mut kvm_mask = KvmSignalMask64 {
            len: 8,
            sigset: [0u8; 8],
        };
        ptr::copy_nonoverlapping(
            (&run_sigset as *const libc::sigset_t) as *const u8,
            kvm_mask.sigset.as_mut_ptr(),
            8,
        );
        if libc::ioctl(vcpu_fd.0, KVM_SET_SIGNAL_MASK, &kvm_mask) < 0 {
            let ioctl_err = last_errno();
            let restore_rc = libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, ptr::null_mut());
            if restore_rc != 0 {
                return Err(KvmError::SignalSetupFailed(restore_rc));
            }
            return Err(KvmError::IoctlFailed("KVM_SET_SIGNAL_MASK", ioctl_err));
        }

        // Armar Watchdog preemptivo en hilo dedicado cancelable por Condvar
        let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
        let watchdog_fired = Arc::new(AtomicBool::new(false));
        let watchdog_kill_err = Arc::new(AtomicI32::new(0));
        let vcpu_pthread = libc::pthread_self() as usize;
        let immediate_exit_addr = kvm_run_ptr.add(OFFSET_IMMEDIATE_EXIT) as usize;
        let timeout_ms = manifest.timeout_ms;

        let wd_done = Arc::clone(&done_pair);
        let wd_fired = Arc::clone(&watchdog_fired);
        let wd_kill_err = Arc::clone(&watchdog_kill_err);
        let wd_handle = thread::spawn(move || {
            let (lock, cvar) = &*wd_done;
            let guard = lock.lock().unwrap();
            let (guard, _) = cvar
                .wait_timeout_while(guard, Duration::from_millis(timeout_ms), |done| !*done)
                .unwrap();
            if !*guard {
                wd_fired.store(true, Ordering::Release);
                // Acceso atómico directo por puntero crudo sin ningún `&mut KvmRunPrefix` vivo
                let imm = AtomicU8::from_ptr(immediate_exit_addr as *mut u8);
                imm.store(1, Ordering::Release);
                let mut kill_rc =
                    libc::pthread_kill(vcpu_pthread as libc::pthread_t, libc::SIGUSR1);
                if kill_rc != 0 && kill_rc != libc::ESRCH {
                    thread::yield_now();
                    kill_rc = libc::pthread_kill(vcpu_pthread as libc::pthread_t, libc::SIGUSR1);
                    if kill_rc != 0 && kill_rc != libc::ESRCH {
                        wd_kill_err.store(kill_rc, Ordering::Release);
                    }
                }
            }
        });

        let t0 = rdtsc_serialized();
        let mut run_err: Option<i32> = None;
        let mut interrupted_by_watchdog = false;

        let zero_ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };

        loop {
            let ret = libc::ioctl(vcpu_fd.0, KVM_RUN, 0);
            if ret == 0 {
                let reason =
                    ptr::read_volatile(kvm_run_ptr.add(OFFSET_EXIT_REASON) as *const u32);
                if reason == KVM_EXIT_INTR {
                    if watchdog_fired.load(Ordering::Acquire) {
                        interrupted_by_watchdog = true;
                        break;
                    }
                    // Señal externa ajena al watchdog: consumir SIGUSR1 pendiente (bloqueada fuera
                    // de KVM_RUN) para evitar livelock y reintentar KVM_RUN sin jamás marcar WD=1.
                    while libc::sigtimedwait(&usr1_set, ptr::null_mut(), &zero_ts) > 0 {}
                    continue;
                }
                break;
            }
            let err = last_errno();
            if err == libc::EINTR {
                if watchdog_fired.load(Ordering::Acquire) {
                    interrupted_by_watchdog = true;
                    break;
                }
                // Consumir SIGUSR1 pendiente (si la hubo) antes de reintentar KVM_RUN
                while libc::sigtimedwait(&usr1_set, ptr::null_mut(), &zero_ts) > 0 {}
                continue;
            }
            run_err = Some(err);
            break;
        }
        let t1 = rdtsc_serialized();

        // Cancelar Watchdog inmediatamente y hacer join() SIEMPRE antes de leer payload / liberar mmap
        {
            let (lock, cvar) = &*done_pair;
            let mut done = lock.lock().unwrap();
            *done = true;
            cvar.notify_one();
        }
        let _ = wd_handle.join();

        // Drenar cualquier SIGUSR1 pendiente en el hilo vCPU y restaurar máscara original
        while libc::sigtimedwait(&usr1_set, ptr::null_mut(), &zero_ts) > 0 {}
        let restore_rc = libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, ptr::null_mut());

        if let Some(err) = run_err {
            return Err(KvmError::IoctlFailed("KVM_RUN", err));
        }
        if restore_rc != 0 {
            return Err(KvmError::SignalSetupFailed(restore_rc));
        }
        let kill_err = watchdog_kill_err.load(Ordering::Acquire);
        if kill_err != 0 {
            return Err(KvmError::SignalSetupFailed(kill_err));
        }

        // Capturar registros forenses del huésped tras el corte
        let mut out_regs = KvmRegs::default();
        if libc::ioctl(vcpu_fd.0, KVM_GET_REGS, &mut out_regs) < 0 {
            return Err(KvmError::IoctlFailed("KVM_GET_REGS", last_errno()));
        }

        // Lecturas por puntero crudo fuera de KVM_RUN y después de wd_handle.join()
        let payload_ptr = kvm_run_ptr.add(OFFSET_PAYLOAD);
        let (kvm_reason, exit_code, exit_info1, exit_info2, wd_count) = if interrupted_by_watchdog {
            // Único camino autorizado para producir EXIT_INTR (0x060) con watchdog_fires = 1
            (KVM_EXIT_INTR, EXIT_INTR, 0, 0, 1)
        } else {
            let reason = ptr::read_volatile(kvm_run_ptr.add(OFFSET_EXIT_REASON) as *const u32);
            match reason {
                KVM_EXIT_HLT => (reason, EXIT_HLT, 0, 0, 0),
                KVM_EXIT_MMIO => {
                    let mmio = ptr::read_unaligned(payload_ptr as *const KvmRunMmio);
                    // Flags equivalentes a #NPF (bit 1 write, bit 2 user, bit 32 final GPA)
                    let info1 = (1u64 << 32)
                        | (1u64 << 2)
                        | if mmio.is_write != 0 { 1u64 << 1 } else { 0 };
                    (reason, EXIT_NPF, info1, mmio.phys_addr, 0)
                }
                KVM_EXIT_IO => {
                    let io = ptr::read_unaligned(payload_ptr as *const KvmRunIo);
                    // Equivalente funcional (no idéntico bit a bit a VMCB SVM):
                    // KVM expone puerto/tamaño/dirección pero no bit A32 ni siguiente RIP.
                    // info1 = (port << 16) | size_bits | dir_bit; info2 = RIP de la instrucción `out`/`in`.
                    let is_in = if io.direction == 0 { 1u64 } else { 0u64 };
                    let sz_bit = match io.size {
                        1 => 1u64 << 4,
                        2 => 1u64 << 5,
                        4 => 1u64 << 6,
                        _ => 0,
                    };
                    let info1 = ((io.port as u64) << 16) | sz_bit | is_in;
                    (reason, EXIT_IOIO, info1, out_regs.rip, 0)
                }
                KVM_EXIT_X86_WRMSR => {
                    let msr = ptr::read_unaligned(payload_ptr as *const KvmRunMsr);
                    // Equivalente funcional (no idéntico bit a bit a VMCB SVM):
                    // info1 = 1 (WRMSR, igual que SVM), info2 = índice MSR (en SVM VMCB.exitinfo2 es 0).
                    (reason, EXIT_MSR, 1, msr.index as u64, 0)
                }
                KVM_EXIT_X86_RDMSR => {
                    let msr = ptr::read_unaligned(payload_ptr as *const KvmRunMsr);
                    (reason, EXIT_MSR, 0, msr.index as u64, 0)
                }
                KVM_EXIT_SHUTDOWN => (reason, EXIT_SHUTDOWN, 0, 0, 0),
                other => (other, other as u64, 0, 0, 0),
            }
        };

        Ok(KvmForensicOutcome {
            kvm_exit_reason: kvm_reason,
            exit_code,
            exit_info1,
            exit_info2,
            guest_rip: out_regs.rip,
            guest_rax: out_regs.rax,
            tsc_cycles: t1.wrapping_sub(t0),
            watchdog_fires: wd_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vellum::CairnAccess;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    fn test_manifest(name: &str, timeout_ms: u64, allow_io: bool, allow_msr: bool) -> VellumManifest {
        VellumManifest {
            version: 1,
            name: name.to_string(),
            arena: "arena_test".to_string(),
            max_mem_bytes: 4096,
            timeout_ms,
            allow_io,
            allow_msr,
            cairn_access: CairnAccess::None,
            cairn_object_id: 0,
        }
    }

    #[test]
    fn external_sigusr1_before_timeout_never_produces_spurious_watchdog() {
        // Caso A: bucle finito (~15-30 ms): mov ecx, 0x0200_0000; dec ecx; jnz -3; mov eax, 0x1337; hlt
        const FINITE_LOOP_CODE: &[u8] = &[
            0xB9, 0x00, 0x00, 0x00, 0x04, // mov ecx, 0x0400_0000 (~30-50 ms)
            0x49,                         // dec ecx
            0x75, 0xFD,                   // jnz -3
            0xB8, 0x37, 0x13, 0x00, 0x00, // mov eax, 0x1337
            0xF4,                         // hlt
        ];

        let target_tid = Arc::new(AtomicUsize::new(0));
        let stop_sender = Arc::new(AtomicBool::new(false));
        let sent_signals = Arc::new(AtomicUsize::new(0));

        let tid_ref = Arc::clone(&target_tid);
        let stop_ref = Arc::clone(&stop_sender);
        let sent_ref = Arc::clone(&sent_signals);
        let sender = thread::spawn(move || {
            while tid_ref.load(Ordering::Acquire) == 0 {
                thread::yield_now();
            }
            let tid = tid_ref.load(Ordering::Acquire) as libc::pthread_t;
            // Dar margen para que run_arena_kvm termine KVM_CREATE_VM/setup y entre en KVM_RUN
            thread::sleep(Duration::from_millis(8));
            while !stop_ref.load(Ordering::Acquire) {
                unsafe {
                    let _ = libc::pthread_kill(tid, libc::SIGUSR1);
                }
                sent_ref.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(3));
            }
        });

        let m_finite = test_manifest("ext_sigusr1_finite", 500, false, false);
        let vcpu_tid_pub = Arc::clone(&target_tid);
        let outcome = thread::spawn(move || {
            let me = unsafe { libc::pthread_self() as usize };
            vcpu_tid_pub.store(me, Ordering::Release);
            run_arena_kvm(&m_finite, FINITE_LOOP_CODE)
        })
        .join()
        .unwrap()
        .expect("arena finita bajo SIGUSR1 externa debe terminar limpiamente");

        stop_sender.store(true, Ordering::Release);
        sender.join().unwrap();

        assert!(sent_signals.load(Ordering::Relaxed) >= 1);
        assert_eq!(outcome.exit_code, EXIT_HLT);
        assert_eq!(outcome.guest_rax, 0x1337);
        assert_eq!(
            outcome.watchdog_fires, 0,
            "SIGUSR1 externa jamás debe producir WD=1"
        );

        // Caso B: bucle infinito (cli; inc eax; jmp -3) con timeout_ms=90 y SIGUSR1 externa a 15ms y 30ms
        const SPIN_CODE: &[u8] = &[
            0xB8, 0x00, 0x00, 0x14, 0x59, // mov eax, 0x5914_0000
            0xFA,                         // cli
            0x40,                         // inc eax
            0xEB, 0xFD,                   // jmp -3
        ];

        let spin_tid = Arc::new(AtomicUsize::new(0));
        let spin_tid_ref = Arc::clone(&spin_tid);
        let early_sender = thread::spawn(move || {
            while spin_tid_ref.load(Ordering::Acquire) == 0 {
                thread::yield_now();
            }
            let tid = spin_tid_ref.load(Ordering::Acquire) as libc::pthread_t;
            thread::sleep(Duration::from_millis(15));
            unsafe {
                let _ = libc::pthread_kill(tid, libc::SIGUSR1);
            }
            thread::sleep(Duration::from_millis(15));
            unsafe {
                let _ = libc::pthread_kill(tid, libc::SIGUSR1);
            }
        });

        let m_spin = test_manifest("ext_sigusr1_spin", 90, false, false);
        let spin_tid_pub = Arc::clone(&spin_tid);
        let t_start = Instant::now();
        let spin_out = thread::spawn(move || {
            let me = unsafe { libc::pthread_self() as usize };
            spin_tid_pub.store(me, Ordering::Release);
            run_arena_kvm(&m_spin, SPIN_CODE)
        })
        .join()
        .unwrap()
        .expect("arena infinita debe esperar al watchdog real");
        let elapsed = t_start.elapsed();
        early_sender.join().unwrap();

        assert!(
            elapsed >= Duration::from_millis(75),
            "corte prematuro ante SIGUSR1 externa: elapsed={elapsed:?}"
        );
        assert_eq!(spin_out.exit_code, EXIT_INTR);
        assert_eq!(spin_out.watchdog_fires, 1);
        assert!(spin_out.guest_rax > 0x5914_0000);
    }
}
