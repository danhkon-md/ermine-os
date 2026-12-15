//! Bindings mínimos `#[repr(C)]` para el protocolo Limine v8 (alineados con `limine/limine.h`).

use core::cell::UnsafeCell;
use core::ptr;

#[repr(transparent)]
pub struct LimineSlot<T>(UnsafeCell<T>);

// SAFETY: Limine escribe las respuestas antes de transferir el control a `_start`;
// el kernel ejecuta en un solo núcleo con interrupciones deshabilitadas durante el arranque.
unsafe impl<T> Sync for LimineSlot<T> {}

impl<T> LimineSlot<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    pub fn as_ptr(&self) -> *const T {
        self.0.get()
    }
}

#[used]
#[link_section = ".limine_requests_start"]
static LIMINE_REQUESTS_START_MARKER: [u64; 4] = [
    0xf6b8_f4b3_9de7_d1ae,
    0xfab9_1a69_40fc_b9cf,
    0x785c_6ed0_15d3_e316,
    0x181e_920a_7852_b9d9,
];

#[used]
#[link_section = ".limine_requests"]
static LIMINE_BASE_REVISION: LimineSlot<[u64; 3]> = LimineSlot::new([
    0xf956_2b2d_5c95_a6c8,
    0x6a7b_3849_4453_6bdc,
    3,
]);

#[used]
#[link_section = ".limine_requests"]
static FRAMEBUFFER_REQUEST: LimineSlot<FramebufferRequest> =
    LimineSlot::new(FramebufferRequest::new());

#[used]
#[link_section = ".limine_requests"]
static EXECUTABLE_ADDRESS_REQUEST: LimineSlot<ExecutableAddressRequest> =
    LimineSlot::new(ExecutableAddressRequest::new());

#[used]
#[link_section = ".limine_requests"]
static HHDM_REQUEST: LimineSlot<HhdmRequest> = LimineSlot::new(HhdmRequest::new());

#[used]
#[link_section = ".limine_requests_end"]
static LIMINE_REQUESTS_END_MARKER: [u64; 2] = [
    0xadc0_e053_1bb1_0d03,
    0x9572_709f_3176_4c62,
];

#[repr(C)]
pub struct FramebufferRequest {
    id: [u64; 4],
    revision: u64,
    response: *const FramebufferResponse,
}

impl FramebufferRequest {
    const fn new() -> Self {
        Self {
            id: [
                0xc7b1_dd30_df4c_8b88,
                0x0a82_e883_a194_f07b,
                0x9d58_27dc_d881_dd75,
                0xa314_8604_f6fa_b11b,
            ],
            revision: 0,
            response: ptr::null(),
        }
    }
}

#[repr(C)]
pub struct FramebufferResponse {
    pub revision: u64,
    pub framebuffer_count: u64,
    pub framebuffers: *const *const Framebuffer,
}

#[repr(C)]
pub struct Framebuffer {
    pub address: *mut u8,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub unused: [u8; 7],
    pub edid_size: u64,
    pub edid: *const u8,
    pub mode_count: u64,
    pub modes: *const u8,
}

#[repr(C)]
pub struct ExecutableAddressRequest {
    id: [u64; 4],
    revision: u64,
    response: *const ExecutableAddressResponse,
}

impl ExecutableAddressRequest {
    const fn new() -> Self {
        Self {
            id: [
                0xc7b1_dd30_df4c_8b88,
                0x0a82_e883_a194_f07b,
                0x71ba_7686_3cc5_5f63,
                0xb264_4a48_c516_a487,
            ],
            revision: 0,
            response: ptr::null(),
        }
    }
}

#[repr(C)]
pub struct ExecutableAddressResponse {
    pub revision: u64,
    pub physical_base: u64,
    pub virtual_base: u64,
}

#[repr(C)]
pub struct HhdmRequest {
    id: [u64; 4],
    revision: u64,
    response: *const HhdmResponse,
}

impl HhdmRequest {
    const fn new() -> Self {
        Self {
            id: [
                0xc7b1_dd30_df4c_8b88,
                0x0a82_e883_a194_f07b,
                0x48dc_f1cb_8ad2_b852,
                0x6398_4e95_9a98_244b,
            ],
            revision: 0,
            response: ptr::null(),
        }
    }
}

#[repr(C)]
pub struct HhdmResponse {
    pub revision: u64,
    pub offset: u64,
}

#[derive(Copy, Clone)]
pub struct ExecutableAddress {
    pub physical_base: u64,
    pub virtual_base: u64,
}

impl ExecutableAddress {
    /// Convierte una dirección virtual estática dentro de la imagen ELF del kernel a su dirección física real.
    #[inline]
    pub fn virt_to_phys(&self, vaddr: u64) -> Option<u64> {
        vaddr
            .checked_sub(self.virtual_base)
            .and_then(|offset| self.physical_base.checked_add(offset))
    }
}

#[derive(Copy, Clone)]
pub struct FramebufferInfo {
    pub count: u64,
    pub width: u64,
    pub height: u64,
    pub bpp: u16,
    pub pitch: u64,
}

pub fn base_revision_supported() -> bool {
    // SAFETY: lectura volátil de la palabra parcheada por Limine antes de `_start`.
    let rev = unsafe { ptr::read_volatile(LIMINE_BASE_REVISION.as_ptr()) };
    rev[2] == 0
}

pub fn executable_address() -> Option<ExecutableAddress> {
    // SAFETY: lectura volátil del puntero de respuesta parcheado por Limine.
    let req = unsafe { ptr::read_volatile(EXECUTABLE_ADDRESS_REQUEST.as_ptr()) };
    if req.response.is_null() {
        return None;
    }

    // SAFETY: Limine garantiza que `response` apunta a una estructura válida cuando no es nulo.
    let resp = unsafe { &*req.response };
    Some(ExecutableAddress {
        physical_base: resp.physical_base,
        virtual_base: resp.virtual_base,
    })
}

pub fn hhdm_offset() -> Option<u64> {
    // SAFETY: lectura volátil del puntero de respuesta parcheado por Limine.
    let req = unsafe { ptr::read_volatile(HHDM_REQUEST.as_ptr()) };
    if req.response.is_null() {
        return None;
    }

    // SAFETY: Limine garantiza que `response` apunta a una estructura válida cuando no es nulo.
    let resp = unsafe { &*req.response };
    Some(resp.offset)
}

pub fn framebuffer_info() -> Option<FramebufferInfo> {
    // SAFETY: lectura volátil del puntero de respuesta parcheado por Limine.
    let req = unsafe { ptr::read_volatile(FRAMEBUFFER_REQUEST.as_ptr()) };
    if req.response.is_null() {
        return None;
    }

    // SAFETY: Limine garantiza que `response` apunta a una estructura válida cuando no es nulo.
    let resp = unsafe { &*req.response };
    if resp.framebuffer_count == 0 || resp.framebuffers.is_null() {
        return None;
    }

    // SAFETY: hay al menos un framebuffer en el arreglo de punteros.
    let fb_ptr = unsafe { *resp.framebuffers };
    if fb_ptr.is_null() {
        return None;
    }

    // SAFETY: puntero no nulo provisto por Limine.
    let fb = unsafe { &*fb_ptr };
    Some(FramebufferInfo {
        count: resp.framebuffer_count,
        width: fb.width,
        height: fb.height,
        bpp: fb.bpp,
        pitch: fb.pitch,
    })
}
