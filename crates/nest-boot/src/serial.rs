//! Drivers mínimos de puertos serie 16550A: COM1 (`0x3F8`, texto idempotente) y COM2 (`0x2F8`, binario NKCP).

use core::arch::asm;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

pub const COM1_PORT: u16 = 0x3F8;
pub const COM2_PORT: u16 = 0x2F8;

const LSR_THRE: u8 = 1 << 5; // Transmitter Holding Register Empty (0x20)
const LSR_TEMT: u8 = 1 << 6; // Transmitter Empty (0x40)

static COM1_INITIALIZED: AtomicBool = AtomicBool::new(false);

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

pub struct SerialPort {
    base: u16,
}

impl SerialPort {
    pub fn init(base: u16) -> Self {
        unsafe {
            outb(base + 1, 0x00); // Deshabilitar interrupciones
            outb(base + 3, 0x80); // Habilitar DLAB (divisor baud rate)
            outb(base + 0, 0x01); // Divisor low = 1 (115200 baudios)
            outb(base + 1, 0x00); // Divisor high = 0
            outb(base + 3, 0x03); // 8 bits, sin paridad, 1 bit de parada (8N1)
            outb(base + 2, 0xC7); // Habilitar FIFO, limpiar colas, umbral 14 bytes
            outb(base + 4, 0x0B); // OUT2 + RTS + DSR
        }
        Self { base }
    }

    #[inline]
    pub const fn existing(base: u16) -> Self {
        Self { base }
    }

    #[inline]
    fn is_transmit_empty(&self) -> bool {
        unsafe { (inb(self.base + 5) & LSR_THRE) != 0 }
    }

    #[inline]
    fn is_transmitter_idle(&self) -> bool {
        unsafe { (inb(self.base + 5) & LSR_TEMT) != 0 }
    }

    pub fn write_byte(&self, byte: u8) {
        while !self.is_transmit_empty() {
            core::hint::spin_loop();
        }
        unsafe {
            outb(self.base, byte);
        }
    }

    /// Transmite bytes crudos sin traducción `\n` -> `\r\n` (canal binario NKCP).
    pub fn write_bytes(&self, data: &[u8]) {
        for &byte in data {
            self.write_byte(byte);
        }
    }

    /// Espera al bit 6 (`TEMT`) del LSR (`base + 5`) para asegurar vaciado total del transmisor.
    pub fn flush(&self) {
        while !self.is_transmitter_idle() {
            core::hint::spin_loop();
        }
    }
}

pub struct Com1(SerialPort);

impl Com1 {
    /// Inicializa `COM1` una sola vez (idempotente): `panic` y los handlers de excepción
    /// jamás reinicializan ni vacían la FIFO perdiendo logs previos.
    pub fn init() -> Self {
        if COM1_INITIALIZED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Self(SerialPort::init(COM1_PORT))
        } else {
            Self(SerialPort::existing(COM1_PORT))
        }
    }

    #[inline]
    pub fn write_byte(&self, byte: u8) {
        self.0.write_byte(byte);
    }
}

impl fmt::Write for Com1 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
        Ok(())
    }
}

pub struct Com2(SerialPort);

impl Com2 {
    pub fn init() -> Self {
        Self(SerialPort::init(COM2_PORT))
    }

    #[inline]
    pub fn write_bytes(&self, data: &[u8]) {
        self.0.write_bytes(data);
    }

    #[inline]
    pub fn flush(&self) {
        self.0.flush();
    }
}
