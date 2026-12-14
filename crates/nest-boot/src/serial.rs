//! Driver mínimo de puerto serie 16550A en COM1 (`0x3F8`).

use core::arch::asm;
use core::fmt;

const COM1_PORT: u16 = 0x3F8;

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

pub struct Com1;

impl Com1 {
    pub fn init() -> Self {
        unsafe {
            outb(COM1_PORT + 1, 0x00); // Deshabilitar interrupciones
            outb(COM1_PORT + 3, 0x80); // Habilitar DLAB (divisor baud rate)
            outb(COM1_PORT + 0, 0x01); // Divisor low = 1 (115200 baudios)
            outb(COM1_PORT + 1, 0x00); // Divisor high = 0
            outb(COM1_PORT + 3, 0x03); // 8 bits, sin paridad, 1 bit de parada (8N1)
            outb(COM1_PORT + 2, 0xC7); // Habilitar FIFO, limpiar colas, umbral 14 bytes
            outb(COM1_PORT + 4, 0x0B); // OUT2 + RTS + DSR
        }
        Self
    }

    #[inline]
    fn is_transmit_empty(&self) -> bool {
        unsafe { (inb(COM1_PORT + 5) & 0x20) != 0 }
    }

    pub fn write_byte(&self, byte: u8) {
        while !self.is_transmit_empty() {
            core::hint::spin_loop();
        }
        unsafe {
            outb(COM1_PORT, byte);
        }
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
