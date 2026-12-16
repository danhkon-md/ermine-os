//! Escapado y utilidades mínimas de serialización JSON (RFC 8259) sin dependencias externas.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

/// Escapa una cadena UTF-8 para ser embebida entre comillas dobles en JSON válido (RFC 8259).
pub fn escape_json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Devuelve un literal de cadena JSON entrecomillado y escapado.
pub fn json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    out.push_str(&escape_json_str(input));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_special_and_control_characters() {
        assert_eq!(json_str("hola \"mundo\"\\ruta\n\t\x01"), "\"hola \\\"mundo\\\"\\\\ruta\\n\\t\\u0001\"");
        assert_eq!(escape_json_str("a\rb\x08c\x0cd"), "a\\rb\\bc\\fd");
    }
}
