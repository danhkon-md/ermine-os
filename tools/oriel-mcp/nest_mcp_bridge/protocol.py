"""Espejo exacto byte a byte del contrato binario NKCP v1 (`crates/nest-core/src/lib.rs`)."""

from __future__ import annotations

import struct
import zlib
from typing import Any

NKCP_MAGIC = b"NKCP"
NKCP_VERSION = 1

MSG_BOOT_INFO = 1
MSG_FORENSIC_REPORT = 2

HEADER_FMT = "<4sBBHII"
BOOT_INFO_FMT = "<12sIQQ"
FORENSIC_REPORT_FMT = "<IIQQQQQQQ"

HEADER_STRUCT = struct.Struct(HEADER_FMT)
BOOT_INFO_STRUCT = struct.Struct(BOOT_INFO_FMT)
FORENSIC_REPORT_STRUCT = struct.Struct(FORENSIC_REPORT_FMT)

HEADER_SIZE = HEADER_STRUCT.size  # 16 bytes
BOOT_INFO_SIZE = BOOT_INFO_STRUCT.size  # 32 bytes
FORENSIC_REPORT_SIZE = FORENSIC_REPORT_STRUCT.size  # 64 bytes

assert HEADER_SIZE == 16
assert BOOT_INFO_SIZE == 32
assert FORENSIC_REPORT_SIZE == 64

FEAT_SVM = 1 << 0
FEAT_NPT = 1 << 1
FEAT_VMX = 1 << 2
FEAT_LAPIC_WD = 1 << 3
FEAT_KVM_SYMBIOTIC = 1 << 4

ARENA_NAMES: dict[int, str] = {
    1: "arena_clean",
    2: "arena_hostile_cli",
    3: "arena_npf_violation",
    4: "arena_infinite_spin",
    5: "arena_hostile_clgi",
    6: "arena_hostile_io",
    7: "arena_hostile_msr",
    8: "arena_hostile_invd",
    9: "arena_symbiotic_clean",
}

VERDICT_NAMES: dict[int, str] = {
    0: "FAIL",
    1: "RESCUED_OK",
}


class NkcpProtocolError(ValueError):
    """Error estricto al decodificar o validar una trama NKCP v1."""


def crc32_ieee(data: bytes) -> int:
    """CRC-32/ISO-HDLC IEEE (0xEDB88320), idéntico bit a bit a `nest_core::crc32_ieee`."""
    return zlib.crc32(data) & 0xFFFF_FFFF


def encode_boot_info(
    seq: int,
    cpu_vendor: bytes,
    features: int,
    kernel_pa: int,
    hhdm_offset: int,
) -> bytes:
    """Codifica una trama `NkcpBootInfo` completa (48 bytes)."""
    if len(cpu_vendor) != 12:
        raise ValueError("cpu_vendor debe medir exactamente 12 bytes")
    payload = BOOT_INFO_STRUCT.pack(cpu_vendor, features, kernel_pa, hhdm_offset)
    header_prefix = struct.pack(
        "<4sBBHI", NKCP_MAGIC, NKCP_VERSION, MSG_BOOT_INFO, BOOT_INFO_SIZE, seq
    )
    crc = crc32_ieee(header_prefix + payload)
    return header_prefix + struct.pack("<I", crc) + payload


def encode_forensic_report(
    seq: int,
    arena_id: int,
    verdict: int,
    exit_code: int,
    exit_info1: int,
    exit_info2: int,
    guest_rip: int,
    guest_rax: int,
    tsc_cycles: int,
    watchdog_fires: int,
) -> bytes:
    """Codifica una trama `NkcpForensicReport` completa (80 bytes)."""
    payload = FORENSIC_REPORT_STRUCT.pack(
        arena_id,
        verdict,
        exit_code,
        exit_info1,
        exit_info2,
        guest_rip,
        guest_rax,
        tsc_cycles,
        watchdog_fires,
    )
    header_prefix = struct.pack(
        "<4sBBHI",
        NKCP_MAGIC,
        NKCP_VERSION,
        MSG_FORENSIC_REPORT,
        FORENSIC_REPORT_SIZE,
        seq,
    )
    crc = crc32_ieee(header_prefix + payload)
    return header_prefix + struct.pack("<I", crc) + payload


def _decode_features(mask: int) -> list[str]:
    names: list[str] = []
    if mask & FEAT_SVM:
        names.append("SVM")
    if mask & FEAT_NPT:
        names.append("NPT")
    if mask & FEAT_VMX:
        names.append("VMX")
    if mask & FEAT_LAPIC_WD:
        names.append("LAPIC_WD")
    if mask & FEAT_KVM_SYMBIOTIC:
        names.append("KVM_SYMBIOTIC")
    return names


def parse_stream(data: bytes, *, check_sequence: bool = True) -> list[dict[str, Any]]:
    """Decodifica y valida estrictamente un flujo binario NKCP v1 (1+ tramas, empezando por BootInfo)."""
    if not data:
        raise NkcpProtocolError("Flujo NKCP vacío: se requiere al menos la trama inicial BootInfo")

    frames: list[dict[str, Any]] = []
    offset = 0
    total_len = len(data)
    expected_seq = 0

    while offset < total_len:
        if total_len - offset < HEADER_SIZE:
            raise NkcpProtocolError(
                f"Trama truncada en cabecera en offset {offset} (restan {total_len - offset} bytes)"
            )

        header_raw = data[offset : offset + HEADER_SIZE]
        magic, version, msg_type, payload_len, seq, crc32_rx = HEADER_STRUCT.unpack(header_raw)

        if magic != NKCP_MAGIC:
            raise NkcpProtocolError(f"Magic inválido en offset {offset}: {magic!r}")
        if version != NKCP_VERSION:
            raise NkcpProtocolError(f"Versión NKCP no soportada en offset {offset}: {version}")

        expected_payload_len = {
            MSG_BOOT_INFO: BOOT_INFO_SIZE,
            MSG_FORENSIC_REPORT: FORENSIC_REPORT_SIZE,
        }.get(msg_type)
        if expected_payload_len is None:
            raise NkcpProtocolError(f"Tipo de mensaje NKCP desconocido en offset {offset}: {msg_type}")
        if payload_len != expected_payload_len:
            raise NkcpProtocolError(
                f"Longitud de payload inválida para msg_type={msg_type} en offset {offset}: "
                f"recibido={payload_len}, esperado={expected_payload_len}"
            )

        frame_end = offset + HEADER_SIZE + payload_len
        if frame_end > total_len:
            raise NkcpProtocolError(
                f"Trama truncada en payload en offset {offset}: "
                f"necesita {HEADER_SIZE + payload_len} B, disponibles {total_len - offset} B"
            )

        if offset == 0:
            if msg_type != MSG_BOOT_INFO or seq != 0:
                raise NkcpProtocolError(
                    f"La primera trama NKCP debe ser BootInfo (msg_type=1, seq=0), "
                    f"recibido msg_type={msg_type}, seq={seq}"
                )
        elif check_sequence and seq != expected_seq:
            raise NkcpProtocolError(
                f"Secuencia NKCP discontinua en offset {offset}: recibido={seq}, esperado={expected_seq}"
            )

        payload_raw = data[offset + HEADER_SIZE : frame_end]
        crc32_calc = crc32_ieee(header_raw[:12] + payload_raw)
        if crc32_calc != crc32_rx:
            raise NkcpProtocolError(
                f"CRC32 inválido en seq={seq} (offset {offset}): "
                f"recibido={crc32_rx:#010x}, calculado={crc32_calc:#010x}"
            )

        if msg_type == MSG_BOOT_INFO:
            vendor_raw, features, kernel_pa, hhdm_offset = BOOT_INFO_STRUCT.unpack(payload_raw)
            body: dict[str, Any] = {
                "cpu_vendor": vendor_raw.decode("ascii", errors="replace"),
                "features_mask": features,
                "features": _decode_features(features),
                "kernel_pa": kernel_pa,
                "kernel_pa_hex": f"{kernel_pa:#018x}",
                "hhdm_offset": hhdm_offset,
                "hhdm_offset_hex": f"{hhdm_offset:#018x}",
            }
            type_name = "BootInfo"
        else:
            (
                arena_id,
                verdict,
                exit_code,
                exit_info1,
                exit_info2,
                guest_rip,
                guest_rax,
                tsc_cycles,
                watchdog_fires,
            ) = FORENSIC_REPORT_STRUCT.unpack(payload_raw)
            body = {
                "arena_id": arena_id,
                "arena_name": (
                    ARENA_NAMES[arena_id]
                    if arena_id in ARENA_NAMES
                    else (f"custom_arena_{arena_id}" if arena_id >= 10 else f"unknown_{arena_id}")
                ),
                "verdict": verdict,
                "verdict_name": VERDICT_NAMES.get(verdict, f"UNKNOWN_{verdict}"),
                "exit_code": exit_code,
                "exit_code_hex": f"{exit_code:#05x}",
                "exit_info1": exit_info1,
                "exit_info1_hex": f"{exit_info1:#x}",
                "exit_info2": exit_info2,
                "exit_info2_hex": f"{exit_info2:#x}",
                "guest_rip": guest_rip,
                "guest_rip_hex": f"{guest_rip:#x}",
                "guest_rax": guest_rax,
                "guest_rax_hex": f"{guest_rax:#x}",
                "tsc_cycles": tsc_cycles,
                "watchdog_fires": watchdog_fires,
            }
            type_name = "ForensicReport"

        frames.append(
            {
                "seq": seq,
                "version": version,
                "msg_type": msg_type,
                "msg_type_name": type_name,
                "payload_len": payload_len,
                "crc32": f"{crc32_rx:#010x}",
                "crc_ok": True,
                "payload": body,
            }
        )

        offset = frame_end
        expected_seq += 1

    return frames
