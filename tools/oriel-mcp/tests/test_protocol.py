"""Pruebas unitarias e integración NKCP v1 (Oriel)."""

from __future__ import annotations

from pathlib import Path

import pytest

from nest_mcp_bridge.protocol import (
    FEAT_LAPIC_WD,
    FEAT_NPT,
    FEAT_SVM,
    MSG_BOOT_INFO,
    MSG_FORENSIC_REPORT,
    NkcpProtocolError,
    crc32_ieee,
    encode_boot_info,
    encode_forensic_report,
    parse_stream,
)
from nest_mcp_bridge.server import oriel_inspect_capture

REPO_ROOT = Path(__file__).resolve().parents[3]
REAL_COM2_CAPTURE = REPO_ROOT / "target" / "oriel-com2.bin"


def test_crc32_standard_vector() -> None:
    assert crc32_ieee(b"123456789") == 0xCBF4_3926


def test_round_trip_boot_info_and_forensic_report() -> None:
    boot = encode_boot_info(
        seq=0,
        cpu_vendor=b"AuthenticAMD",
        features=FEAT_SVM | FEAT_NPT | FEAT_LAPIC_WD,
        kernel_pa=0x0FEF_5000,
        hhdm_offset=0xFFFF_8000_0000_0000,
    )
    rep = encode_forensic_report(
        seq=1,
        arena_id=4,
        verdict=1,
        exit_code=0x060,
        exit_info1=0,
        exit_info2=0,
        guest_rip=0x1007,
        guest_rax=0x6755_2776,
        tsc_cycles=133_985_100,
        watchdog_fires=1,
    )
    assert len(boot) == 48
    assert len(rep) == 80

    frames = parse_stream(boot + rep)
    assert len(frames) == 2

    f0 = frames[0]
    assert f0["seq"] == 0
    assert f0["msg_type"] == MSG_BOOT_INFO
    assert f0["crc_ok"] is True
    assert f0["payload"]["cpu_vendor"] == "AuthenticAMD"
    assert f0["payload"]["features"] == ["SVM", "NPT", "LAPIC_WD"]
    assert f0["payload"]["kernel_pa"] == 0x0FEF_5000
    assert f0["payload"]["hhdm_offset"] == 0xFFFF_8000_0000_0000

    f1 = frames[1]
    assert f1["seq"] == 1
    assert f1["msg_type"] == MSG_FORENSIC_REPORT
    assert f1["crc_ok"] is True
    assert f1["payload"]["arena_id"] == 4
    assert f1["payload"]["arena_name"] == "arena_infinite_spin"
    assert f1["payload"]["verdict_name"] == "RESCUED_OK"
    assert f1["payload"]["exit_code"] == 0x060
    assert f1["payload"]["guest_rax"] == 0x6755_2776
    assert f1["payload"]["watchdog_fires"] == 1


def test_rejects_single_bitflip_bad_magic_and_truncation() -> None:
    frame = bytearray(
        encode_boot_info(
            seq=0,
            cpu_vendor=b"AuthenticAMD",
            features=FEAT_SVM,
            kernel_pa=0x1000,
            hhdm_offset=0xFFFF_8000_0000_0000,
        )
    )

    # 1 bit corrompido -> fallo CRC32
    corrupted = bytearray(frame)
    corrupted[24] ^= 0x01
    with pytest.raises(NkcpProtocolError, match="CRC32"):
        parse_stream(bytes(corrupted))

    # Magic inválido
    bad_magic = bytearray(frame)
    bad_magic[0] = ord("X")
    with pytest.raises(NkcpProtocolError, match="Magic"):
        parse_stream(bytes(bad_magic))

    # Trama truncada (payload y cabecera)
    with pytest.raises(NkcpProtocolError, match="truncada"):
        parse_stream(bytes(frame[:-1]))
    with pytest.raises(NkcpProtocolError, match="truncada"):
        parse_stream(bytes(frame[:10]))


def test_integration_real_qemu_com2_capture() -> None:
    assert REAL_COM2_CAPTURE.is_file(), (
        f"No existe {REAL_COM2_CAPTURE}; ejecuta `make run` antes de pytest"
    )
    raw = REAL_COM2_CAPTURE.read_bytes()
    assert len(raw) == 368

    frames = parse_stream(raw)
    assert len(frames) == 5
    assert all(f["crc_ok"] for f in frames)

    # Trama 0: BootInfo
    boot = frames[0]
    assert boot["seq"] == 0
    assert boot["msg_type"] == MSG_BOOT_INFO
    assert boot["payload"]["cpu_vendor"] == "AuthenticAMD"
    assert set(boot["payload"]["features"]) >= {"SVM", "NPT", "LAPIC_WD"}
    assert boot["payload"]["kernel_pa"] > 0
    assert boot["payload"]["hhdm_offset"] == 0xFFFF_8000_0000_0000

    # Tramas 1..4: ForensicReport de las 4 arenas
    reports = frames[1:]
    assert [r["seq"] for r in reports] == [1, 2, 3, 4]
    assert [r["payload"]["arena_id"] for r in reports] == [1, 2, 3, 4]
    assert [r["payload"]["verdict"] for r in reports] == [1, 1, 1, 1]
    assert [r["payload"]["exit_code"] for r in reports] == [0x081, 0x078, 0x400, 0x060]

    assert reports[0]["payload"]["guest_rax"] == 0x1337
    assert reports[2]["payload"]["exit_info2"] == 0x0020_0000
    assert reports[3]["payload"]["guest_rax"] > 0x5914_0000
    assert reports[3]["payload"]["watchdog_fires"] >= 1

    # Verificar también la herramienta MCP oriel_inspect_capture directamente
    mcp_res = oriel_inspect_capture(str(REAL_COM2_CAPTURE))
    assert mcp_res["status"] == "OK"
    assert mcp_res["bytes"] == 368
    assert mcp_res["frame_count"] == 5
