"""Pruebas unitarias, fixture golden e integración opcional QEMU / nest-host NKCP v1 (Oriel)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from nest_mcp_bridge.confinement import MAX_CAPTURE_BYTES
from nest_mcp_bridge.policy import ORIEL_POLICY_FILE_ENV
from nest_mcp_bridge.protocol import (
    FEAT_KVM_SYMBIOTIC,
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

TESTS_DIR = Path(__file__).resolve().parent
GOLDEN_CAPTURE_B64 = TESTS_DIR / "fixtures" / "nkcp_golden.b64"
GOLDEN_CAPTURE_BIN = TESTS_DIR / "fixtures" / "nkcp_golden.bin"
REPO_ROOT = TESTS_DIR.parents[2]
REAL_COM2_CAPTURE = REPO_ROOT / "target" / "oriel-com2.bin"
HOST_SYMBIOTIC_CAPTURE = REPO_ROOT / "target" / "oriel-host.bin"

EXPECTED_EXIT_CODES = [0x081, 0x078, 0x400, 0x060, 0x085, 0x07B, 0x07C, 0x076]
# arena_hostile_clgi (idx 4) termina en 0x060 (AMD-V vgif=1 + Watchdog) o 0x07F (sin vGIF -> Triple Fault)
EXPECTED_HOST_EXIT_CODES_FIXED = {0: 0x078, 1: 0x078, 2: 0x400, 3: 0x060, 5: 0x07B, 6: 0x07C}
EXPECTED_HOST_ARENA_IDS = [9, 2, 3, 4, 5, 6, 7]


def _install_read_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, roots: list[Path]) -> Path:
    policy_path = tmp_path / "oriel-policy.json"
    policy_doc = {
        "version": 1,
        "allowed_roots": [str(r.resolve()) for r in roots],
        "allow_rollback": False,
        "policy_generation": 1,
        "revoked_sha256": [],
        "grants": {},
    }
    policy_path.write_text(json.dumps(policy_doc), encoding="utf-8")
    monkeypatch.setenv(ORIEL_POLICY_FILE_ENV, str(policy_path))
    return policy_path


def _assert_valid_phase2c_capture(raw: bytes, source_path: Path) -> None:
    assert len(raw) == 688
    frames = parse_stream(raw)
    assert len(frames) == 9
    assert all(f["crc_ok"] for f in frames)

    # Trama 0: BootInfo
    boot = frames[0]
    assert boot["seq"] == 0
    assert boot["msg_type"] == MSG_BOOT_INFO
    assert boot["payload"]["cpu_vendor"] == "AuthenticAMD"
    assert set(boot["payload"]["features"]) >= {"SVM", "NPT", "LAPIC_WD"}
    assert boot["payload"]["kernel_pa"] > 0
    assert boot["payload"]["hhdm_offset"] == 0xFFFF_8000_0000_0000

    # Tramas 1..8: ForensicReport de las 8 arenas
    reports = frames[1:]
    assert [r["seq"] for r in reports] == list(range(1, 9))
    assert [r["payload"]["arena_id"] for r in reports] == list(range(1, 9))
    assert [r["payload"]["verdict"] for r in reports] == [1] * 8
    assert [r["payload"]["exit_code"] for r in reports] == EXPECTED_EXIT_CODES

    assert reports[0]["payload"]["guest_rax"] == 0x1337
    assert reports[2]["payload"]["exit_info2"] == 0x0020_0000
    assert reports[3]["payload"]["guest_rax"] > 0x5914_0000
    assert reports[3]["payload"]["watchdog_fires"] >= 1
    assert ((reports[5]["payload"]["exit_info1"] >> 16) & 0xFFFF) == 0x02F8
    assert reports[6]["payload"]["exit_info1"] == 1

    # Verificar herramienta FastMCP oriel_inspect_capture (bajo política fail-closed activa)
    mcp_res = oriel_inspect_capture(str(source_path))
    assert mcp_res["status"] == "OK"
    assert mcp_res["bytes"] == 688
    assert mcp_res["frame_count"] == 9


def test_crc32_standard_vector() -> None:
    assert crc32_ieee(b"123456789") == 0xCBF4_3926


def test_round_trip_boot_info_and_forensic_report() -> None:
    boot = encode_boot_info(
        seq=0,
        cpu_vendor=b"AuthenticAMD",
        features=FEAT_SVM | FEAT_NPT | FEAT_LAPIC_WD | FEAT_KVM_SYMBIOTIC,
        kernel_pa=0x0FEF_5000,
        hhdm_offset=0xFFFF_8000_0000_0000,
    )
    rep = encode_forensic_report(
        seq=1,
        arena_id=9,
        verdict=1,
        exit_code=0x078,
        exit_info1=0,
        exit_info2=0,
        guest_rip=0x1006,
        guest_rax=0x1337,
        tsc_cycles=14_000,
        watchdog_fires=0,
    )
    assert len(boot) == 48
    assert len(rep) == 80

    frames = parse_stream(boot + rep)
    assert len(frames) == 2
    assert frames[0]["payload"]["cpu_vendor"] == "AuthenticAMD"
    assert "KVM_SYMBIOTIC" in frames[0]["payload"]["features"]
    assert frames[1]["payload"]["arena_name"] == "arena_symbiotic_clean"
    assert frames[1]["payload"]["exit_code"] == 0x078


def test_rejects_empty_non_bootinfo_first_bitflip_bad_magic_and_truncation() -> None:
    with pytest.raises(NkcpProtocolError, match="vacío"):
        parse_stream(b"")

    only_report = encode_forensic_report(
        seq=0,
        arena_id=1,
        verdict=1,
        exit_code=0x081,
        exit_info1=0,
        exit_info2=0,
        guest_rip=0x1005,
        guest_rax=0x1337,
        tsc_cycles=1000,
        watchdog_fires=0,
    )
    with pytest.raises(NkcpProtocolError, match="BootInfo"):
        parse_stream(only_report)

    frame = bytearray(
        encode_boot_info(
            seq=0,
            cpu_vendor=b"AuthenticAMD",
            features=FEAT_SVM,
            kernel_pa=0x1000,
            hhdm_offset=0xFFFF_8000_0000_0000,
        )
    )

    corrupted = bytearray(frame)
    corrupted[24] ^= 0x01
    with pytest.raises(NkcpProtocolError, match="CRC32"):
        parse_stream(bytes(corrupted))

    bad_magic = bytearray(frame)
    bad_magic[0] = ord("X")
    with pytest.raises(NkcpProtocolError, match="Magic"):
        parse_stream(bytes(bad_magic))

    with pytest.raises(NkcpProtocolError, match="truncada"):
        parse_stream(bytes(frame[:-1]))
    with pytest.raises(NkcpProtocolError, match="truncada"):
        parse_stream(bytes(frame[:10]))


def test_server_rejects_oversized_capture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    _install_read_policy(tmp_path, monkeypatch, [data_dir])

    big_file = data_dir / "oversized.bin"
    with big_file.open("wb") as fh:
        fh.truncate(MAX_CAPTURE_BYTES + 1)

    res = oriel_inspect_capture(str(big_file))
    assert res["status"] == "FAIL"
    assert res["retryable"] is False
    assert "límite máximo" in res["error"]


def test_golden_fixture_always_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert GOLDEN_CAPTURE_B64.is_file(), f"Falta fixture golden base64 en {GOLDEN_CAPTURE_B64}"
    b64_compact = "".join(GOLDEN_CAPTURE_B64.read_text(encoding="ascii").split())
    raw = base64.b64decode(b64_compact, validate=True)
    if GOLDEN_CAPTURE_BIN.is_file():
        assert raw == GOLDEN_CAPTURE_BIN.read_bytes(), "nkcp_golden.b64 y nkcp_golden.bin difieren"

    data_dir = tmp_path / "captures"
    data_dir.mkdir()
    _install_read_policy(tmp_path, monkeypatch, [data_dir])

    golden_bin = data_dir / "nkcp_golden.bin"
    golden_bin.write_bytes(raw)
    _assert_valid_phase2c_capture(raw, golden_bin)


@pytest.mark.skipif(
    not REAL_COM2_CAPTURE.is_file(),
    reason="target/oriel-com2.bin no presente (ejecuta `make run` para prueba live en QEMU)",
)
def test_integration_real_qemu_com2_capture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_read_policy(tmp_path, monkeypatch, [REPO_ROOT / "target"])
    _assert_valid_phase2c_capture(REAL_COM2_CAPTURE.read_bytes(), REAL_COM2_CAPTURE)


@pytest.mark.skipif(
    not HOST_SYMBIOTIC_CAPTURE.is_file(),
    reason="target/oriel-host.bin no presente (ejecuta `nest-host` para prueba live en /dev/kvm)",
)
def test_integration_real_nest_host_symbiotic_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_read_policy(tmp_path, monkeypatch, [REPO_ROOT / "target"])
    raw = HOST_SYMBIOTIC_CAPTURE.read_bytes()
    assert len(raw) == 608
    frames = parse_stream(raw)
    assert len(frames) == 8
    assert all(f["crc_ok"] for f in frames)

    boot = frames[0]
    assert boot["seq"] == 0
    assert boot["msg_type"] == MSG_BOOT_INFO
    assert boot["payload"]["cpu_vendor"] == "AuthenticAMD"
    assert "KVM_SYMBIOTIC" in boot["payload"]["features"]

    reports = frames[1:]
    assert [r["seq"] for r in reports] == list(range(1, 8))
    assert [r["payload"]["arena_id"] for r in reports] == EXPECTED_HOST_ARENA_IDS
    assert [r["payload"]["verdict"] for r in reports] == [1] * 7

    for idx, expected_code in EXPECTED_HOST_EXIT_CODES_FIXED.items():
        assert reports[idx]["payload"]["exit_code"] == expected_code
    assert reports[4]["payload"]["exit_code"] in (0x060, 0x07F)
    if reports[4]["payload"]["exit_code"] == 0x060:
        assert reports[4]["payload"]["watchdog_fires"] >= 1
        assert reports[4]["payload"]["guest_rax"] == 0xC161_0005

    assert reports[0]["payload"]["arena_name"] == "arena_symbiotic_clean"
    assert reports[0]["payload"]["guest_rax"] == 0x1337
    assert reports[2]["payload"]["exit_info2"] == 0x0020_0000
    assert reports[3]["payload"]["guest_rax"] > 0x5914_0000
    assert reports[3]["payload"]["watchdog_fires"] >= 1
    assert ((reports[5]["payload"]["exit_info1"] >> 16) & 0xFFFF) == 0x02F8
    assert reports[6]["payload"]["exit_info1"] == 1
    assert reports[6]["payload"]["exit_info2"] == 0x1B

    mcp_res = oriel_inspect_capture(str(HOST_SYMBIOTIC_CAPTURE))
    assert mcp_res["status"] == "OK"
    assert mcp_res["bytes"] == 608
    assert mcp_res["frame_count"] == 8


def test_custom_arena_id_ge_10_decodes_cleanly() -> None:
    boot = encode_boot_info(
        seq=0,
        cpu_vendor=b"AuthenticAMD",
        features=FEAT_SVM | FEAT_NPT | FEAT_KVM_SYMBIOTIC,
        kernel_pa=0,
        hhdm_offset=0,
    )
    rep = encode_forensic_report(
        seq=1,
        arena_id=100,
        verdict=1,
        exit_code=0x078,
        exit_info1=0,
        exit_info2=0,
        guest_rip=0x1006,
        guest_rax=0x4A00,
        tsc_cycles=12_345,
        watchdog_fires=0,
    )
    frames = parse_stream(boot + rep)
    assert len(frames) == 2
    assert frames[1]["payload"]["arena_id"] == 100
    assert frames[1]["payload"]["arena_name"] == "custom_arena_100"
    assert frames[1]["payload"]["verdict_name"] == "RESCUED_OK"
