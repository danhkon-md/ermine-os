"""Suite negativa primero e integración controlada de Fase 4B (Oriel Live MCP)."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from nest_mcp_bridge import cli
from nest_mcp_bridge.confinement import MAX_CAPTURE_BYTES, REPO_ROOT
from nest_mcp_bridge.live import (
    DEFAULT_EFT_BIN,
    ORIEL_EFT_BIN_ENV,
    ORIEL_SUBPROCESS_TIMEOUT_ENV,
    classify_eft_failure,
    classify_kvm_exit_cause,
)
from nest_mcp_bridge.policy import ORIEL_POLICY_FILE_ENV
from nest_mcp_bridge.protocol import FEAT_KVM_SYMBIOTIC, encode_boot_info, encode_forensic_report
from nest_mcp_bridge.server import (
    oriel_cairn_inspect,
    oriel_cairn_rollback,
    oriel_inspect_capture,
    oriel_inspect_nest,
    oriel_run_capsule,
)

POLICY_EXAMPLE_IN_REPO = REPO_ROOT / "tools" / "oriel-mcp" / "policy.example.json"
HAS_KVM_AND_EFT = Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK) and DEFAULT_EFT_BIN.is_file() and shutil.which("nasm") is not None


def _write_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    allowed_roots: list[Path],
    grants: dict[str, dict[str, Any]] | None = None,
    revoked_sha256: list[str] | None = None,
    policy_generation: int = 1,
    allow_rollback: bool = False,
) -> Path:
    policy_file = tmp_path / "host-policy.json"
    doc = {
        "version": 1,
        "allowed_roots": [str(r) for r in allowed_roots],
        "allow_rollback": allow_rollback,
        "policy_generation": policy_generation,
        "revoked_sha256": revoked_sha256 or [],
        "grants": grants or {},
    }
    policy_file.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setenv(ORIEL_POLICY_FILE_ENV, str(policy_file))
    return policy_file


def _make_fake_eft(
    tmp_path: Path,
    *,
    manifest: dict[str, Any],
    exit_code: int = 0x078,
    arena_id: int = 9,
    watchdog_fires: int = 0,
    verdict: str = "RESCUED_OK",
    sleep_sec: float = 0.0,
    log_file: Path | None = None,
    mutate_target: Path | None = None,
    run_rc: int = 0,
    run_err_msg: str = "",
) -> Path:
    """Crea un binario `eft` falso en Python ejecutable para pruebas herméticas sin /dev/kvm."""
    boot = encode_boot_info(0, b"AuthenticAMD", FEAT_KVM_SYMBIOTIC, 0, 0)
    rep = encode_forensic_report(
        seq=1,
        arena_id=arena_id,
        verdict=1 if verdict == "RESCUED_OK" else 0,
        exit_code=exit_code,
        exit_info1=0,
        exit_info2=0x0020_0000 if exit_code == 0x400 else 0,
        guest_rip=0x1006,
        guest_rax=0x1337,
        tsc_cycles=12_345,
        watchdog_fires=watchdog_fires,
    )
    nkcp_hex = (boot + rep).hex()
    script = tmp_path / "fake-eft.py"
    code = textwrap.dedent(
        f"""\
        #!{sys.executable}
        import json, os, pathlib, sys, time

        args = sys.argv[1:]
        log_path = {str(log_file)!r}
        if log_path != "None":
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(args) + "\\n")

        if {sleep_sec!r} > 0:
            time.sleep({sleep_sec!r})

        cmd = args[0] if args else ""
        if cmd == "inspect":
            mutate = {str(mutate_target)!r}
            if mutate != "None":
                pathlib.Path(mutate).write_bytes(b"TAMPERED_AFTER_HASH_BY_CALLER")
            out = {{
                "status": "OK",
                "command": "inspect",
                "path": args[1],
                "bytes": pathlib.Path(args[1]).stat().st_size,
                "header": {{"magic": "NST1", "version": 1, "flags": 0, "arena_id": {arena_id!r}}},
                "manifest": {manifest!r},
            }}
            print(json.dumps(out))
            sys.exit(0)

        if cmd == "run":
            staged_dir_mode = os.stat(pathlib.Path(args[1]).parent).st_mode & 0o777
            assert staged_dir_mode == 0o700, f"esperado 0o700, obtenido {{oct(staged_dir_mode)}}"
            if {run_rc!r} != 0:
                print(json.dumps({{"status": "FAIL", "error": {run_err_msg!r}}}), file=sys.stderr)
                sys.exit({run_rc!r})
            nkcp_out = None
            if "--nkcp-out" in args:
                idx = args.index("--nkcp-out")
                nkcp_out = args[idx + 1]
                pathlib.Path(nkcp_out).write_bytes(bytes.fromhex({nkcp_hex!r}))
            out = {{
                "status": "OK",
                "command": "run",
                "capsule": args[1],
                "name": {manifest["name"]!r},
                "arena": {manifest["arena"]!r},
                "arena_id": {arena_id!r},
                "verdict": {verdict!r},
                "kvm_exit_reason": 5,
                "exit_code": {exit_code!r},
                "exit_code_hex": hex({exit_code!r}),
                "exit_info1": 0,
                "exit_info2": 0,
                "guest_rip": 0x1006,
                "guest_rax": 0x1337,
                "tsc_cycles": 12345,
                "watchdog_fires": {watchdog_fires!r},
                "cairn_status": "unused",
                "cairn_generation": None,
                "nkcp_out": nkcp_out,
                "nkcp_bytes": 128 if nkcp_out else 0,
            }}
            print(json.dumps(out))
            sys.exit(0)

        if cmd == "cairn" and len(args) >= 3 and args[1] == "inspect":
            out = {{
                "status": "OK",
                "command": "cairn_inspect",
                "path": args[2],
                "volume_id": "0x1",
                "blocks": 64,
                "active_generation": 1,
                "active_slot": 0,
                "recovery_status": "Clean",
                "entry_count": 0,
                "entries": [],
            }}
            print(json.dumps(out))
            sys.exit(0)

        sys.exit(2)
        """
    )
    script.write_text(code, encoding="utf-8")
    script.chmod(0o755)
    return script


def _default_manifest(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "version": 1,
        "name": "symbiotic_clean",
        "arena": "arena_symbiotic_clean",
        "max_mem_bytes": 4096,
        "timeout_ms": 50,
        "allow_io": False,
        "allow_msr": False,
        "cairn_access": "read_write",
        "cairn_object_id": 101,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# 1. PRUEBAS NEGATIVAS: POLÍTICA FAIL-CLOSED Y FUERA DEL REPO
# ---------------------------------------------------------------------------


def test_all_mcp_tools_fail_closed_without_policy_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ORIEL_POLICY_FILE_ENV, raising=False)
    dummy = tmp_path / "dummy.bin"
    dummy.write_bytes(b"data")

    results = [
        oriel_inspect_capture(str(dummy)),
        oriel_inspect_nest(str(dummy)),
        oriel_cairn_inspect(str(dummy)),
        oriel_run_capsule(str(dummy)),
        oriel_cairn_rollback(str(dummy)),
    ]
    for res in results:
        assert res["status"] == "FAIL"
        assert res["verdict"] == "DENIED"
        assert res["halt_cause"] == "policy_denied"
        assert res["retryable"] is False


def test_policy_inside_repo_example_is_rejected_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert POLICY_EXAMPLE_IN_REPO.is_file(), "Falta tools/oriel-mcp/policy.example.json"
    monkeypatch.setenv(ORIEL_POLICY_FILE_ENV, str(POLICY_EXAMPLE_IN_REPO))
    dummy = tmp_path / "dummy.bin"
    dummy.write_bytes(b"data")

    for res in (
        oriel_inspect_capture(str(dummy)),
        oriel_inspect_nest(str(dummy)),
        oriel_cairn_inspect(str(dummy)),
        oriel_run_capsule(str(dummy)),
        oriel_cairn_rollback(str(dummy)),
    ):
        assert res["status"] == "FAIL"
        assert res["verdict"] == "DENIED"
        assert res["halt_cause"] == "policy_denied"
        assert res["retryable"] is False
        assert "dentro del repositorio" in res["error"]


def test_policy_corrupt_unknown_keys_allow_rollback_true_and_symlink_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    target = work / "cap.bin"
    target.write_bytes(b"x")

    # JSON malformado
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    monkeypatch.setenv(ORIEL_POLICY_FILE_ENV, str(bad_json))
    res = oriel_inspect_capture(str(target))
    assert res["halt_cause"] == "policy_denied" and res["retryable"] is False

    # Clave desconocida
    unknown_key = tmp_path / "unknown.json"
    unknown_key.write_text(
        json.dumps(
            {
                "version": 1,
                "allowed_roots": [str(work)],
                "allow_rollback": False,
                "policy_generation": 1,
                "revoked_sha256": [],
                "grants": {},
                "extra_evil_key": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(ORIEL_POLICY_FILE_ENV, str(unknown_key))
    res = oriel_inspect_capture(str(target))
    assert res["halt_cause"] == "policy_denied" and res["retryable"] is False

    # allow_rollback: true rechazado en Fase 4B
    _write_policy(tmp_path, monkeypatch, allowed_roots=[work], allow_rollback=True)
    res = oriel_cairn_rollback(str(target))
    assert res["halt_cause"] == "policy_denied" and res["retryable"] is False

    # Symlink como ORIEL_POLICY_FILE
    valid_policy = _write_policy(tmp_path, monkeypatch, allowed_roots=[work])
    sym_policy = tmp_path / "policy-link.json"
    sym_policy.symlink_to(valid_policy)
    monkeypatch.setenv(ORIEL_POLICY_FILE_ENV, str(sym_policy))
    res = oriel_inspect_capture(str(target))
    assert res["halt_cause"] == "policy_denied" and res["retryable"] is False


# ---------------------------------------------------------------------------
# 2. PRUEBAS NEGATIVAS: CONFINAMIENTO, SYMLINKS, FIFOS Y ANTI-DOS 16 MiB
# ---------------------------------------------------------------------------


def test_path_escape_dotdot_outside_root_and_symlinks_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    secret = outside / "secret.bin"
    secret.write_bytes(b"SECRET")

    _write_policy(tmp_path, monkeypatch, allowed_roots=[allowed])

    # Segmento '..'
    res_dotdot = oriel_inspect_capture(f"{allowed}/../outside/secret.bin")
    assert res_dotdot["halt_cause"] == "policy_denied" and res_dotdot["retryable"] is False

    # Ruta absoluta fuera de allowed_roots
    res_outside = oriel_inspect_capture(str(secret))
    assert res_outside["halt_cause"] == "policy_denied" and res_outside["retryable"] is False

    # Ruta relativa
    res_rel = oriel_inspect_capture("relative/file.bin")
    assert res_rel["halt_cause"] == "policy_denied" and res_rel["retryable"] is False

    # Symlink directo dentro de allowed apuntando afuera
    sym_file = allowed / "escape.bin"
    sym_file.symlink_to(secret)
    res_sym = oriel_inspect_capture(str(sym_file))
    assert res_sym["halt_cause"] == "policy_denied" and res_sym["retryable"] is False

    # Symlink en directorio padre dentro de allowed apuntando afuera
    sym_dir = allowed / "dirlink"
    sym_dir.symlink_to(outside)
    res_dirsym = oriel_inspect_capture(str(sym_dir / "secret.bin"))
    assert res_dirsym["halt_cause"] == "policy_denied" and res_dirsym["retryable"] is False


def test_fifo_without_writer_rejected_without_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    fifo = allowed / "trap.fifo"
    os.mkfifo(fifo)

    fake_eft = _make_fake_eft(tmp_path, manifest=_default_manifest())
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))
    _write_policy(tmp_path, monkeypatch, allowed_roots=[allowed])

    # 1. MCP oriel_inspect_capture
    r1 = oriel_inspect_capture(str(fifo))
    assert r1["status"] == "FAIL" and r1["retryable"] is False

    # 2. MCP oriel_inspect_nest
    r2 = oriel_inspect_nest(str(fifo))
    assert r2["status"] == "FAIL" and r2["retryable"] is False

    # 3. MCP oriel_run_capsule
    r3 = oriel_run_capsule(str(fifo))
    assert r3["status"] == "FAIL" and r3["retryable"] is False

    # 4. MCP oriel_cairn_inspect (flock sobre FIFO rechazado inmediatamente)
    r4 = oriel_cairn_inspect(str(fifo))
    assert r4["status"] == "FAIL" and r4["halt_cause"] == "cairn_error" and r4["retryable"] is False

    # 5. CLI offline sobre FIFO
    rc = cli.main([str(fifo)])
    assert rc == 1
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["status"] == "FAIL" and cli_out["retryable"] is False


def test_cli_rejects_oversized_capture_over_16mib(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    big = tmp_path / "huge.bin"
    with big.open("wb") as fh:
        fh.truncate(MAX_CAPTURE_BYTES + 1)

    rc = cli.main([str(big)])
    assert rc == 1
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["status"] == "FAIL"
    assert cli_out["retryable"] is False
    assert "límite máximo" in cli_out["error"]


# ---------------------------------------------------------------------------
# 3. PRUEBAS NEGATIVAS: GRANTS SHA-256, REVOCACIÓN, EXPIRACIÓN, CONFUSED DEPUTY, ALLOW_MSR, ROLLBACK
# ---------------------------------------------------------------------------


def test_run_capsule_rejects_missing_grant_and_bitflip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    cap = work / "demo.nest"
    cap.write_bytes(b"NST1-PAYLOAD-V1")
    sha = hashlib.sha256(cap.read_bytes()).hexdigest()

    fake_eft = _make_fake_eft(tmp_path, manifest=_default_manifest())
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))

    # Sin grant
    _write_policy(tmp_path, monkeypatch, allowed_roots=[work], grants={})
    res = oriel_run_capsule(str(cap))
    assert res["verdict"] == "DENIED" and res["halt_cause"] == "policy_denied" and res["retryable"] is False

    # Con grant para sha original, pero 1 bit alterado en disco -> cambia sha256 -> policy_denied
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [],
                "allowed_cairn_object_ids": [],
                "allow_cairn_write": False,
                "allow_msr": False,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )
    cap.write_bytes(b"NST1-PAYLOAD-V2")
    res2 = oriel_run_capsule(str(cap))
    assert res2["verdict"] == "DENIED" and res2["halt_cause"] == "policy_denied" and res2["retryable"] is False


def test_run_capsule_rejects_revoked_obsolete_and_expired_grants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    cap = work / "demo.nest"
    cap.write_bytes(b"NST1-GRANT-TEST")
    sha = hashlib.sha256(cap.read_bytes()).hexdigest()

    fake_eft = _make_fake_eft(tmp_path, manifest=_default_manifest())
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))

    base_grant: dict[str, Any] = {
        "allowed_cairn_volumes": [],
        "allowed_cairn_object_ids": [],
        "allow_cairn_write": False,
        "allow_msr": False,
        "allow_io": False,
        "max_timeout_ms": 500,
        "expires_at": "2099-01-01T00:00:00Z",
        "revoked": False,
        "generation": 2,
    }

    # 1. revoked=True
    _write_policy(tmp_path, monkeypatch, allowed_roots=[work], grants={sha: {**base_grant, "revoked": True}})
    r1 = oriel_run_capsule(str(cap))
    assert r1["verdict"] == "DENIED" and r1["halt_cause"] == "revocation" and r1["retryable"] is False

    # 2. En revoked_sha256
    _write_policy(tmp_path, monkeypatch, allowed_roots=[work], grants={sha: base_grant}, revoked_sha256=[sha])
    r2 = oriel_run_capsule(str(cap))
    assert r2["verdict"] == "DENIED" and r2["halt_cause"] == "revocation" and r2["retryable"] is False

    # 3. generation < policy_generation
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        policy_generation=5,
        grants={sha: {**base_grant, "generation": 4}},
    )
    r3 = oriel_run_capsule(str(cap))
    assert r3["verdict"] == "DENIED" and r3["halt_cause"] == "revocation" and r3["retryable"] is False

    # 4. expires_at vencido
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={sha: {**base_grant, "expires_at": "2020-01-01T00:00:00Z"}},
    )
    r4 = oriel_run_capsule(str(cap))
    assert r4["verdict"] == "DENIED" and r4["halt_cause"] == "expiration" and r4["retryable"] is False


def test_anti_confused_deputy_cairn_volume_and_object_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    cap = work / "evil.nest"
    cap.write_bytes(b"NST1-CONFUSED-DEPUTY")
    sha = hashlib.sha256(cap.read_bytes()).hexdigest()

    img_allowed = work / "allowed.img"
    img_other = work / "other.img"
    img_allowed.write_bytes(b"\x00" * 4096)
    img_other.write_bytes(b"\x00" * 4096)

    log_file = tmp_path / "eft-calls.log"
    fake_eft = _make_fake_eft(
        tmp_path,
        manifest=_default_manifest(cairn_access="read_write", cairn_object_id=999),
        log_file=log_file,
    )
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))

    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [str(img_allowed)],
                "allowed_cairn_object_ids": [101],
                "allow_cairn_write": True,
                "allow_msr": False,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )

    # Volumen distinto al autorizado -> policy_denied antes de invocar eft
    r_vol = oriel_run_capsule(str(cap), cairn_path=str(img_other))
    assert r_vol["verdict"] == "DENIED" and r_vol["halt_cause"] == "policy_denied" and r_vol["retryable"] is False
    assert not log_file.exists()

    # Volumen autorizado pero cairn_object_id=999 no está en [101] -> policy_denied tras inspect, SIN ejecutar run
    r_oid = oriel_run_capsule(str(cap), cairn_path=str(img_allowed))
    assert r_oid["verdict"] == "DENIED" and r_oid["halt_cause"] == "policy_denied" and r_oid["retryable"] is False
    calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 1 and calls[0][0] == "inspect"


def test_allow_msr_hard_denied_in_policy_and_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    cap = work / "msr.nest"
    cap.write_bytes(b"NST1-MSR")
    sha = hashlib.sha256(cap.read_bytes()).hexdigest()

    log_file = tmp_path / "msr-calls.log"
    fake_eft = _make_fake_eft(
        tmp_path,
        manifest=_default_manifest(allow_msr=True, cairn_access="none", cairn_object_id=0),
        log_file=log_file,
    )
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))

    # 1. Manifiesto .vellum con allow_msr=True y política válida (allow_msr=False) -> policy_denied sin llegar a `eft run`
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [],
                "allowed_cairn_object_ids": [],
                "allow_cairn_write": False,
                "allow_msr": False,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )
    r_denied = oriel_run_capsule(str(cap))
    assert r_denied["status"] == "FAIL"
    assert r_denied["verdict"] == "DENIED"
    assert r_denied["halt_cause"] == "policy_denied"
    assert r_denied["retryable"] is False
    calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert [c[0] for c in calls] == ["inspect"]

    # 2. Política con grant allow_msr=True -> rechazada fail-closed al cargar política (0 llamadas adicionales a eft)
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [],
                "allowed_cairn_object_ids": [],
                "allow_cairn_write": False,
                "allow_msr": True,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )
    r_pol_denied = oriel_run_capsule(str(cap))
    assert r_pol_denied["status"] == "FAIL"
    assert r_pol_denied["verdict"] == "DENIED"
    assert r_pol_denied["halt_cause"] == "policy_denied"
    assert r_pol_denied["retryable"] is False
    assert "allow_msr" in r_pol_denied["error"]
    calls_after = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert calls_after == calls


def test_cairn_rollback_always_policy_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    img = work / "cairn.img"
    img.write_bytes(b"\x00" * 4096)

    _write_policy(tmp_path, monkeypatch, allowed_roots=[work])
    res = oriel_cairn_rollback(str(img))
    assert res["status"] == "FAIL"
    assert res["verdict"] == "DENIED"
    assert res["halt_cause"] == "policy_denied"
    assert res["retryable"] is False
    assert res["consequence_class"] == "residual"


# ---------------------------------------------------------------------------
# 4. ANTI-TOCTOU, NKCP EFÍMERO, EFT NODE_DOWN, FLOCK Y VERDICT/HALT_CAUSE
# ---------------------------------------------------------------------------


def test_anti_toctou_ephemeral_nkcp_and_zero_force_passed_to_eft(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    cap = work / "capsule.nest"
    original_bytes = b"NST1-IMMUTABLE-BYTES"
    cap.write_bytes(original_bytes)
    sha = hashlib.sha256(original_bytes).hexdigest()

    log_file = tmp_path / "toctou-calls.log"
    fake_eft = _make_fake_eft(
        tmp_path,
        manifest=_default_manifest(cairn_access="none", cairn_object_id=0),
        log_file=log_file,
        mutate_target=cap,  # Simula atacante mutando la ruta original entre inspect y run
    )
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [],
                "allowed_cairn_object_ids": [],
                "allow_cairn_write": False,
                "allow_msr": False,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )

    res = oriel_run_capsule(str(cap))
    assert res["status"] == "OK"
    assert res["capsule_sha256"] == sha
    assert res["nkcp"]["bytes"] == 128
    assert res["nkcp"]["frame_count"] == 2
    assert res["eft_run"]["nkcp_out"] is None

    calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert [c[0] for c in calls] == ["inspect", "run"]
    for argv in calls:
        assert "--force" not in argv
        assert str(cap) not in argv  # Nunca se pasa la ruta original del caller

    staged_nest = Path(calls[0][1])
    assert staged_nest == Path(calls[1][1])
    nkcp_idx = calls[1].index("--nkcp-out")
    ephemeral_nkcp = Path(calls[1][nkcp_idx + 1])
    assert ephemeral_nkcp.parent == staged_nest.parent
    # Confirmar que el archivo original sí fue mutado por el atacante pero staging no fue afectado
    assert cap.read_bytes() == b"TAMPERED_AFTER_HASH_BY_CALLER"
    # Limpieza garantizada del staging privado 0700
    assert not staged_nest.parent.exists()


def test_eft_binary_missing_non_exec_or_symlink_returns_node_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    cap = work / "cap.nest"
    cap.write_bytes(b"NST1")
    _write_policy(tmp_path, monkeypatch, allowed_roots=[work])

    # 1. Binario ausente
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(tmp_path / "no-such-eft"))
    r1 = oriel_inspect_nest(str(cap))
    assert r1["halt_cause"] == "node_down" and r1["retryable"] is False

    # 2. Binario sin permiso de ejecución
    non_exec = tmp_path / "non-exec-eft"
    non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    non_exec.chmod(0o644)
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(non_exec))
    r2 = oriel_inspect_nest(str(cap))
    assert r2["halt_cause"] == "node_down" and r2["retryable"] is False

    # 3. Symlink apuntando a ejecutable
    real_exec = tmp_path / "real-exec-eft"
    real_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    real_exec.chmod(0o755)
    sym_exec = tmp_path / "sym-eft"
    sym_exec.symlink_to(real_exec)
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(sym_exec))
    r3 = oriel_inspect_nest(str(cap))
    assert r3["halt_cause"] == "node_down" and r3["retryable"] is False


def test_flock_contention_on_real_img_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    img = work / "cairn.img"
    img.write_bytes(b"\x00" * 4096)
    cap = work / "cap.nest"
    cap.write_bytes(b"NST1-FLOCK")
    sha = hashlib.sha256(cap.read_bytes()).hexdigest()

    fake_eft = _make_fake_eft(tmp_path, manifest=_default_manifest())
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(fake_eft))
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [str(img)],
                "allowed_cairn_object_ids": [101],
                "allow_cairn_write": True,
                "allow_msr": False,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )

    # Caso A: otro descriptor sostiene LOCK_EX -> bloquea lector LOCK_SH y escritor LOCK_EX
    fd_ex = os.open(os.fspath(img), os.O_RDWR)
    try:
        fcntl.flock(fd_ex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r_read = oriel_cairn_inspect(str(img))
        assert r_read["status"] == "FAIL" and r_read["halt_cause"] == "cairn_error"
        assert r_read["lock_busy"] is True and r_read["retryable"] is False

        r_write = oriel_run_capsule(str(cap), cairn_path=str(img))
        assert r_write["status"] == "FAIL" and r_write["halt_cause"] == "cairn_error"
        assert r_write["lock_busy"] is True and r_write["retryable"] is False
    finally:
        fcntl.flock(fd_ex, fcntl.LOCK_UN)
        os.close(fd_ex)

    # Caso B: otro descriptor sostiene LOCK_SH -> lector LOCK_SH pasa, escritor LOCK_EX falla ocupado
    fd_sh = os.open(os.fspath(img), os.O_RDONLY)
    try:
        fcntl.flock(fd_sh, fcntl.LOCK_SH | fcntl.LOCK_NB)
        r_read_ok = oriel_cairn_inspect(str(img))
        assert r_read_ok["status"] == "OK"

        r_write_busy = oriel_run_capsule(str(cap), cairn_path=str(img))
        assert r_write_busy["status"] == "FAIL" and r_write_busy["halt_cause"] == "cairn_error"
        assert r_write_busy["lock_busy"] is True and r_write_busy["retryable"] is False
    finally:
        fcntl.flock(fd_sh, fcntl.LOCK_UN)
        os.close(fd_sh)


def test_verdict_halt_cause_separation_and_subprocess_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert classify_kvm_exit_cause(arena_id=9, exit_code=0x078, watchdog_fires=0, verdict="RESCUED_OK") == "clean_exit"
    assert classify_kvm_exit_cause(arena_id=2, exit_code=0x078, watchdog_fires=0, verdict="RESCUED_OK") == "trap_hlt"
    assert classify_kvm_exit_cause(arena_id=3, exit_code=0x400, watchdog_fires=0, verdict="RESCUED_OK") == "trap_npf"
    assert classify_kvm_exit_cause(arena_id=4, exit_code=0x060, watchdog_fires=1, verdict="RESCUED_OK") == "watchdog_50ms"
    assert classify_kvm_exit_cause(arena_id=6, exit_code=0x07B, watchdog_fires=0, verdict="RESCUED_OK") == "trap_io"
    assert classify_kvm_exit_cause(arena_id=7, exit_code=0x07C, watchdog_fires=0, verdict="RESCUED_OK") == "trap_msr"
    assert classify_eft_failure(4, "UnsupportedCapability(\"bare_metal_only_arena\")") == ("DENIED", "bare_metal_only")

    work = tmp_path / "work"
    work.mkdir()
    cap = work / "slow.nest"
    cap.write_bytes(b"NST1-SLOW")
    sha = hashlib.sha256(cap.read_bytes()).hexdigest()

    slow_eft = _make_fake_eft(
        tmp_path,
        manifest=_default_manifest(cairn_access="none", cairn_object_id=0),
        sleep_sec=1.5,
    )
    monkeypatch.setenv(ORIEL_EFT_BIN_ENV, str(slow_eft))
    monkeypatch.setenv(ORIEL_SUBPROCESS_TIMEOUT_ENV, "0.2")
    _write_policy(
        tmp_path,
        monkeypatch,
        allowed_roots=[work],
        grants={
            sha: {
                "allowed_cairn_volumes": [],
                "allowed_cairn_object_ids": [],
                "allow_cairn_write": False,
                "allow_msr": False,
                "allow_io": False,
                "max_timeout_ms": 500,
                "expires_at": None,
                "revoked": False,
                "generation": 1,
            }
        },
    )

    res = oriel_run_capsule(str(cap))
    assert res["status"] == "FAIL"
    assert res["verdict"] == "ERROR"
    assert res["halt_cause"] == "subprocess_timeout"
    assert res["retryable"] is False


# ---------------------------------------------------------------------------
# 5. INTEGRACIÓN REAL END-TO-END CON `eft` + `/dev/kvm` + CAIRN (OPCIONAL EN CI)
# ---------------------------------------------------------------------------


def _assemble_arena(asm_name: str, out_bin: Path) -> None:
    asm_src = REPO_ROOT / "crates" / "molt-arena" / asm_name
    subprocess.run(["nasm", "-f", "bin", str(asm_src), "-o", str(out_bin)], check=True)


def _pack_real_capsule(vellum_text: str, asm_name: str, arena_id: int, work: Path, stem: str) -> tuple[Path, str]:
    vellum_path = work / f"{stem}.vellum"
    bin_path = work / f"{stem}.bin"
    nest_path = work / f"{stem}.nest"
    vellum_path.write_text(vellum_text, encoding="utf-8")
    _assemble_arena(asm_name, bin_path)
    subprocess.run(
        [
            str(DEFAULT_EFT_BIN),
            "pack",
            "--vellum",
            str(vellum_path),
            "--bin",
            str(bin_path),
            "--arena-id",
            str(arena_id),
            "--out",
            str(nest_path),
            "--json",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return nest_path, hashlib.sha256(nest_path.read_bytes()).hexdigest()


@pytest.mark.skipif(
    not HAS_KVM_AND_EFT,
    reason="Requiere /dev/kvm accesible, nasm y binario release de eft compilado (saltado en CI sin KVM)",
)
def test_integration_live_eft_kvm_cairn_and_rollback_policy_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ORIEL_EFT_BIN_ENV, raising=False)
    monkeypatch.delenv(ORIEL_SUBPROCESS_TIMEOUT_ENV, raising=False)

    work = tmp_path / "live-work"
    work.mkdir()
    cairn_img = work / "live-cairn.img"
    subprocess.run(
        [str(DEFAULT_EFT_BIN), "cairn", "init", str(cairn_img), "--blocks", "64", "--volume-id", "0x4F5249454C3442", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )

    cap_clean, sha_clean = _pack_real_capsule(
        (REPO_ROOT / "capsules" / "01_symbiotic_clean.vellum").read_text(encoding="utf-8"),
        "arena_symbiotic_clean.S",
        9,
        work,
        "clean",
    )
    cap_spin, sha_spin = _pack_real_capsule(
        (REPO_ROOT / "capsules" / "04_infinite_spin.vellum").read_text(encoding="utf-8"),
        "arena_infinite_spin.S",
        4,
        work,
        "spin",
    )
    cap_npf, sha_npf = _pack_real_capsule(
        (REPO_ROOT / "capsules" / "03_npf_violation.vellum").read_text(encoding="utf-8"),
        "arena_npf_violation.S",
        3,
        work,
        "npf",
    )
    cap_bm, sha_bm = _pack_real_capsule(
        'version = 1\nname = "bm_clean"\narena = "arena_clean"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = "none"\ncairn_object_id = 0\n',
        "arena_clean.S",
        1,
        work,
        "bm_only",
    )
    cap_deputy, sha_deputy = _pack_real_capsule(
        'version = 1\nname = "deputy"\narena = "arena_symbiotic_clean"\nmax_mem_bytes = 4096\ntimeout_ms = 50\nallow_io = false\nallow_msr = false\ncairn_access = "read_write"\ncairn_object_id = 999\n',
        "arena_symbiotic_clean.S",
        9,
        work,
        "deputy",
    )

    grants = {
        sha_clean: {
            "allowed_cairn_volumes": [str(cairn_img)],
            "allowed_cairn_object_ids": [101],
            "allow_cairn_write": True,
            "allow_msr": False,
            "allow_io": False,
            "max_timeout_ms": 500,
            "expires_at": "2099-01-01T00:00:00Z",
            "revoked": False,
            "generation": 1,
        },
        sha_spin: {
            "allowed_cairn_volumes": [],
            "allowed_cairn_object_ids": [],
            "allow_cairn_write": False,
            "allow_msr": False,
            "allow_io": False,
            "max_timeout_ms": 500,
            "expires_at": "2099-01-01T00:00:00Z",
            "revoked": False,
            "generation": 1,
        },
        sha_npf: {
            "allowed_cairn_volumes": [],
            "allowed_cairn_object_ids": [],
            "allow_cairn_write": False,
            "allow_msr": False,
            "allow_io": False,
            "max_timeout_ms": 500,
            "expires_at": "2099-01-01T00:00:00Z",
            "revoked": False,
            "generation": 1,
        },
        sha_bm: {
            "allowed_cairn_volumes": [],
            "allowed_cairn_object_ids": [],
            "allow_cairn_write": False,
            "allow_msr": False,
            "allow_io": False,
            "max_timeout_ms": 500,
            "expires_at": "2099-01-01T00:00:00Z",
            "revoked": False,
            "generation": 1,
        },
        sha_deputy: {
            "allowed_cairn_volumes": [str(cairn_img)],
            "allowed_cairn_object_ids": [101],  # Cápsula intenta 999 -> anti-confused-deputy
            "allow_cairn_write": True,
            "allow_msr": False,
            "allow_io": False,
            "max_timeout_ms": 500,
            "expires_at": "2099-01-01T00:00:00Z",
            "revoked": False,
            "generation": 1,
        },
    }
    _write_policy(tmp_path, monkeypatch, allowed_roots=[work], grants=grants)

    # 1. oriel_inspect_nest
    insp = oriel_inspect_nest(str(cap_clean))
    assert insp["status"] == "OK" and insp["capsule_sha256"] == sha_clean
    assert insp["manifest"]["cairn_object_id"] == 101

    # 2. oriel_run_capsule (clean + Cairn write autorizado + NKCP efímero 128 B)
    r_clean = oriel_run_capsule(str(cap_clean), cairn_path=str(cairn_img))
    assert r_clean["status"] == "OK"
    assert r_clean["verdict"] == "RESCUED_OK"
    assert r_clean["halt_cause"] == "clean_exit"
    assert r_clean["nkcp"]["bytes"] == 128
    assert r_clean["nkcp"]["frame_count"] == 2
    assert r_clean["eft_run"]["cairn_generation"] == 2
    assert r_clean["eft_run"]["guest_rax"] == 0x1337

    # 3. oriel_cairn_inspect bajo flock(LOCK_SH)
    c_insp = oriel_cairn_inspect(str(cairn_img))
    assert c_insp["status"] == "OK"
    assert c_insp["cairn"]["active_generation"] == 2
    assert [e["object_id"] for e in c_insp["cairn"]["entries"]] == [101]

    # 4. oriel_run_capsule (infinite_spin -> watchdog_50ms)
    r_spin = oriel_run_capsule(str(cap_spin))
    assert r_spin["status"] == "OK"
    assert r_spin["verdict"] == "RESCUED_OK"
    assert r_spin["halt_cause"] == "watchdog_50ms"
    assert r_spin["retryable"] is False
    assert r_spin["nkcp"]["frames"][1]["payload"]["watchdog_fires"] >= 1
    assert r_spin["nkcp"]["frames"][1]["payload"]["guest_rax"] > 0x5914_0000

    # 5. oriel_run_capsule (npf_violation -> trap_npf)
    r_npf = oriel_run_capsule(str(cap_npf))
    assert r_npf["status"] == "OK"
    assert r_npf["verdict"] == "RESCUED_OK"
    assert r_npf["halt_cause"] == "trap_npf"
    assert r_npf["nkcp"]["frames"][1]["payload"]["exit_info2"] == 0x0020_0000

    # 6. oriel_run_capsule (bare-metal-only ID 1 -> bare_metal_only)
    r_bm = oriel_run_capsule(str(cap_bm))
    assert r_bm["status"] == "FAIL"
    assert r_bm["verdict"] == "DENIED"
    assert r_bm["halt_cause"] == "bare_metal_only"
    assert r_bm["retryable"] is False

    # 7. Anti-confused-deputy real: cápsula intenta object_id=999 -> policy_denied, Cairn intacto
    r_dep = oriel_run_capsule(str(cap_deputy), cairn_path=str(cairn_img))
    assert r_dep["status"] == "FAIL"
    assert r_dep["verdict"] == "DENIED"
    assert r_dep["halt_cause"] == "policy_denied"
    assert r_dep["retryable"] is False
    c_after_dep = oriel_cairn_inspect(str(cairn_img))
    assert c_after_dep["cairn"]["active_generation"] == 2

    # 8. Rollback siempre policy_denied, Cairn sigue intacto en gen 2
    r_rb = oriel_cairn_rollback(str(cairn_img))
    assert r_rb["status"] == "FAIL"
    assert r_rb["verdict"] == "DENIED"
    assert r_rb["halt_cause"] == "policy_denied"
    assert r_rb["retryable"] is False
    c_after_rb = oriel_cairn_inspect(str(cairn_img))
    assert c_after_rb["cairn"]["active_generation"] == 2
