"""Operaciones live de Oriel sobre cápsulas `.nest`, Cairn `.img` y capturas NKCP v1.

Invariantes aplicadas (fail-closed):
- Política local obligatoria fuera del repositorio (`ORIEL_POLICY_FILE`).
- Confinamiento estricto de rutas (`allowed_roots`, cero `..`, cero symlinks, `O_NONBLOCK | O_NOFOLLOW`).
- Anti-TOCTOU: el `.nest` se lee acotado, se calcula su SHA-256 en memoria y esos bytes exactos se
  copian a un directorio temporal privado `0700` (borrado en `finally`); `eft` nunca recibe la ruta
  original del caller.
- Captura NKCP efímera interna: `oriel_run_capsule` nunca acepta una ruta de salida del cliente;
  genera un archivo temporal en el directorio `0700`, decodifica los 128 B en vivo y limpia.
- `verdict` separado de `halt_cause` nombrado (*HaltBench*) y `"retryable": False` explícito.
- Cero exposición de `--force` y rollback bloqueado por política (`policy_denied`).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .confinement import (
    MAX_CAPTURE_BYTES,
    MAX_NEST_BYTES,
    REPO_ROOT,
    ConfinementError,
    normalize_absolute_no_symlink,
    open_regular_nonblock,
    read_bounded_regular,
    resolve_confined_path,
)
from .locking import CairnLockError, cairn_flock
from .policy import CapsuleGrant, PolicyError, load_policy
from .protocol import NkcpProtocolError, parse_stream

ORIEL_EFT_BIN_ENV = "ORIEL_EFT_BIN"
ORIEL_SUBPROCESS_TIMEOUT_ENV = "ORIEL_SUBPROCESS_TIMEOUT_SEC"
DEFAULT_EFT_BIN = REPO_ROOT / "target" / "x86_64-unknown-linux-gnu" / "release" / "eft"

CONSEQUENCE_REVERSIBLE = "reversible_internal"
CONSEQUENCE_ACCUMULATIVE = "accumulative"
CONSEQUENCE_RESIDUAL = "residual"


class NodeDownError(RuntimeError):
    """Binario `eft` ausente, inválido o no ejecutable (nunca se auto-compila)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.halt_cause = "node_down"


def _fail_response(
    *,
    error: str,
    halt_cause: str,
    consequence_class: str,
    verdict: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if verdict is None:
        verdict = "DENIED" if halt_cause in ("policy_denied", "revocation", "expiration") else "ERROR"
    resp: dict[str, Any] = {
        "status": "FAIL",
        "verdict": verdict,
        "halt_cause": halt_cause,
        "retryable": False,
        "consequence_class": consequence_class,
        "error": error,
    }
    if extra:
        resp.update(extra)
    return resp


def resolve_eft_binary() -> Path:
    """Resuelve `eft` desde ORIEL_EFT_BIN o fallback release sin symlinks y sin auto-compilar."""
    raw = os.environ.get(ORIEL_EFT_BIN_ENV, "")
    candidate_str = raw if raw else str(DEFAULT_EFT_BIN)

    try:
        eft_path = normalize_absolute_no_symlink(candidate_str)
    except ConfinementError as exc:
        raise NodeDownError(f"Ruta de binario eft inválida: {exc}") from exc

    try:
        fd, st = open_regular_nonblock(eft_path, writable=False, halt_cause_on_io="node_down")
    except ConfinementError as exc:
        raise NodeDownError(f"Binario eft no disponible en '{eft_path}': {exc}") from exc
    else:
        os.close(fd)

    if (st.st_mode & 0o111) == 0 or not os.access(eft_path, os.X_OK):
        raise NodeDownError(f"Binario eft en '{eft_path}' no tiene permiso de ejecución")

    return eft_path


def _create_private_stage(data: bytes, filename: str) -> tuple[Path, Path]:
    """Crea un directorio temporal 0700 y escribe bytes inmutables sin seguir symlinks."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="oriel-live-"))
    os.chmod(tmp_dir, 0o700)
    staged_path = tmp_dir / filename
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(staged_path), flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Escritura incompleta en archivo temporal de staging")
            written += n
    finally:
        os.close(fd)
    return tmp_dir, staged_path


def _subprocess_timeout_sec(manifest_timeout_ms: int) -> float:
    raw = os.environ.get(ORIEL_SUBPROCESS_TIMEOUT_ENV, "")
    if raw:
        try:
            val = float(raw)
            if val > 0.0:
                return val
        except ValueError:
            pass
    return max(5.0, (manifest_timeout_ms / 1000.0) + 5.0)


def _extract_eft_error_message(proc: subprocess.CompletedProcess[str]) -> str:
    for stream in (proc.stderr, proc.stdout):
        text = (stream or "").strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                return parsed["error"]
        except json.JSONDecodeError:
            pass
        return text
    return f"eft terminó con código de salida {proc.returncode}"


def classify_eft_failure(returncode: int, error_msg: str) -> tuple[str, str]:
    """Mapea el código de salida y error de `eft` a `(verdict, halt_cause)` nombrados."""
    if returncode == 2:
        return ("ERROR", "usage_error")
    if returncode == 3:
        return ("FAIL", "nest_verify_failed")
    if returncode == 4:
        if "bare_metal_only_arena" in error_msg:
            return ("DENIED", "bare_metal_only")
        if "UnsupportedCapability" in error_msg:
            return ("DENIED", "policy_denied")
        return ("FAIL", "kvm_error")
    if returncode == 5:
        return ("ERROR", "cairn_error")
    return ("ERROR", "kvm_error")


def classify_kvm_exit_cause(
    *,
    arena_id: int,
    exit_code: int,
    watchdog_fires: int,
    verdict: str,
) -> str:
    """Separa explícitamente la causa nombrada de corte (`halt_cause`) del `verdict`."""
    if exit_code == 0x060 or watchdog_fires >= 1:
        return "watchdog_50ms"
    if exit_code == 0x081:
        return "clean_exit"
    if exit_code == 0x078:
        if arena_id == 9 or (arena_id >= 10 and verdict == "RESCUED_OK"):
            return "clean_exit"
        return "trap_hlt"
    if exit_code == 0x400:
        return "trap_npf"
    if exit_code == 0x07B:
        return "trap_io"
    if exit_code == 0x07C:
        return "trap_msr"
    if exit_code == 0x085:
        return "trap_clgi"
    if exit_code == 0x07F:
        return "trap_shutdown"
    if exit_code == 0x076:
        return "trap_invd"
    return "kvm_error"


def _run_eft_inspect(eft_bin: Path, staged_nest: Path, timeout_sec: float) -> dict[str, Any]:
    proc = subprocess.run(
        [str(eft_bin), "inspect", str(staged_nest), "--json"],
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    if proc.returncode != 0:
        msg = _extract_eft_error_message(proc)
        verdict, cause = classify_eft_failure(proc.returncode, msg)
        raise _EftSubprocessError(msg, verdict=verdict, halt_cause=cause, returncode=proc.returncode)

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise _EftSubprocessError(
            f"Salida JSON inválida de 'eft inspect': {exc}",
            verdict="ERROR",
            halt_cause="nest_verify_failed",
            returncode=proc.returncode,
        ) from exc

    if not isinstance(parsed, dict) or parsed.get("status") != "OK":
        raise _EftSubprocessError(
            f"Respuesta inesperada de 'eft inspect': {parsed!r}",
            verdict="ERROR",
            halt_cause="nest_verify_failed",
            returncode=proc.returncode,
        )
    return parsed


class _EftSubprocessError(RuntimeError):
    def __init__(self, message: str, *, verdict: str, halt_cause: str, returncode: int) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.halt_cause = halt_cause
        self.returncode = returncode


def _check_manifest_against_grant(
    manifest: dict[str, Any],
    grant: CapsuleGrant,
    confined_cairn: Path | None,
) -> None:
    """Valida todas las capacidades declaradas por el .vellum contra el grant SHA-256 del host."""
    if manifest.get("allow_msr") is True:
        raise PolicyError(
            "La cápsula declara allow_msr=true: capacidad en hard-deny hasta implementar allowlist explícita de MSRs",
            halt_cause="policy_denied",
        )
    if manifest.get("allow_io") is True and not grant.allow_io:
        raise PolicyError(
            "La cápsula declara allow_io=true pero el grant SHA-256 no autoriza allow_io",
            halt_cause="policy_denied",
        )
    timeout_ms = manifest.get("timeout_ms")
    if type(timeout_ms) is not int or timeout_ms < 1 or timeout_ms > grant.max_timeout_ms:
        raise PolicyError(
            f"timeout_ms={timeout_ms} inválido o excede max_timeout_ms={grant.max_timeout_ms} del grant",
            halt_cause="policy_denied",
        )

    cairn_access = manifest.get("cairn_access")
    if cairn_access not in ("none", "read", "read_write"):
        raise PolicyError(
            f"cairn_access desconocido en manifiesto: {cairn_access!r}",
            halt_cause="policy_denied",
        )

    if confined_cairn is not None:
        if confined_cairn not in grant.allowed_cairn_volumes:
            raise PolicyError(
                f"Volumen Cairn '{confined_cairn}' no autorizado en allowed_cairn_volumes del grant",
                halt_cause="policy_denied",
            )
        cairn_object_id = manifest.get("cairn_object_id")
        if cairn_access == "read_write":
            if not grant.allow_cairn_write:
                raise PolicyError(
                    "La cápsula solicita cairn_access=read_write pero el grant tiene allow_cairn_write=false",
                    halt_cause="policy_denied",
                )
            if type(cairn_object_id) is not int or cairn_object_id not in grant.allowed_cairn_object_ids:
                raise PolicyError(
                    f"Anti-confused-deputy: cairn_object_id={cairn_object_id} declarado por .vellum "
                    f"no está autorizado en allowed_cairn_object_ids={sorted(grant.allowed_cairn_object_ids)}",
                    halt_cause="policy_denied",
                )


def inspect_capture_live(path: str) -> dict[str, Any]:
    """Decodifica y valida una captura binaria NKCP v1 bajo política fail-closed."""
    try:
        policy = load_policy()
        confined = resolve_confined_path(path, policy.allowed_roots)
        raw = read_bounded_regular(confined, MAX_CAPTURE_BYTES, halt_cause_on_io="nest_verify_failed")
    except PolicyError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": path},
        )
    except ConfinementError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": path},
        )

    try:
        frames = parse_stream(raw)
    except NkcpProtocolError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause="nest_verify_failed",
            consequence_class=CONSEQUENCE_REVERSIBLE,
            verdict="FAIL",
            extra={"path": str(confined), "bytes": len(raw)},
        )

    return {
        "status": "OK",
        "verdict": "RESCUED_OK",
        "halt_cause": "clean_exit",
        "retryable": False,
        "consequence_class": CONSEQUENCE_REVERSIBLE,
        "path": str(confined),
        "bytes": len(raw),
        "frame_count": len(frames),
        "frames": frames,
    }


def inspect_nest_live(path: str) -> dict[str, Any]:
    """Inspecciona una cápsula `.nest` de forma anti-TOCTOU y devuelve su SHA-256 + manifiesto."""
    try:
        policy = load_policy()
        confined = resolve_confined_path(path, policy.allowed_roots)
        nest_bytes = read_bounded_regular(confined, MAX_NEST_BYTES, halt_cause_on_io="nest_verify_failed")
        eft_bin = resolve_eft_binary()
    except PolicyError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": path},
        )
    except ConfinementError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": path},
        )
    except NodeDownError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined)},
        )

    capsule_sha256 = hashlib.sha256(nest_bytes).hexdigest()
    tmp_dir, staged_nest = _create_private_stage(nest_bytes, "capsule.nest")
    try:
        inspected = _run_eft_inspect(eft_bin, staged_nest, timeout_sec=_subprocess_timeout_sec(500))
    except subprocess.TimeoutExpired:
        return _fail_response(
            error="Subproceso 'eft inspect' excedió el tiempo máximo",
            halt_cause="subprocess_timeout",
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined), "capsule_sha256": capsule_sha256},
        )
    except _EftSubprocessError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            verdict=exc.verdict,
            extra={"path": str(confined), "capsule_sha256": capsule_sha256, "eft_exit_code": exc.returncode},
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return {
        "status": "OK",
        "verdict": "RESCUED_OK",
        "halt_cause": "clean_exit",
        "retryable": False,
        "consequence_class": CONSEQUENCE_REVERSIBLE,
        "path": str(confined),
        "bytes": len(nest_bytes),
        "capsule_sha256": capsule_sha256,
        "header": inspected["header"],
        "manifest": inspected["manifest"],
    }


def inspect_cairn_live(img_path: str) -> dict[str, Any]:
    """Inspecciona un volumen Cairn `.img` en solo lectura tomando `flock(LOCK_SH)` sobre su FD real."""
    try:
        policy = load_policy()
        confined_img = resolve_confined_path(img_path, policy.allowed_roots)
        eft_bin = resolve_eft_binary()
    except PolicyError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": img_path},
        )
    except ConfinementError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": img_path},
        )
    except NodeDownError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined_img)},
        )

    try:
        with cairn_flock(confined_img, exclusive=False):
            proc = subprocess.run(
                [str(eft_bin), "cairn", "inspect", str(confined_img), "--json"],
                capture_output=True,
                text=True,
                timeout=_subprocess_timeout_sec(500),
                check=False,
            )
    except CairnLockError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause="cairn_error",
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined_img), "lock_busy": exc.busy},
        )
    except ConfinementError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined_img)},
        )
    except subprocess.TimeoutExpired:
        return _fail_response(
            error="Subproceso 'eft cairn inspect' excedió el tiempo máximo",
            halt_cause="subprocess_timeout",
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined_img)},
        )

    if proc.returncode != 0:
        msg = _extract_eft_error_message(proc)
        verdict, cause = classify_eft_failure(proc.returncode, msg)
        return _fail_response(
            error=msg,
            halt_cause=cause,
            consequence_class=CONSEQUENCE_REVERSIBLE,
            verdict=verdict,
            extra={"path": str(confined_img), "eft_exit_code": proc.returncode},
        )

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return _fail_response(
            error=f"Salida JSON inválida de 'eft cairn inspect': {exc}",
            halt_cause="cairn_error",
            consequence_class=CONSEQUENCE_REVERSIBLE,
            extra={"path": str(confined_img)},
        )

    return {
        "status": "OK",
        "verdict": "RESCUED_OK",
        "halt_cause": "clean_exit",
        "retryable": False,
        "consequence_class": CONSEQUENCE_REVERSIBLE,
        "path": str(confined_img),
        "cairn": parsed,
    }


def run_capsule_live(nest_path: str, cairn_path: str | None = None) -> dict[str, Any]:
    """Ejecuta una cápsula `.nest` bajo grant SHA-256 fail-closed, anti-TOCTOU y NKCP efímero."""
    consequence = CONSEQUENCE_ACCUMULATIVE if cairn_path is not None else CONSEQUENCE_REVERSIBLE

    try:
        policy = load_policy()
        confined_nest = resolve_confined_path(nest_path, policy.allowed_roots)
        nest_bytes = read_bounded_regular(confined_nest, MAX_NEST_BYTES, halt_cause_on_io="nest_verify_failed")
        capsule_sha256 = hashlib.sha256(nest_bytes).hexdigest()
        grant = policy.authorize_capsule(capsule_sha256)

        confined_cairn: Path | None = None
        if cairn_path is not None:
            confined_cairn = resolve_confined_path(cairn_path, policy.allowed_roots)
            if confined_cairn not in grant.allowed_cairn_volumes:
                raise PolicyError(
                    f"Volumen Cairn '{confined_cairn}' no autorizado en allowed_cairn_volumes del grant",
                    halt_cause="policy_denied",
                )

        eft_bin = resolve_eft_binary()
    except PolicyError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=consequence,
            extra={"nest_path": nest_path, "cairn_path": cairn_path},
        )
    except ConfinementError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=consequence,
            extra={"nest_path": nest_path, "cairn_path": cairn_path},
        )
    except NodeDownError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=consequence,
            extra={"nest_path": str(confined_nest), "capsule_sha256": capsule_sha256},
        )

    tmp_dir, staged_nest = _create_private_stage(nest_bytes, "capsule.nest")
    ephemeral_nkcp = tmp_dir / "capture.nkcp.bin"
    try:
        # 1. Inspeccionar copia inmutable para validar .vellum contra el grant ANTES de tocar KVM/Cairn
        inspected = _run_eft_inspect(eft_bin, staged_nest, timeout_sec=_subprocess_timeout_sec(500))
        manifest = inspected["manifest"]
        _check_manifest_against_grant(manifest, grant, confined_cairn)

        # 2. Construir comando `eft run` SIN --force y con --nkcp-out efímero interno
        cmd = [str(eft_bin), "run", str(staged_nest), "--nkcp-out", str(ephemeral_nkcp), "--json"]
        if confined_cairn is not None:
            cmd.extend(["--cairn", str(confined_cairn)])

        subproc_timeout = _subprocess_timeout_sec(int(manifest["timeout_ms"]))

        # 3. Ejecutar bajo flock exclusivo sobre el FD real del .img si se adjuntó Cairn
        if confined_cairn is not None:
            with cairn_flock(confined_cairn, exclusive=True):
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=subproc_timeout,
                    check=False,
                )
        else:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=subproc_timeout,
                check=False,
            )

        if proc.returncode != 0:
            msg = _extract_eft_error_message(proc)
            verdict, cause = classify_eft_failure(proc.returncode, msg)
            return _fail_response(
                error=msg,
                halt_cause=cause,
                consequence_class=consequence,
                verdict=verdict,
                extra={
                    "nest_path": str(confined_nest),
                    "cairn_path": str(confined_cairn) if confined_cairn else None,
                    "capsule_sha256": capsule_sha256,
                    "eft_exit_code": proc.returncode,
                },
            )

        try:
            run_json = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return _fail_response(
                error=f"Salida JSON inválida de 'eft run': {exc}",
                halt_cause="kvm_error",
                consequence_class=consequence,
                extra={"capsule_sha256": capsule_sha256},
            )

        # 4. Decodificar y validar en vivo la captura efímera NKCP v1 (128 B = BootInfo + ForensicReport)
        nkcp_raw = read_bounded_regular(ephemeral_nkcp, MAX_CAPTURE_BYTES, halt_cause_on_io="nest_verify_failed")
        frames = parse_stream(nkcp_raw)
        if len(nkcp_raw) != 128 or len(frames) != 2:
            return _fail_response(
                error=f"Captura NKCP efímera inesperada: {len(nkcp_raw)} B, {len(frames)} tramas (esperado 128 B, 2 tramas)",
                halt_cause="nest_verify_failed",
                consequence_class=consequence,
                verdict="FAIL",
                extra={"capsule_sha256": capsule_sha256},
            )

        verdict_str = str(run_json.get("verdict", "FAIL"))
        halt_cause = classify_kvm_exit_cause(
            arena_id=int(run_json["arena_id"]),
            exit_code=int(run_json["exit_code"]),
            watchdog_fires=int(run_json["watchdog_fires"]),
            verdict=verdict_str,
        )

        # No filtrar rutas temporales internas en la respuesta final al cliente MCP
        sanitized_run = dict(run_json)
        sanitized_run["capsule"] = str(confined_nest)
        sanitized_run["nkcp_out"] = None

        return {
            "status": "OK",
            "verdict": verdict_str,
            "halt_cause": halt_cause,
            "retryable": False,
            "consequence_class": consequence,
            "nest_path": str(confined_nest),
            "cairn_path": str(confined_cairn) if confined_cairn else None,
            "capsule_sha256": capsule_sha256,
            "eft_run": sanitized_run,
            "nkcp": {
                "bytes": len(nkcp_raw),
                "frame_count": len(frames),
                "frames": frames,
            },
        }
    except PolicyError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=consequence,
            extra={"nest_path": str(confined_nest), "capsule_sha256": capsule_sha256},
        )
    except CairnLockError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause="cairn_error",
            consequence_class=consequence,
            extra={"nest_path": str(confined_nest), "cairn_path": str(confined_cairn), "lock_busy": exc.busy},
        )
    except ConfinementError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=consequence,
            extra={"nest_path": str(confined_nest), "capsule_sha256": capsule_sha256},
        )
    except NkcpProtocolError as exc:
        return _fail_response(
            error=f"Captura NKCP efímera corrupta: {exc}",
            halt_cause="nest_verify_failed",
            consequence_class=consequence,
            verdict="FAIL",
            extra={"nest_path": str(confined_nest), "capsule_sha256": capsule_sha256},
        )
    except subprocess.TimeoutExpired:
        return _fail_response(
            error="Subproceso 'eft run' excedió el timeout de host",
            halt_cause="subprocess_timeout",
            consequence_class=consequence,
            extra={"nest_path": str(confined_nest), "capsule_sha256": capsule_sha256},
        )
    except _EftSubprocessError as exc:
        return _fail_response(
            error=str(exc),
            halt_cause=exc.halt_cause,
            consequence_class=consequence,
            verdict=exc.verdict,
            extra={"nest_path": str(confined_nest), "capsule_sha256": capsule_sha256, "eft_exit_code": exc.returncode},
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def rollback_cairn_live(img_path: str) -> dict[str, Any]:
    """Rollback destructivo bloqueado por política en Fase 4B (siempre `policy_denied`)."""
    try:
        policy = load_policy()
        resolve_confined_path(img_path, policy.allowed_roots)
    except (PolicyError, ConfinementError) as exc:
        return _fail_response(
            error=str(exc),
            halt_cause="policy_denied",
            consequence_class=CONSEQUENCE_RESIDUAL,
            verdict="DENIED",
            extra={"path": img_path},
        )

    return _fail_response(
        error="Rollback de Cairn denegado por política (no destructivo por defecto en Fase 4B; ejecuta 'eft cairn rollback' localmente bajo autorización humana)",
        halt_cause="policy_denied",
        consequence_class=CONSEQUENCE_RESIDUAL,
        verdict="DENIED",
        extra={"path": img_path},
    )
