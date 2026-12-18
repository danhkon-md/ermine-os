"""Política local fail-closed fuera del repositorio y grants por SHA-256 para Oriel Live."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .confinement import (
    MAX_POLICY_BYTES,
    REPO_ROOT,
    ConfinementError,
    normalize_absolute_no_symlink,
    read_bounded_regular,
    resolve_confined_path,
)

ORIEL_POLICY_FILE_ENV = "ORIEL_POLICY_FILE"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_TOP_LEVEL_KEYS = frozenset(
    {
        "version",
        "allowed_roots",
        "allow_rollback",
        "policy_generation",
        "revoked_sha256",
        "grants",
    }
)

_GRANT_KEYS = frozenset(
    {
        "allowed_cairn_volumes",
        "allowed_cairn_object_ids",
        "allow_cairn_write",
        "allow_msr",
        "allow_io",
        "max_timeout_ms",
        "expires_at",
        "revoked",
        "generation",
    }
)


class PolicyError(ValueError):
    """Error fail-closed de política, revocación o expiración con causa nombrada."""

    def __init__(self, message: str, *, halt_cause: str = "policy_denied") -> None:
        super().__init__(message)
        self.halt_cause = halt_cause


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _validate_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise PolicyError(f"SHA-256 inválido en '{field}': debe ser hex minúscula de 64 caracteres")
    return value


def _parse_iso_utc(raw: Any, field: str) -> datetime | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(f"'{field}' debe ser ISO-8601 UTC o null")
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise PolicyError(f"Fecha ISO-8601 inválida en '{field}': {raw!r}") from exc
    if dt.tzinfo is None:
        raise PolicyError(f"'{field}' requiere zona horaria explícita (UTC/'Z')")
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class CapsuleGrant:
    """Capacidades explícitas autorizadas por el operador host para un .nest exacto (SHA-256)."""

    sha256: str
    allowed_cairn_volumes: tuple[Path, ...]
    allowed_cairn_object_ids: frozenset[int]
    allow_cairn_write: bool
    allow_msr: bool
    allow_io: bool
    max_timeout_ms: int
    expires_at: datetime | None
    revoked: bool
    generation: int


@dataclass(frozen=True)
class OrielPolicy:
    """Política local del host cargada fail-closed desde ORIEL_POLICY_FILE (fuera del repo)."""

    policy_file: Path
    version: int
    allowed_roots: tuple[Path, ...]
    allow_rollback: bool
    policy_generation: int
    revoked_sha256: frozenset[str]
    grants: dict[str, CapsuleGrant]

    def authorize_capsule(
        self,
        capsule_sha256: str,
        *,
        now_utc: datetime | None = None,
    ) -> CapsuleGrant:
        """Valida existencia de grant SHA-256, revocación, generación y expiración."""
        sha = _validate_sha256(capsule_sha256, "capsule_sha256")
        if sha in self.revoked_sha256:
            raise PolicyError(
                f"Cápsula '{sha}' revocada explícitamente en revoked_sha256",
                halt_cause="revocation",
            )
        grant = self.grants.get(sha)
        if grant is None:
            raise PolicyError(
                f"Sin grant explícito en política para cápsula SHA-256 '{sha}'",
                halt_cause="policy_denied",
            )
        if grant.revoked:
            raise PolicyError(
                f"Grant para cápsula '{sha}' marcado como revocado",
                halt_cause="revocation",
            )
        if grant.generation < self.policy_generation:
            raise PolicyError(
                f"Grant obsoleto para cápsula '{sha}' "
                f"(generation={grant.generation} < policy_generation={self.policy_generation})",
                halt_cause="revocation",
            )
        now = datetime.now(timezone.utc) if now_utc is None else now_utc.astimezone(timezone.utc)
        if grant.expires_at is not None and now >= grant.expires_at:
            raise PolicyError(
                f"Grant expirado para cápsula '{sha}' (expires_at={grant.expires_at.isoformat()})",
                halt_cause="expiration",
            )
        return grant


def load_policy(*, repo_root: Path = REPO_ROOT) -> OrielPolicy:
    """Carga y valida ORIEL_POLICY_FILE de forma estrictamente fail-closed."""
    raw_env = os.environ.get(ORIEL_POLICY_FILE_ENV, "")
    if not raw_env:
        raise PolicyError(
            f"Variable {ORIEL_POLICY_FILE_ENV} no definida: operación denegada (fail-closed)",
            halt_cause="policy_denied",
        )

    try:
        policy_path = normalize_absolute_no_symlink(raw_env)
    except ConfinementError as exc:
        raise PolicyError(f"{ORIEL_POLICY_FILE_ENV} inválido: {exc}", halt_cause="policy_denied") from exc

    repo_canon = repo_root.resolve()
    if policy_path == repo_canon or policy_path.is_relative_to(repo_canon):
        raise PolicyError(
            f"{ORIEL_POLICY_FILE_ENV} no puede residir dentro del repositorio ('{policy_path}')",
            halt_cause="policy_denied",
        )

    try:
        raw_bytes = read_bounded_regular(policy_path, MAX_POLICY_BYTES, halt_cause_on_io="policy_denied")
    except ConfinementError as exc:
        raise PolicyError(f"No se pudo leer {ORIEL_POLICY_FILE_ENV}: {exc}", halt_cause="policy_denied") from exc

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Política JSON inválida en '{policy_path}': {exc}", halt_cause="policy_denied") from exc

    if not isinstance(doc, dict):
        raise PolicyError("La política raíz debe ser un objeto JSON", halt_cause="policy_denied")

    unknown_top = set(doc.keys()) - _TOP_LEVEL_KEYS
    if unknown_top:
        raise PolicyError(
            f"Claves desconocidas en política: {sorted(unknown_top)}",
            halt_cause="policy_denied",
        )
    missing_top = _TOP_LEVEL_KEYS - set(doc.keys())
    if missing_top:
        raise PolicyError(
            f"Claves obligatorias faltantes en política: {sorted(missing_top)}",
            halt_cause="policy_denied",
        )

    version = doc["version"]
    if not _is_strict_int(version) or version != 1:
        raise PolicyError(f"Versión de política no soportada: {version!r} (esperado 1)")

    allow_rollback = doc["allow_rollback"]
    if not isinstance(allow_rollback, bool):
        raise PolicyError("'allow_rollback' debe ser booleano")
    if allow_rollback:
        raise PolicyError(
            "'allow_rollback: true' no está permitido en Fase 4B (rollback bloqueado por política)",
            halt_cause="policy_denied",
        )

    policy_generation = doc["policy_generation"]
    if not _is_strict_int(policy_generation) or policy_generation < 1:
        raise PolicyError("'policy_generation' debe ser entero >= 1")

    raw_roots = doc["allowed_roots"]
    if not isinstance(raw_roots, list) or not raw_roots:
        raise PolicyError("'allowed_roots' debe ser una lista no vacía de rutas absolutas")
    roots: list[Path] = []
    for idx, item in enumerate(raw_roots):
        if not isinstance(item, str):
            raise PolicyError(f"'allowed_roots[{idx}]' debe ser cadena")
        try:
            root_path = normalize_absolute_no_symlink(item)
        except ConfinementError as exc:
            raise PolicyError(f"'allowed_roots[{idx}]' inválido: {exc}") from exc
        if not root_path.is_dir():
            raise PolicyError(f"'allowed_roots[{idx}]' debe ser un directorio existente: '{root_path}'")
        roots.append(root_path)
    allowed_roots = tuple(roots)

    raw_revoked = doc["revoked_sha256"]
    if not isinstance(raw_revoked, list):
        raise PolicyError("'revoked_sha256' debe ser una lista de hashes SHA-256")
    revoked_set = frozenset(_validate_sha256(h, f"revoked_sha256[{i}]") for i, h in enumerate(raw_revoked))

    raw_grants = doc["grants"]
    if not isinstance(raw_grants, dict):
        raise PolicyError("'grants' debe ser un objeto JSON indexado por SHA-256")

    grants: dict[str, CapsuleGrant] = {}
    for sha_key, gdoc in raw_grants.items():
        sha = _validate_sha256(sha_key, "grants.<key>")
        if not isinstance(gdoc, dict):
            raise PolicyError(f"Grant '{sha}' debe ser un objeto JSON")
        unknown_g = set(gdoc.keys()) - _GRANT_KEYS
        if unknown_g:
            raise PolicyError(f"Claves desconocidas en grant '{sha}': {sorted(unknown_g)}")
        missing_g = _GRANT_KEYS - set(gdoc.keys())
        if missing_g:
            raise PolicyError(f"Claves faltantes en grant '{sha}': {sorted(missing_g)}")

        raw_vols = gdoc["allowed_cairn_volumes"]
        if not isinstance(raw_vols, list):
            raise PolicyError(f"'allowed_cairn_volumes' en grant '{sha}' debe ser lista")
        volumes: list[Path] = []
        for idx, vol in enumerate(raw_vols):
            if not isinstance(vol, str):
                raise PolicyError(f"'allowed_cairn_volumes[{idx}]' en grant '{sha}' debe ser cadena")
            try:
                vol_path = resolve_confined_path(vol, allowed_roots)
            except ConfinementError as exc:
                raise PolicyError(
                    f"'allowed_cairn_volumes[{idx}]' en grant '{sha}' fuera de allowed_roots o inválido: {exc}"
                ) from exc
            volumes.append(vol_path)

        raw_oids = gdoc["allowed_cairn_object_ids"]
        if not isinstance(raw_oids, list):
            raise PolicyError(f"'allowed_cairn_object_ids' en grant '{sha}' debe ser lista")
        oids: set[int] = set()
        for idx, oid in enumerate(raw_oids):
            if not _is_strict_int(oid) or oid < 1:
                raise PolicyError(f"'allowed_cairn_object_ids[{idx}]' en grant '{sha}' debe ser entero >= 1")
            oids.add(oid)

        for bool_field in ("allow_cairn_write", "allow_msr", "allow_io", "revoked"):
            if not isinstance(gdoc[bool_field], bool):
                raise PolicyError(f"'{bool_field}' en grant '{sha}' debe ser booleano")
        if gdoc["allow_msr"]:
            raise PolicyError(
                f"'allow_msr: true' en grant '{sha}' está en hard-deny hasta implementar allowlist explícita de MSRs",
                halt_cause="policy_denied",
            )

        max_timeout_ms = gdoc["max_timeout_ms"]
        if not _is_strict_int(max_timeout_ms) or not (1 <= max_timeout_ms <= 5000):
            raise PolicyError(f"'max_timeout_ms' en grant '{sha}' debe estar en 1..=5000")

        gen = gdoc["generation"]
        if not _is_strict_int(gen) or gen < 1:
            raise PolicyError(f"'generation' en grant '{sha}' debe ser entero >= 1")

        expires_at = _parse_iso_utc(gdoc["expires_at"], f"grants[{sha}].expires_at")

        grants[sha] = CapsuleGrant(
            sha256=sha,
            allowed_cairn_volumes=tuple(volumes),
            allowed_cairn_object_ids=frozenset(oids),
            allow_cairn_write=gdoc["allow_cairn_write"],
            allow_msr=gdoc["allow_msr"],
            allow_io=gdoc["allow_io"],
            max_timeout_ms=max_timeout_ms,
            expires_at=expires_at,
            revoked=gdoc["revoked"],
            generation=gen,
        )

    return OrielPolicy(
        policy_file=policy_path,
        version=version,
        allowed_roots=allowed_roots,
        allow_rollback=allow_rollback,
        policy_generation=policy_generation,
        revoked_sha256=revoked_set,
        grants=grants,
    )
