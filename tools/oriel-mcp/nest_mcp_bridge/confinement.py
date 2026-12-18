"""Confinamiento de rutas y lectura acotada anti-FIFO/symlink/TOCTOU para Oriel Live."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

MAX_CAPTURE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_NEST_BYTES = 64 + 65_536 + 16_777_216  # 16 842 816 B (espejo de crates/eft-cli/src/package.rs)
MAX_POLICY_BYTES = 1 * 1024 * 1024  # 1 MiB

REPO_ROOT = Path(__file__).resolve().parents[3]


class ConfinementError(ValueError):
    """Error base de confinamiento o lectura acotada con causa nombrada."""

    def __init__(self, message: str, *, halt_cause: str = "policy_denied") -> None:
        super().__init__(message)
        self.halt_cause = halt_cause


class PathConfinementError(ConfinementError):
    """Ruta rechazada por escape, symlink, '..' o fuera de raíces permitidas."""

    def __init__(self, message: str) -> None:
        super().__init__(message, halt_cause="policy_denied")


class BoundedReadError(ConfinementError):
    """Error al abrir/leer un archivo regular acotado (FIFO, tamaño excedido, ausente)."""

    def __init__(self, message: str, *, halt_cause: str = "nest_verify_failed") -> None:
        super().__init__(message, halt_cause=halt_cause)


def check_no_dotdot_or_nul(raw_path: str) -> None:
    """Rechaza cadenas vacías, bytes NUL o cualquier segmento '..' antes de resolver."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PathConfinementError("Ruta vacía o inválida")
    if "\x00" in raw_path:
        raise PathConfinementError("Ruta contiene byte NUL")
    if ".." in raw_path.split("/"):
        raise PathConfinementError(f"Segmento '..' prohibido en ruta: {raw_path!r}")


def check_no_symlinks_on_path(path: Path) -> None:
    """Verifica que ningún componente existente de la ruta (incluido el destino) sea symlink."""
    parts = path.parts
    if not parts:
        raise PathConfinementError("Ruta vacía")
    current = Path(parts[0])
    for part in parts[1:]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise PathConfinementError(f"No se pudo inspeccionar componente '{current}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise PathConfinementError(f"Symlink rechazado en ruta: '{current}'")


def normalize_absolute_no_symlink(raw_path: str) -> Path:
    """Valida ruta absoluta sin '..' ni symlinks en ningún componente existente."""
    check_no_dotdot_or_nul(raw_path)
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        raise PathConfinementError(f"Se requiere ruta absoluta: {raw_path!r}")
    check_no_symlinks_on_path(candidate)
    return Path(os.path.normpath(str(candidate)))


def resolve_confined_path(raw_path: str, allowed_roots: tuple[Path, ...]) -> Path:
    """Confina una ruta absoluta estrictamente dentro de `allowed_roots` sin '..' ni symlinks."""
    if not allowed_roots:
        raise PathConfinementError("No hay raíces permitidas (allowed_roots vacío)")

    normalized = normalize_absolute_no_symlink(raw_path)

    for root in allowed_roots:
        if normalized == root or normalized.is_relative_to(root):
            return normalized

    raise PathConfinementError(
        f"Ruta fuera de las raíces permitidas (allowed_roots): '{normalized}'"
    )


def open_regular_nonblock(
    path: Path,
    *,
    writable: bool = False,
    halt_cause_on_io: str = "nest_verify_failed",
) -> tuple[int, os.stat_result]:
    """Abre un archivo regular con O_NONBLOCK | O_NOFOLLOW y valida S_ISREG sobre el FD."""
    flags = (os.O_RDWR if writable else os.O_RDONLY) | os.O_NONBLOCK
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags |= nofollow

    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PathConfinementError(f"Symlink rechazado al abrir (O_NOFOLLOW): '{path}'") from exc
        if exc.errno in (errno.ENXIO, errno.EOPNOTSUPP):
            raise BoundedReadError(
                f"Archivo especial / FIFO rechazado al abrir: '{path}'",
                halt_cause=halt_cause_on_io,
            ) from exc
        if exc.errno == errno.ENOENT:
            raise BoundedReadError(
                f"Archivo no encontrado: '{path}'",
                halt_cause=halt_cause_on_io,
            ) from exc
        if exc.errno == errno.EISDIR:
            raise BoundedReadError(
                f"Se esperaba archivo regular, se encontró directorio: '{path}'",
                halt_cause=halt_cause_on_io,
            ) from exc
        raise BoundedReadError(
            f"Error al abrir '{path}': {exc}",
            halt_cause=halt_cause_on_io,
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BoundedReadError(
                f"Solo se permiten archivos regulares (FIFO/dispositivo/directorio rechazado): '{path}'",
                halt_cause=halt_cause_on_io,
            )
    except Exception:
        os.close(fd)
        raise

    return fd, st


def read_bounded_regular(
    path: Path,
    max_bytes: int,
    *,
    halt_cause_on_io: str = "nest_verify_failed",
    check_parent_symlinks: bool = True,
) -> bytes:
    """Lee un archivo regular sin bloquear (O_NONBLOCK | O_NOFOLLOW) acotado a `max_bytes`."""
    if check_parent_symlinks:
        check_no_symlinks_on_path(path)
    fd, st = open_regular_nonblock(path, writable=False, halt_cause_on_io=halt_cause_on_io)
    try:
        if st.st_size > max_bytes:
            raise BoundedReadError(
                f"Archivo '{path}' excede el límite máximo de {max_bytes} bytes ({st.st_size} B)",
                halt_cause=halt_cause_on_io,
            )

        chunks: list[bytes] = []
        total = 0
        limit_probe = max_bytes + 1
        while total < limit_probe:
            chunk = os.read(fd, min(65_536, limit_probe - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise BoundedReadError(
                    f"Archivo '{path}' excede el límite máximo de {max_bytes} bytes durante la lectura",
                    halt_cause=halt_cause_on_io,
                )
        return b"".join(chunks)
    finally:
        os.close(fd)
