"""Bloqueo cooperativo `flock(2)` sobre el descriptor de archivo real de volúmenes Cairn `.img`."""

from __future__ import annotations

import errno
import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .confinement import BoundedReadError, ConfinementError, check_no_symlinks_on_path, open_regular_nonblock


class CairnLockError(ConfinementError):
    """Error al adquirir el bloqueo flock sobre un archivo .img de Cairn."""

    def __init__(self, message: str, *, busy: bool = False) -> None:
        super().__init__(message, halt_cause="cairn_error")
        self.busy = busy


@contextmanager
def cairn_flock(img_path: Path, *, exclusive: bool) -> Iterator[int]:
    """Adquiere flock (LOCK_EX o LOCK_SH, no bloqueante) sobre el FD real del .img.

    El FD abierto en Python usa O_CLOEXEC por defecto y permanece bloqueado durante toda
    la inspección o ejecución controlada, liberándose siempre en `finally`.
    """
    check_no_symlinks_on_path(img_path)
    try:
        fd, _st = open_regular_nonblock(img_path, writable=exclusive, halt_cause_on_io="cairn_error")
    except BoundedReadError as exc:
        raise CairnLockError(str(exc), busy=False) from exc

    mode = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
    kind = "exclusivo (LOCK_EX)" if exclusive else "compartido (LOCK_SH)"
    try:
        fcntl.flock(fd, mode)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
            raise CairnLockError(
                f"Volumen Cairn '{img_path}' ocupado: no se pudo adquirir flock {kind}",
                busy=True,
            ) from exc
        raise CairnLockError(
            f"Error al adquirir flock {kind} sobre '{img_path}': {exc}",
            busy=False,
        ) from exc

    try:
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
