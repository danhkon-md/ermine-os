"""Servidor FastMCP (`oriel-nkcp`) — Oriel Live confinado y fail-closed para Ermine / NEST."""

from __future__ import annotations

import sys
from typing import Any

from mcp.server.fastmcp import FastMCP

from .confinement import MAX_CAPTURE_BYTES
from .live import (
    inspect_cairn_live,
    inspect_capture_live,
    inspect_nest_live,
    rollback_cairn_live,
    run_capsule_live,
)

mcp = FastMCP("oriel-nkcp")


@mcp.tool()
def oriel_inspect_capture(path: str) -> dict[str, Any]:
    """Decodifica y valida una captura binaria NKCP v1 bajo política ORIEL_POLICY_FILE fail-closed."""
    return inspect_capture_live(path)


@mcp.tool()
def oriel_inspect_nest(path: str) -> dict[str, Any]:
    """Inspecciona una cápsula `.nest` v1 (anti-TOCTOU) y devuelve su SHA-256 y manifiesto `.vellum`."""
    return inspect_nest_live(path)


@mcp.tool()
def oriel_cairn_inspect(img_path: str) -> dict[str, Any]:
    """Inspecciona un volumen Cairn `.img` en solo lectura bajo `flock(LOCK_SH)` sobre su FD real."""
    return inspect_cairn_live(img_path)


@mcp.tool()
def oriel_run_capsule(nest_path: str, cairn_path: str | None = None) -> dict[str, Any]:
    """Ejecuta una cápsula `.nest` bajo grant SHA-256 fail-closed, anti-TOCTOU y captura NKCP efímera."""
    return run_capsule_live(nest_path, cairn_path=cairn_path)


@mcp.tool()
def oriel_cairn_rollback(img_path: str) -> dict[str, Any]:
    """Rollback destructivo bloqueado por política en Fase 4B (devuelve `policy_denied`, sin `--force`)."""
    return rollback_cairn_live(img_path)


def main() -> None:
    # Todo log de diagnóstico debe ir a stderr para preservar el transporte stdio JSON-RPC de MCP.
    print("[oriel-mcp] Iniciando servidor FastMCP 'oriel-nkcp' (Oriel Live) sobre stdio", file=sys.stderr)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
