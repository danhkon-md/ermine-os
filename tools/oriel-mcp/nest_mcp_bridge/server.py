"""Servidor FastMCP (`oriel-nkcp`) para consultar capturas binarias NKCP v1."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .protocol import NkcpProtocolError, parse_stream

MAX_CAPTURE_BYTES = 16 * 1024 * 1024  # 16 MiB límite estricto antes de leer a memoria

mcp = FastMCP("oriel-nkcp")


@mcp.tool()
def oriel_inspect_capture(path: str) -> dict[str, Any]:
    """Decodifica y valida una captura binaria NKCP v1 (COM2) emitida por Ermine / NEST."""
    capture_path = Path(path)
    if not capture_path.is_file():
        return {
            "status": "FAIL",
            "path": str(capture_path),
            "error": "Archivo de captura no encontrado",
        }

    file_size = capture_path.stat().st_size
    if file_size > MAX_CAPTURE_BYTES:
        return {
            "status": "FAIL",
            "path": str(capture_path),
            "bytes": file_size,
            "error": f"Archivo excede el límite máximo de {MAX_CAPTURE_BYTES} bytes (16 MiB)",
        }

    raw = capture_path.read_bytes()
    try:
        frames = parse_stream(raw)
    except NkcpProtocolError as exc:
        return {
            "status": "FAIL",
            "path": str(capture_path),
            "bytes": len(raw),
            "error": str(exc),
        }

    return {
        "status": "OK",
        "path": str(capture_path),
        "bytes": len(raw),
        "frame_count": len(frames),
        "frames": frames,
    }


def main() -> None:
    # Todo log de diagnóstico debe ir a stderr para preservar el transporte stdio JSON-RPC de MCP.
    print("[oriel-mcp] Iniciando servidor FastMCP 'oriel-nkcp' sobre stdio", file=sys.stderr)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
