"""CLI decodificador de capturas binarias NKCP v1 emitidas por COM2."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .protocol import NkcpProtocolError, parse_stream


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Uso: python -m nest_mcp_bridge.cli <ruta-captura-com2.bin>", file=sys.stderr)
        return 2

    capture_path = Path(args[0])
    if not capture_path.is_file():
        out = {
            "status": "FAIL",
            "path": str(capture_path),
            "error": "Archivo de captura no encontrado",
        }
        print(json.dumps(out, indent=2))
        return 1

    raw = capture_path.read_bytes()
    try:
        frames = parse_stream(raw)
    except NkcpProtocolError as exc:
        out = {
            "status": "FAIL",
            "path": str(capture_path),
            "bytes": len(raw),
            "error": str(exc),
        }
        print(json.dumps(out, indent=2))
        return 1

    out = {
        "status": "OK",
        "path": str(capture_path),
        "bytes": len(raw),
        "frame_count": len(frames),
        "frames": frames,
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
