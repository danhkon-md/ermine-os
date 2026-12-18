"""CLI decodificador de capturas binarias NKCP v1 emitidas por COM2 / nest-host / eft."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .confinement import MAX_CAPTURE_BYTES, ConfinementError, read_bounded_regular
from .protocol import NkcpProtocolError, parse_stream


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Uso: python -m nest_mcp_bridge.cli <ruta-captura-com2.bin>", file=sys.stderr)
        return 2

    capture_path = Path(args[0])
    try:
        raw = read_bounded_regular(
            capture_path,
            MAX_CAPTURE_BYTES,
            halt_cause_on_io="nest_verify_failed",
            check_parent_symlinks=False,
        )
    except ConfinementError as exc:
        out = {
            "status": "FAIL",
            "verdict": "ERROR",
            "halt_cause": exc.halt_cause,
            "retryable": False,
            "path": str(capture_path),
            "error": str(exc),
        }
        print(json.dumps(out, indent=2))
        return 1

    try:
        frames = parse_stream(raw)
    except NkcpProtocolError as exc:
        out = {
            "status": "FAIL",
            "verdict": "FAIL",
            "halt_cause": "nest_verify_failed",
            "retryable": False,
            "path": str(capture_path),
            "bytes": len(raw),
            "error": str(exc),
        }
        print(json.dumps(out, indent=2))
        return 1

    out = {
        "status": "OK",
        "verdict": "RESCUED_OK",
        "halt_cause": "clean_exit",
        "retryable": False,
        "path": str(capture_path),
        "bytes": len(raw),
        "frame_count": len(frames),
        "frames": frames,
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
