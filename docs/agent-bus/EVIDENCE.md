# EVIDENCE
Repo público auditado: 14 commits, sin .github, README manifiesto primero, Limine ausente en raíz pública.
Dell: HEAD 82d9835, árbol limpio antes de blackboard.
NO VERIFICADO: equivalencia árbol GitHub desde Dell sin origin.

## Diff 1 — `.github/workflows/ci.yml` (2026-12-16, hakonite)
- PyYAML parse: `PyYAML OK; jobs: ['rust-host-and-nostd', 'oriel-mcp', 'kaishakunin-size-check']`.
- `cargo test -p nest-core --target x86_64-unknown-linux-gnu`: 5 passed; 0 failed (0.00s).
- `cargo test -p cairn-store --target x86_64-unknown-linux-gnu`: 20 passed; 0 failed (0.12s).
- `cargo +nightly check -p cairn-store --target x86_64-unknown-none`: OK (0.15s).
- `cargo test -p eft-cli --target x86_64-unknown-linux-gnu -- --skip integration_eft_`: 5 passed; 0 failed; 2 filtered out (0.00s).
- `(cd tools/oriel-mcp && uv run pytest -v)`: 7 passed, 1 skipped (0.46s; en runner limpio sin capturas target/ pasarán 6 y se saltarán 2).
- `size -A target/x86_64-unknown-none/release/nest-boot`: `.text=13199 B, .rodata=3408 B, total=16607 B (50.7% de 32768 B) | mutable .data=4 B, .bss=98304 B`.
- NO VERIFICADO: ejecución remota real en GitHub Actions `ubuntu-latest` (requiere push tras luz verde de Anko).

## Diff 1b — Fix fixture golden `.b64` en `tools/oriel-mcp/tests/test_protocol.py` (2026-12-16, hakonite; evidencia rectificada)
- Estado exacto del árbol local (`HEAD 23b3aae` en Dell): `git ls-files` / `git archive HEAD` versiona **ambos** archivos (`nkcp_golden.b64` de 933 B y `nkcp_golden.bin` de 688 B); `base64.b64decode(nkcp_golden.b64)` == `nkcp_golden.bin` (`688 B`, `sha256: 79a6f4bf0bc5238db41b8a4c1fec8980faf954c14b3951b3f19100f881c46115`, `equal: True`). Por tanto, un clon limpio del `HEAD` local de Dell incluye ambos fixtures.
- Origen del fallo remoto: el snapshot publicado en GitHub (CI run `49967791859`, reportado por Anko; **NO VERIFICADO** directamente desde Dell por ausencia de remoto `origin`) omitió el binario `nkcp_golden.bin` y `oriel-mcp` falló (~8 s).
- Corrección en `tools/oriel-mcp/tests/test_protocol.py`: `test_golden_fixture_always_passes(tmp_path)` decodifica estrictamente `nkcp_golden.b64` (`validate=True`), verifica igualdad byte a byte contra `nkcp_golden.bin` si existe localmente, escribe a `tmp_path/nkcp_golden.bin` y ejecuta `_assert_valid_phase2c_capture(raw, golden_bin)` íntegro (688 B, 9 tramas, 9 CRCs, `oriel_inspect_capture`). Mantiene ambos fixtures en Dell; `git rm --cached tools/oriel-mcp/tests/fixtures/nkcp_golden.bin` queda como opción explícita solo si Anko lo aprueba.
- Reproducción 1 — copia **sin `nkcp_golden.bin`** (reproduce el snapshot público b64-only, NO un clon de Dell `HEAD 23b3aae`, sin `target/` y `.venv` nuevo):
  - Antes del fix: `1 failed, 5 passed, 2 skipped in 0.96s` (`AssertionError: Falta fixture golden en .../nkcp_golden.bin`).
  - Tras el fix (`uv sync --frozen --python 3.13 && uv run pytest -v`): `6 passed, 2 skipped in 0.95s`.
- Reproducción 2 — `git archive HEAD tools/oriel-mcp` (clon limpio real de Dell `HEAD 23b3aae` con `.b64` + `.bin`, sin `target/`, aplicando `test_protocol.py` + `.venv` nuevo): `6 passed, 2 skipped in 0.96s`.
- Reproducción 3 — workspace Dell (`cd tools/oriel-mcp && uv run pytest -v`): `7 passed, 1 skipped in 0.47s`.
- NO VERIFICADO: contenido exacto del árbol remoto de GitHub y nueva corrida remota de GitHub Actions tras push de Diff 1b (sin `origin` en Dell).
