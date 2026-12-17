# AUDIT_VERDICT

Estado: **PASS** (auditoría estática del Diff 1b; ejecución remota NO VERIFICADO)

Auditor: DeepSeek V4.1 Flash 1214
Fecha: 2026-12-16 (America/Mexico_City)

## Commit/diff auditado

- **HEAD:** `23b3aaebf5eb5165e766b65c4edc1402c09237f7` (`main`; sin remoto `origin` configurado).
- **Diff 1b (sin commit):**
  - `tools/oriel-mcp/tests/test_protocol.py` (`+16/-4`; `sha256=f4c13ea9f2d26c6fdad27cd7acea2b48e605a4e702085d8fe9566844657019a1`).
  - `docs/agent-bus/EVIDENCE.md` (`sha256=5c78ef7d9b38a4d88c9ab69c988d538816b238b14e5fb513ca2dc39c5aadf099`; evidencia rectificada).
  - `docs/agent-bus/STATE.md` (`sha256=c8cf51bd82a6a4020bab142dcf43a027449e88f8d2fbff30a782600abb9e581a`).
- **Sin cambios de código de producción.** No se hizo `git commit` ni `git push`; la única escritura de esta auditoría es este archivo.

## Archivos revisados

- `AGENTS.md`, `docs/agent-bus/STATE.md`, `docs/agent-bus/EVIDENCE.md`, `docs/agent-bus/DECISIONS.md`.
- `tools/oriel-mcp/tests/test_protocol.py` (diff completo y estado final).
- `tools/oriel-mcp/tests/fixtures/nkcp_golden.b64` y `nkcp_golden.bin`.
- `tools/oriel-mcp/pyproject.toml`, `tools/oriel-mcp/uv.lock`, `tools/oriel-mcp/nest_mcp_bridge/{protocol.py,server.py,cli.py}`.
- `.github/workflows/ci.yml`, `.gitignore`, `Cargo.toml`, `.cargo/config.toml` (contexto CI).
- `git status`, `git diff`, `git ls-files --stage`, `git ls-tree HEAD`, `git archive HEAD`, `git log` de fixtures, decodificación base64 y `parse_stream` en solo lectura.

## NO VERIFICADO

- **NO VERIFICADO: el snapshot público de GitHub omitió `nkcp_golden.bin` y el run `49967791859`**; es un dato reportado por Anko y no comprobable desde Dell sin `origin`.
- **NO VERIFICADO: ejecución remota real en GitHub Actions `ubuntu-latest` tras el push de Diff 1b.**
- **NO VERIFICADO: equivalencia exacta del árbol público de GitHub con este `HEAD`**, ya declarada en `EVIDENCE.md:4`; no hay `origin` para comparar.

## Comprobaciones

- **Evidencia rectificada:** `EVIDENCE.md:17-25` ya distingue correctamente el árbol local Dell (`HEAD 23b3aae` versiona **ambos** fixtures, verificado con `git ls-files`, `git ls-tree HEAD` y `git archive HEAD`) del snapshot público b64-only reportado; ya no afirma que un clon limpio local omita `.bin` ni que GitHub solo versione `.b64` como hecho verificado desde Dell. `git archive HEAD tools/oriel-mcp` incluye `nkcp_golden.b64` (933 B) y `nkcp_golden.bin` (688 B).
- **Base64 estricto:** `test_golden_fixture_always_passes(tmp_path)` (`test_protocol.py:169-177`) elimina espacios/saltos, decodifica con `base64.b64decode(..., validate=True)` y falla ante contenido no-base64 o padding inválido. Correcto.
- **Derivación b64 → bin:** `nkcp_golden.b64` (933 B; 920 B compactos) decodifica a **688 B**, `sha256=79a6f4bf0bc5238db41b8a4c1fec8980faf954c14b3951b3f19100f881c46115`, idéntico a `nkcp_golden.bin`.
- **688 B / 9 tramas / CRC:** el flujo derivado produce 688 B, 9 frames, `crc_ok=true` en los 9, secuencias `0..8` y tipos `BootInfo` + 8 `ForensicReport`; `_assert_valid_phase2c_capture()` conserva todas sus aserciones, incluido `oriel_inspect_capture(raw)` sobre el archivo temporal.
- **Copia sin `nkcp_golden.bin`:** el test nuevo solo exige `.b64`; si `.bin` no existe (`GOLDEN_CAPTURE_BIN.is_file()` falso), omite la comparación y valida el flujo derivado completo. Por tanto reproduce el snapshot público b64-only descrito. `EVIDENCE.md:20-22` registra el antes (`1 failed, 5 passed, 2 skipped`) y después (`6 passed, 2 skipped`) en copia sin `.bin`; no re-ejecuté tests por restricción read-only.
- **`git archive HEAD` (Dell, ambos fixtures):** el archive contiene ambos; el test con `.bin` presente compara b64↔bin y valida todo. `EVIDENCE.md:23` registra `6 passed, 2 skipped`; consistente con el árbol del archive.
- **Workspace Dell (`7 passed, 1 skipped`):** `target/oriel-host.bin` está presente y `target/oriel-com2.bin` ausente; de los 8 tests, 1 integración se salta (QEMU COM2), los otros 7 pasan; consistente con `EVIDENCE.md:24`.
- **Sin debilitar tests:** el test sigue ejecutándose siempre (sin `skipif` nuevo), conserva las comprobaciones previas de 688 B/9 tramas/CRC/campos y añade la comparación b64↔bin cuando `.bin` existe. No se eliminaron aserciones ni cobertura.
- **`git rm --cached`:** no es requisito de este Diff 1b; `EVIDENCE.md:19` y `STATE.md:7` lo dejan como opción explícita solo si Anko lo aprueba. El `nkcp_golden.bin` local permanece versionado en Dell.

## Riesgos aceptados / pendientes

- **Divergencia Dell `HEAD` ↔ snapshot público:** el árbol local versiona ambos fixtures y el público reportado omite `.bin`; mientras no haya `origin`/push no se puede verificar el árbol remoto. Si Anko decide que el repo público sea b64-only, evaluar `git rm --cached tools/oriel-mcp/tests/fixtures/nkcp_golden.bin` como decisión separada con su aprobación.
- **Evidencia de reproducciones locales:** los resultados `6/2` y `7/1` son evidencia registrada por hakonite en `EVIDENCE.md`; esta auditoría read-only no los re-ejecutó y no creó copias ni archivos temporales en el repo.
- **Remoto:** mantener **NO VERIFICADO** el run de GitHub Actions y el contenido exacto del árbol público hasta el push y la observación de Archie/Anko.

## Bloqueos exactos

Ninguno en Diff 1b. El fix de `test_golden_fixture_always_passes` es correcto, estricto y no debilita la suite; la evidencia rectificada es honesta sobre la diferencia entre Dell y el snapshot público. **La ejecución remota en GitHub Actions permanece NO VERIFICADO** hasta el push.
