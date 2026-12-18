# EVIDENCE
Repo público auditado: 14 commits, sin .github, README manifiesto primero, Limine ausente en raíz pública.
Dell: HEAD 8964a56, árbol limpio antes de blackboard.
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

## Diff 2 — `README.md` técnico primero + clon frío Limine v8 fail-closed (2026-12-16, hakonite; cierre de 4 bloqueos DeepSeek)
- Base local: `HEAD 542f22f` (`crates/nest-boot/`, `docs/devlog/2026-12-14.md` y `docs/agent-bus/AUDIT_VERDICT.md` sin cambios).
- Correcciones aplicadas tras auditoría `BLOCKED` de DeepSeek:
  1. **`scripts/fetch-limine.sh` + `Makefile` (confinamiento estricto de `LIMINE_DIR`):**
     - `REPO_ROOT` (`pwd -P`) y `TMP_BASE` (`realpath -m -- "${TMPDIR:-/tmp}"`); `LIMINE_DIR` validado con `realpath -m` vs `realpath -m -s` rechazando vacío, segmentos `..`, symlinks (propios y de componentes padre), archivos regulares, `/`, `$HOME`, `$REPO_ROOT`, `$TMP_BASE` y cualquier ruta fuera de la lista blanca estricta (`<repo>/limine` o `<TMP_BASE>/ermine-limine-*`).
     - Sin `rm -rf` amplio: `cleanup` solo elimina `$STAGING` bajo `<TMP_BASE>/ermine-limine-staging-*`; `--force` solo reemplaza si el destino en lista blanca contiene el marcador regular `.ermine-limine-managed` con valor exacto `ERMINE_LIMINE_MANAGED=v8.7.0-binary`.
     - `Makefile` cita todas las expansiones `"$(LIMINE_DIR)"`, `"$(ISO_ROOT)"`, `"$(ISO_OUT)"`, `"$(COM2_OUT)"` y usa `cp --` / `rm -f --`.
  2. **Gate del binario host `limine` (`scripts/fetch-limine.sh` + `Makefile`):**
     - Al instalar compila `make -C "$STAGING/limine" CFLAGS="-O2 -pipe" limine` (determinista sin `-g`), graba `.ermine-limine-managed` y `.ermine-limine-host.sha256`.
     - `--verify-only` (invocado automáticamente por `make iso`) verifica commit + 7 SHA-256 upstream + archivo regular/ejecutable `limine` + formato y `sha256sum -c .ermine-limine-host.sha256` + **recompilación fresca en staging desde los 3 fuentes verificados (`limine.c`, `limine-bios-hdd.h`, `Makefile`) con comparación byte a byte `cmp -s`** (detecta corrupción y sustitución incluso si también falsifican `.ermine-limine-host.sha256`).
     - `./limine/` local (gitignored) fue regenerado limpiamente con `./scripts/fetch-limine.sh` para llevar marcador y `.ermine-limine-host.sha256`.
  3. **`README.md` CI remoto honesto:** sección 1 declara literalmente que el `3/3` en commit público `9f2131d` fue **reported by Anko** y está **`NO VERIFICADO`** desde el clon local `hakonite` (sin remoto `origin`).
  4. **`README.md` Path A separado:** **Path A1** = Linux `x86_64` / CI runner completo (con `eft-cli` marcado explícitamente Linux-only); **Path A2** = subconjunto portable (`nest-core`, `cairn-store`, `oriel-mcp`) para hosts no-Linux marcado explícitamente **`NO VERIFICADO`** en hardware no-Linux.
- Evidencia literal de pruebas negativas y positivas en `hakonite`:
  - `bash -n scripts/fetch-limine.sh`: `SYNTAX OK`.
  - Neg 1 (`LIMINE_DIR="$HOME" ... --force`): `ERROR: LIMINE_DIR prohibido: '/home/danko'` (`exit=2`).
  - Neg 2 (`LIMINE_DIR="$PWD" ... --force`): `ERROR: LIMINE_DIR prohibido: '/home/danko/dev/ermine-os'` (`exit=2`).
  - Neg 3 (`LIMINE_DIR="$PWD/scripts" ... --force`): `ERROR: LIMINE_DIR fuera de la lista blanca permitida ...` (`exit=2`).
  - Neg 4 (`LIMINE_DIR="$PWD/README.md" ... --force`): `ERROR: LIMINE_DIR existe y no es un directorio ...` (`exit=2`).
  - Neg 5 (symlink directo y padre bajo `/tmp/ermine-limine-symtest.*`): rechazados (`direct_sym_exit=2`, `parent_sym_exit=2`).
  - Neg 6 (`$PWD/../ermine-os/limine` y `/tmp/ermine-limine-a/../ermine-limine-b`): `ERROR: LIMINE_DIR no puede contener segmentos '..'` (`dotdot_repo_exit=2`, `dotdot_tmp_exit=2`).
  - Neg 7 (`/tmp/other-dir-not-allowed`): fuera de lista blanca (`outside_tmp_exit=2`).
  - Neg 8 (`./limine` pre-existente sin marcador ni `.ermine-limine-host.sha256`): `--force` rechazado (`no_marker_force_exit=1`, sin borrar nada); `--verify-only` rechazado (`no_sha_verify_exit=1`).
  - Pos 1 y 2 (clon frío en `/tmp/ermine-limine-suite.*/limine` + `--verify-only` + `--force` con marcador válido): `fetch_exit=0`, `verify_exit=0`, `force_managed_exit=0`.
  - Neg 9 (binario host `limine` corrompido 1 bit): `limine: FAILED` (`corrupt_bin_verify_exit=1`; `make iso` falla con `corrupt_bin_iso_exit=2`).
  - Neg 10 (binario host `limine` sustituido por `/bin/true` + `.ermine-limine-host.sha256` falsificado): pasa `sha256sum -c` pero falla en recompilación staging (`[fetch-limine] FAIL: el binario host '.../limine' no coincide con la compilación verificada desde limine.c`, `forged_bin_verify_exit=1`, `forged_bin_iso_exit=2`).
  - Neg 11 (`limine-bios.sys` corrompido 1 bit en `make iso`): `limine-bios.sys: FAILED` (`corrupt_sys_iso_exit=2`).
  - Neg 12 (`make iso LIMINE_DIR=/tmp/ermine-limine-does-not-exist`): `[ISO] ERROR: falta ...` (`missing_iso_exit=2`).
  - Flujo final en repo (`./scripts/fetch-limine.sh` en `./limine` gitignored + `--verify-only` + `make iso && make size-check`): `VERIFY OK` (7 SHA-256 + binario host), `ISO image produced: 1916 sectors`, `Limine BIOS stages installed successfully!`, `[SIZE-CHECK] .text=13199 B, .rodata=3408 B, total=16607 B (budget=32768 B) — PASS (50.7%)`.
  - `rg -in "seguro|inmune|indestructible|garantiza|100%|microsegund|corrupci.n cero|sin corrupci" README.md`: `(0 matches)`.
- NO VERIFICADO:
  - Ejecución remota de GitHub Actions y commit público `9f2131d` directamente desde Dell (reportado por Anko; sin remoto `origin` en `hakonite`).
  - Ejecución de Path A2 en un host físico no-Linux (macOS/Windows).
  - Edición manual de la descripción del repositorio en GitHub ("targeting sealed") — corresponde a Anko.

Diff 3 facade cleanup by Archie: CI badge, public README internal jargon removed, GEMINI pointer to AGENTS.
## Fase 4B — Oriel Live MCP confinado y fail-closed (2026-12-17, hakonite)
- Base local: `HEAD 6ab81c1`; `git diff --stat crates/` vacío (0 cambios en `crates/`, `Cargo.*`, `Makefile`, `GEMINI.md`, `docs/devlog/2026-12-14.md` y `AUDIT_VERDICT.md`).
- Implementación en `tools/oriel-mcp/`:
  - Nuevos módulos: `confinement.py`, `policy.py`, `locking.py`, `live.py`, `policy.example.json`, `tests/test_oriel_live.py`.
  - Actualizados: `cli.py` (cierra brecha 16 MiB + `O_NONBLOCK | O_NOFOLLOW`), `server.py` (5 herramientas FastMCP fail-closed bajo `ORIEL_POLICY_FILE`), `__init__.py`, `tests/test_protocol.py`.
  - Contratos aplicados: `ORIEL_POLICY_FILE` fail-closed fuera del repo (apuntar a `tools/oriel-mcp/policy.example.json` devuelve `policy_denied`), grants `sha256` con `allowed_cairn_volumes`/`allowed_cairn_object_ids`/`allow_msr`/`max_timeout_ms`/revocación/expiración, anti-TOCTOU con staging privado `0700` borrado en `finally`, captura NKCP efímera interna (`oriel_run_capsule(nest_path, cairn_path=None)`), `flock(LOCK_SH/LOCK_EX | LOCK_NB)` sobre FD real de `.img`, `verdict`/`halt_cause` separados con `retryable: false`, `oriel_cairn_rollback -> policy_denied`, cero `--force`, resolución de `eft` vía `ORIEL_EFT_BIN` o `target/.../release/eft` con `O_NOFOLLOW` sin auto-compilar (`node_down`).
- Evidencia literal en `hakonite`:
  - `(cd tools/oriel-mcp && uv run pytest -v)`: `23 passed, 1 skipped in 1.36s` (16/16 en `test_oriel_live.py` incluyendo integración real `/dev/kvm` + `eft` + Cairn + NKCP efímero `128 B` + anti-confused-deputy + `rollback -> policy_denied`; 7/8 en `test_protocol.py`, 1 skipped por ausencia de `target/oriel-com2.bin`).
  - `(cd tools/oriel-mcp && uv run python -m nest_mcp_bridge.cli ../../target/oriel-host.bin)`: `status: OK`, `bytes: 608`, `frame_count: 8`.
  - `make size-check`: `[SIZE-CHECK] .text=13199 B, .rodata=3408 B, total=16607 B (budget=32768 B) — PASS (50.7%)`.
  - `git diff --stat crates/`: vacío.
- NO VERIFICADO:
  - Ejecución remota en GitHub Actions `ubuntu-latest` y estado del árbol público `fbd5325` (sin remoto `origin` / sin push).
  - `test_integration_real_qemu_com2_capture` (saltada por ausencia de `target/oriel-com2.bin` en esta corrida).
  - Ejecución en hardware físico no-Linux (macOS/Windows).
## Contraprueba adversarial post-4B (2026-12-17, clon desechable `/tmp/ermine-refute-fbd5325` sobre `8974554`, eliminado al terminar)
- **Estado 4B:** certificado retirado formalmente por DeepSeek; nota de seguridad congelada en `4/10` (`docs/agent-bus/AUDIT_VERDICT.md` conserva Diff 3 PASS y no se modifica fuera del rol de DeepSeek).
- **Resultados literales 2.1–2.8:**
  - **2.1 (`REPRODUCIDO`):** con `cairn_flock(LOCK_EX)` activo (`fd=6, O_CLOEXEC=True`), `eft run --cairn` sin grant escribió `obj=777 gen=2 sha256=33fbec840386a459 (rc=0)`, `eft cairn rollback` revirtió (`gen=3 sha256=1a5852032a1fc421 rc=0`) y `eft cairn init --force` destruyó el volumen (`vol=0xdead0021 gen=1 sha256=c1c4e477acbb82ca rc=0`).
  - **2.2 (`REPRODUCIDO`):** swap de ancestro entre `check_no_symlinks_on_path()` y `os.open()` filtró captura externa en `oriel_inspect_capture` (`status=OK cpu_vendor=OUTSIDE_LEAK`) y `read_bounded_regular` (`b'OUTSIDE_SECRET_LEAKED_2_2'`); `openat(dirfd, part, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK)` en Linux 6.12 bloqueó el swap con `errno=20 (ENOTDIR)`.
  - **2.3 (`REPRODUCIDO`):** concurrencia `Oriel Live` (`LOCK_EX`, `obj=101`) vs `eft` directo (`obj=102`) y dos `eft` directos devolvieron ambos `OK`/`rc=0 gen=2`, pero sufrieron **`lost update`** silencioso dejando `entry_count=1` solo con `obj=102`; `FileBlockDevice::create` (`cairn_backend.rs:95`) trunca con `O_TRUNC` antes de poder invocar `flock(2)`.
  - **2.4 (`REPRODUCIDO`):** `eft run` pausado con `SIGSTOP` (`pid=2412213, gen=1`), revocación en `ORIEL_POLICY_FILE` (`policy_check_while_stopped=revocation`), tras `SIGCONT` publicó `final_gen=2` con `obj=101`.
  - **2.5 (`PARCIALMENTE CONFIRMADO`):** `oriel_cairn_inspect(volume-B.img)` devolvió `status=OK volume_id=0x00000000bbbb0002` con grant solo para `volume-A.img` (brecha de mínimo privilegio; docs solo prometían `allowed_roots`).
  - **2.6 (`PARCIALMENTE CONFIRMADO`):** `kvm.rs:536` omitía `KVM_X86_SET_MSR_FILTER` cuando `allow_msr = true` (cerrado en `2A-bis`).
  - **2.7 (`REPRODUCIDO` a/b, `PARCIALMENTE CONFIRMADO` c):** `load_policy()` aceptó política `0o666`; reemplazo de `eft` entre `resolve_eft_binary()` y `subprocess.run()` ejecutó el binario sustituido (`marker_content=HIJACKED_EFT_EXECUTED`); `TMPDIR` crea `dir_mode=0o700, file_mode=0o600` y no es escalada independiente si el atacante controla el entorno (`/tmp` tiene `0o1777`).
  - **2.8 (`PARCIALMENTE CONFIRMADO`):** `nest-boot` es single-core con `cli` y 0 drivers PCI/DMA/IOMMU (sin UB ejecutable actual); `StaticCell<T>` con `unsafe impl<T> Sync` queda como deuda ante SMP/DMA futuro.

## Cierre micro-diff `2A-bis` (`allow_msr` hard-deny, commit local `8964a56`, 2026-12-17)
- `allow_msr = true` rechazado incondicionalmente en `nest-host/src/kvm.rs` (`UnsupportedCapability("allow_msr")`, `KVM_X86_SET_MSR_FILTER DEFAULT_DENY` instalado siempre) y en Oriel Live (`policy.py` y `live.py` → `policy_denied`, `retryable: false`).
- Evidencia literal (`rustc 1.100.1 (20ddd0171 2026-11-25)`):
  - Prueba adversarial `eft run` directo con `allow_msr = true`: `rc=4`, `{"status":"ERROR","exit_code":4,"error_class":"KVM","message":"unsupported capability 'allow_msr' in symbiotic /dev/kvm mode"}`.
  - `cargo test --target x86_64-unknown-linux-gnu -p nest-core -p cairn-store -p nest-host -p eft-cli`: `43/43` (`cairn-store` 20, `eft-cli` 7, `nest-core` 5, `nest-host` 11).
  - `cargo +nightly check --target x86_64-unknown-none -p cairn-store`: OK (`0.09s`).
  - `(cd tools/oriel-mcp && env -u ORIEL_POLICY_FILE uv run pytest -v)`: `23 passed, 1 skipped in 1.34s`.
  - `make size-check`: `.text=13199 B, .rodata=3408 B, total=16607 B (50.7% de 32 KiB) — PASS`.

## Bloque `1a` — De-claim documental y sincronización del blackboard (2026-12-17, base `8964a56`, sin commit)
- Solo 5 archivos `.md` modificados (`README.md`, `docs/wiki/07-oriel-live-mcp.md`, `docs/devlog/2026-12-17.md`, `docs/agent-bus/STATE.md`, `docs/agent-bus/EVIDENCE.md`); 0 cambios en código, scripts, Cargo, Makefile, `GEMINI.md`, `docs/devlog/2026-12-14.md` ni `AUDIT_VERDICT.md`.
- Secuencia aprobada: `2A-bis` cerrado (`8964a56`) → `1a` de-claim → `1b + 2A` → `Gate 0 + 2B` → `Ruta 3`.
- NO VERIFICADO: estado remoto de GitHub / GitHub Actions tras `fbd5325` (sin `origin` en Dell) y texto verbatim de `Ermine_NEST_Dictamen_Post_Fase_4B.md` (archivo no presente en disco).
