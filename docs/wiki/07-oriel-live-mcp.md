# 07. Oriel Live MCP: Confinamiento, Grants SHA-256, `flock` y Causas Nombradas (Fase 4B)

> **Estado:** Implementado en `tools/oriel-mcp/` (Python 3.13 / `FastMCP("oriel-nkcp")`, Fase 4B **NO CERTIFICADA**; endurecimiento abierto para bloques `1b + 2A`).

## 1. Principio de diseño: perímetro MCP fail-closed y límites actuales

**Oriel Live** amplía `tools/oriel-mcp` desde un decodificador offline de `NKCP v1` hacia un puente MCP capaz de inspeccionar cápsulas `.nest`, consultar volúmenes Cairn `.img` y ejecutar cápsulas vía `eft` sobre `/dev/kvm`, aplicando **en el perímetro MCP** una política local fuera del repositorio (`ORIEL_POLICY_FILE`):

* Si `ORIEL_POLICY_FILE` falta, apunta dentro del repositorio (incluido `tools/oriel-mcp/policy.example.json`), es un symlink, es FIFO/archivo especial, excede `1 MiB`, contiene JSON inválido, claves desconocidas, `"allow_rollback": true` o `"allow_msr": true`, **todas** las herramientas MCP rechazan la operación con `verdict = "DENIED"`, `halt_cause = "policy_denied"` y `"retryable": false`.
* **Cero exposición de `--force`:** ninguna herramienta de Oriel Live acepta ni pasa `--force` a `eft`.
* **No destructivo por defecto en el perímetro MCP:** `oriel_cairn_rollback(img_path)` devuelve siempre `verdict = "DENIED"`, `halt_cause = "policy_denied"`, `retryable = false`, `consequence_class = "residual"`.
* **Límite explícito del modelo de amenaza (mismo UID POSIX):** estas protecciones son garantías del perímetro MCP y coordinación cooperativa bajo el mismo UID; **no** impiden que otro proceso con el mismo UID invoque `eft run`, `eft cairn rollback` o `eft cairn init --force` directamente ni modifique `.img` sin pasar por Oriel. El aislamiento fuerte frente a procesos del mismo host requiere separación de UID/permisos OS (o modo soberano bare-metal), y los cierres de carreras de rutas/locks están planificados en `1b + 2A`.

---

## 2. Catálogo de herramientas MCP y taxonomía de consecuencias

| Herramienta MCP | Tipo | `consequence_class` | Mecanismo actual y límites abiertos |
|---|---|---|---|
| `oriel_inspect_capture(path)` | Observación (RO) | `reversible_internal` | `ORIEL_POLICY_FILE` + `allowed_roots` + `O_NONBLOCK \| O_NOFOLLOW` + `S_ISREG` + `<= 16 MiB` + `parse_stream()` *(TOCTOU de ancestros modificables abierto hasta `openat` en `1b`)* |
| `oriel_inspect_nest(path)` | Observación (RO) | `reversible_internal` | Lectura acotada (`<= 16 842 816 B`) + `sha256` + copia inmutable en dir `0700` (cubre ventana hash `.nest` → `eft`) + `eft inspect --json` *(TOCTOU de ancestros y ejecución por ruta de `eft` abiertos para `1b`)* |
| `oriel_cairn_inspect(img_path)` | Observación (RO) | `reversible_internal` | Confinado hoy solo por `allowed_roots` (**sin `allowed_inspect_volumes` todavía**, permite leer metadatos de cualquier `.img` dentro de `allowed_roots`) + `flock(LOCK_SH \| LOCK_NB)` cooperativo entre clientes Oriel + `eft cairn inspect --json` |
| `oriel_run_capsule(nest_path, cairn_path=None)` | Efecto controlado | `reversible_internal` (sin Cairn) / `accumulative` (con Cairn) | Grant `sha256` obligatorio en admisión MCP + staging `0700` (cubre ventana hash `.nest` → `eft`) + validación de `.vellum` contra grant (`allowed_cairn_volumes`, `allowed_cairn_object_ids`, `allow_io`, `max_timeout_ms`) + `allow_msr=true` en *hard-deny* incondicional + `flock(LOCK_EX \| LOCK_NB)` cooperativo si hay Cairn + captura NKCP efímera interna (`128 B`) *(TOCTOU de ancestros, ejecución por ruta de `eft`, revocación en vuelo y `flock` nativo en Rust abiertos para `1b + 2A`)* |
| `oriel_cairn_rollback(img_path)` | Destructivo bloqueado | `residual` | Bloqueado por política en el perímetro MCP (`policy_denied`, `retryable: false`); no impide `eft cairn rollback` directo en el mismo UID |

La CLI offline (`python -m nest_mcp_bridge.cli <archivo>`) también usa `read_bounded_regular(..., MAX_CAPTURE_BYTES)` con `O_NONBLOCK | O_NOFOLLOW` y límite de `16 MiB`, cerrando la brecha frente a FIFOs y archivos sobredimensionados.

---

## 3. Política local fuera del repositorio (`ORIEL_POLICY_FILE`)

La plantilla de referencia vive en `tools/oriel-mcp/policy.example.json` (solo ejemplo; **apuntar `ORIEL_POLICY_FILE` a cualquier ruta dentro del repositorio es rechazado fail-closed**). *Límite abierto (`1b`):* `load_policy()` todavía no rechaza archivos de política con permisos laxos (`0666`/`g+w`/`o+w`) ni verifica propiedad `st_uid`.

```json
{
  "version": 1,
  "allowed_roots": ["/var/lib/ermine-oriel"],
  "allow_rollback": false,
  "policy_generation": 1,
  "revoked_sha256": [],
  "grants": {
    "<sha256_hex_64>": {
      "allowed_cairn_volumes": ["/var/lib/ermine-oriel/cairn-host.img"],
      "allowed_cairn_object_ids": [101],
      "allow_cairn_write": true,
      "allow_msr": false,
      "allow_io": false,
      "max_timeout_ms": 500,
      "expires_at": "2027-01-01T00:00:00Z",
      "revoked": false,
      "generation": 1
    }
  }
}
```

### Reglas de autorización (anti-*confused-deputy*, `allow_msr`, revocación y expiración)

1. **Identidad por `sha256` sobre copia inmutable (ventana hash `.nest` → `eft`):** Oriel lee el `.nest` en memoria con `read_bounded_regular`, calcula `sha256` sobre esos bytes exactos y los escribe a un directorio temporal privado `0700` (borrado siempre en `finally`). Tanto `eft inspect` como `eft run` reciben únicamente esa copia inmutable, nunca la ruta del caller. *Límite abierto (`1b`):* la caminata previa de ancestros en `confinement.py` usa `lstat` + `os.open(path)` (susceptible a TOCTOU de directorio padre hasta migrar a `openat(dirfd, part, O_DIRECTORY | O_NOFOLLOW)`).
2. **Revocación y expiración (evaluación en admisión MCP):**
   * `sha256 in revoked_sha256`, `grant.revoked == true`, o `grant.generation < policy_generation` → `halt_cause = "revocation"`.
   * `now_utc >= grant.expires_at` → `halt_cause = "expiration"`.
   * *Límite explícito:* estas comprobaciones ocurren en admisión MCP antes de lanzar `eft run`, **no** en la Barrera 2 de `cairn-store`; una revocación aplicada mientras `eft run` ya está en vuelo no aborta el commit de los 80 B de `ForensicReport`.
3. **Anti-*confused-deputy* sobre Cairn (`oriel_run_capsule`):** un `.vellum` sin firma dentro de `.nest` no puede autoasignarse volúmenes ni `cairn_object_id` ajenos a través de Oriel Live. Si se adjunta `cairn_path`:
   * Su ruta canónica debe estar en `grant.allowed_cairn_volumes`.
   * Si `.vellum` pide `cairn_access = "read_write"`, exige `grant.allow_cairn_write == true` y `manifest.cairn_object_id in grant.allowed_cairn_object_ids`.
   * *Nota:* `oriel_cairn_inspect` confina hoy únicamente por `allowed_roots` (sin lista blanca dedicada `allowed_inspect_volumes` todavía).
4. **`allow_msr = true` en *hard-deny* incondicional (y `allow_io` denegado):** Oriel rechaza fail-closed con `policy_denied` tanto `"allow_msr": true` al cargar `ORIEL_POLICY_FILE` como cualquier manifiesto `.vellum` con `allow_msr = true` (mismo *hard-deny* en `nest-host` hasta implementar allowlist explícita de MSRs); `allow_io = true` sin grant también se rechaza con `policy_denied` (y `nest-host` lo rechaza siempre con `UnsupportedCapability`).

---

## 4. Captura NKCP efímera interna y resolución de `eft`

* `oriel_run_capsule` **no acepta** ruta de salida de captura del cliente. Genera `capture.nkcp.bin` dentro del directorio temporal privado `0700`, pasa `--nkcp-out <tmp>` a `eft run`, lee y valida los `128 B` (2 tramas, ambos CRCs) con `parse_stream()` en vivo y elimina el directorio temporal en `finally`.
* El binario `eft` se resuelve desde `ORIEL_EFT_BIN` o el fallback `target/x86_64-unknown-linux-gnu/release/eft`, validando archivo regular ejecutable sin symlinks (`O_NOFOLLOW`). Oriel **jamás auto-compila**; si el binario falta o es inválido devuelve `halt_cause = "node_down"`, `retryable = false`. *Límite abierto (`1b`):* `resolve_eft_binary()` cierra el FD antes de invocar `subprocess.run` por ruta, dejando una ventana TOCTOU hasta fijar la ejecución por FD (`/proc/self/fd/<fd>` o inodo).

---

## 5. Concurrencia (`flock(2)`) y deuda explícita en Rust (`2A`)

* `locking.py` adquiere `fcntl.flock(fd, (LOCK_EX if exclusive else LOCK_SH) | LOCK_NB)` sobre el **FD real del archivo `.img`** (no un lockfile lateral; FD con `O_CLOEXEC`). Ante contención entre clientes Oriel devuelve de inmediato `halt_cause = "cairn_error"`, `lock_busy = true`, `retryable = false`.
* **Alcance cooperativo y deuda pendiente (`2A`):** `flock` en Python coordina únicamente lectores y escritores que pasen por Oriel Live bajo el mismo UID. Un proceso externo que invoque `eft` o `nest-host` directamente todavía no adquiere `flock` en `crates/nest-host/src/cairn_backend.rs` (`FileBlockDevice`); la concurrencia mixta (`Oriel Live` + `eft` directo o dos `eft` directos) produce **pérdida silenciosa de actualización (`lost update`)** devolviendo ambos `rc=0`, y `FileBlockDevice::create` (`--force`) trunca con `O_TRUNC` antes de poder bloquear. Añadir `flock` nativo e identidad de inodo/FD en Rust queda abierto para `2A`.

---

## 6. Separación `verdict` vs `halt_cause` (*HaltBench*)

Toda respuesta de error o corte incluye `"retryable": false` y separa el veredicto (`RESCUED_OK`, `FAIL`, `DENIED`, `ERROR`) de la causa nombrada:

* Ejecución KVM: `clean_exit`, `watchdog_50ms`, `trap_npf`, `trap_io`, `trap_msr`, `trap_hlt`, `trap_clgi`, `trap_shutdown`, `trap_invd`, `bare_metal_only`, `kvm_error`.
* Control / política / infraestructura: `policy_denied`, `revocation`, `expiration`, `nest_verify_failed`, `cairn_error`, `subprocess_timeout`, `usage_error`, `node_down`.
