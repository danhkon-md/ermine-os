# 07. Oriel Live MCP: Confinamiento, Grants SHA-256, `flock` y Causas Nombradas (Fase 4B)

> **Estado:** Implementado y verificado en `tools/oriel-mcp/` (Python 3.13 / `FastMCP("oriel-nkcp")`, cero cambios en `crates/`).

## 1. Principio de diseño: fail-closed y separación observación / efecto

**Oriel Live** amplía `tools/oriel-mcp` desde un decodificador offline de `NKCP v1` hacia un puente MCP capaz de inspeccionar cápsulas `.nest`, consultar volúmenes Cairn `.img` y ejecutar cápsulas vía `eft` sobre `/dev/kvm`, manteniendo **todas las operaciones bajo política local fuera del repositorio (`ORIEL_POLICY_FILE`)**:

* Si `ORIEL_POLICY_FILE` falta, apunta dentro del repositorio (incluido `tools/oriel-mcp/policy.example.json`), es un symlink, es FIFO/archivo especial, excede `1 MiB`, contiene JSON inválido, claves desconocidas o `"allow_rollback": true`, **todas** las herramientas MCP rechazan la operación con `verdict = "DENIED"`, `halt_cause = "policy_denied"` y `"retryable": false`.
* **Cero exposición de `--force`:** ninguna herramienta de Oriel Live acepta ni pasa `--force` a `eft`.
* **No destructivo por defecto:** `oriel_cairn_rollback(img_path)` devuelve siempre `verdict = "DENIED"`, `halt_cause = "policy_denied"`, `retryable = false`, `consequence_class = "residual"`.

---

## 2. Catálogo de herramientas MCP y taxonomía de consecuencias

| Herramienta MCP | Tipo | `consequence_class` | Mecanismo de protección |
|---|---|---|---|
| `oriel_inspect_capture(path)` | Observación (RO) | `reversible_internal` | `ORIEL_POLICY_FILE` + `allowed_roots` + `O_NONBLOCK \| O_NOFOLLOW` + `S_ISREG` + `<= 16 MiB` + `parse_stream()` |
| `oriel_inspect_nest(path)` | Observación (RO) | `reversible_internal` | Lectura acotada (`<= 16 842 816 B`) + `sha256` + copia inmutable en dir `0700` (anti-TOCTOU) + `eft inspect --json` |
| `oriel_cairn_inspect(img_path)` | Observación (RO) | `reversible_internal` | `allowed_roots` + `flock(LOCK_SH \| LOCK_NB)` sobre el FD real del `.img` + `eft cairn inspect --json` |
| `oriel_run_capsule(nest_path, cairn_path=None)` | Efecto controlado | `reversible_internal` (sin Cairn) / `accumulative` (con Cairn) | Grant `sha256` obligatorio + anti-TOCTOU (`0700`) + validación de `.vellum` contra grant (`allowed_cairn_volumes`, `allowed_cairn_object_ids`, `allow_msr`, `allow_io`, `max_timeout_ms`) + `flock(LOCK_EX \| LOCK_NB)` si hay Cairn + captura NKCP efímera interna (`128 B`) |
| `oriel_cairn_rollback(img_path)` | Destructivo bloqueado | `residual` | Bloqueado por política en Fase 4B (`policy_denied`, `retryable: false`) |

La CLI offline (`python -m nest_mcp_bridge.cli <archivo>`) también usa `read_bounded_regular(..., MAX_CAPTURE_BYTES)` con `O_NONBLOCK | O_NOFOLLOW` y límite de `16 MiB`, cerrando la brecha frente a FIFOs y archivos sobredimensionados.

---

## 3. Política local fuera del repositorio (`ORIEL_POLICY_FILE`)

La plantilla de referencia vive en `tools/oriel-mcp/policy.example.json` (solo ejemplo; **apuntar `ORIEL_POLICY_FILE` a cualquier ruta dentro del repositorio es rechazado fail-closed**):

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

1. **Identidad por `sha256` sobre copia inmutable (anti-TOCTOU):** Oriel lee el `.nest` en memoria con `read_bounded_regular`, calcula `sha256` sobre esos bytes exactos y los escribe a un directorio temporal privado `0700` (borrado siempre en `finally`). Tanto `eft inspect` como `eft run` reciben únicamente esa copia inmutable, nunca la ruta del caller.
2. **Revocación y expiración:**
   * `sha256 in revoked_sha256`, `grant.revoked == true`, o `grant.generation < policy_generation` → `halt_cause = "revocation"`.
   * `now_utc >= grant.expires_at` → `halt_cause = "expiration"`.
3. **Anti-*confused-deputy* sobre Cairn:** un `.vellum` sin firma dentro de `.nest` no puede autoasignarse volúmenes ni `cairn_object_id` ajenos. Si se adjunta `cairn_path`:
   * Su ruta canónica debe estar en `grant.allowed_cairn_volumes`.
   * Si `.vellum` pide `cairn_access = "read_write"`, exige `grant.allow_cairn_write == true` y `manifest.cairn_object_id in grant.allowed_cairn_object_ids`.
4. **`allow_msr` y `allow_io` solo con grant:** si `.vellum` declara `allow_msr = true` y `grant.allow_msr` es `false`, Oriel corta antes de lanzar `eft run` con `policy_denied`.

---

## 4. Captura NKCP efímera interna y resolución de `eft`

* `oriel_run_capsule` **no acepta** ruta de salida de captura del cliente. Genera `capture.nkcp.bin` dentro del directorio temporal privado `0700`, pasa `--nkcp-out <tmp>` a `eft run`, lee y valida los `128 B` (2 tramas, ambos CRCs) con `parse_stream()` en vivo y elimina el directorio temporal en `finally`.
* El binario `eft` se resuelve desde `ORIEL_EFT_BIN` o el fallback `target/x86_64-unknown-linux-gnu/release/eft`, validando archivo regular ejecutable sin symlinks (`O_NOFOLLOW`). Oriel **jamás auto-compila**; si el binario falta o es inválido devuelve `halt_cause = "node_down"`, `retryable = false`.

---

## 5. Concurrencia (`flock(2)`) y deuda explícita en Rust

* `locking.py` adquiere `fcntl.flock(fd, (LOCK_EX if exclusive else LOCK_SH) | LOCK_NB)` sobre el **FD real del archivo `.img`** (no un lockfile lateral). Ante contención devuelve de inmediato `halt_cause = "cairn_error"`, `lock_busy = true`, `retryable = false`.
* **Alcance y deuda pendiente:** `flock` en Fase 4B serializa lectores y escritores coordinados a través de Oriel Live. Un proceso externo que invoque `eft` o `nest-host` directamente todavía no adquiere `flock` dentro de `crates/nest-host/src/cairn_backend.rs` (`FileBlockDevice`); añadir `flock` nativo en Rust queda registrado como deuda para un diff dedicado en `crates/` (fuera del alcance de Fase 4B).

---

## 6. Separación `verdict` vs `halt_cause` (*HaltBench*)

Toda respuesta de error o corte incluye `"retryable": false` y separa el veredicto (`RESCUED_OK`, `FAIL`, `DENIED`, `ERROR`) de la causa nombrada:

* Ejecución KVM: `clean_exit`, `watchdog_50ms`, `trap_npf`, `trap_io`, `trap_msr`, `trap_hlt`, `trap_clgi`, `trap_shutdown`, `trap_invd`, `bare_metal_only`, `kvm_error`.
* Control / política / infraestructura: `policy_denied`, `revocation`, `expiration`, `nest_verify_failed`, `cairn_error`, `subprocess_timeout`, `usage_error`, `node_down`.
