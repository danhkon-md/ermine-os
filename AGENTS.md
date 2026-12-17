# AGENTS — Ermine/NEST
Arranque obligatorio: leer docs/agent-bus/STATE.md y docs/agent-bus/AUDIT_VERDICT.md antes de proponer o editar.
Roles: Anko preside y da luz verde. Gemini/agy implementa. DeepSeek V4.1 Flash audita read-only y solo escribe AUDIT_VERDICT.md. Archie verifica higiene, reproduce evidencia, revisa arch/ y unsafe, no commit/push sin luz verde.
Reglas: cero mega-diff; invariantes en CI/tests; fail-closed; sha256 grant; allow_msr rechazado sin grant; verdict separado de halt_cause; flock sobre FD .img; NO VERIFICADO literal.

## Engineering rules moved from GEMINI.md

# GEMINI.md — Reglas de Ingeniería y Documentación Automática (Ermine / NEST)

## 1. Identidad y arquitectura del proyecto

**Ermine** (*Shed the OS.*) es un sistema operativo y co-kernel anfibio post-Unix construido sobre el kernel **NEST**.

* **Modo Simbiótico:** corre dentro de Linux (`/dev/kvm`), macOS (`Hypervisor.framework`) y Windows (`WHPX`) usando cápsulas portátiles `.nest`.
* **Modo Soberano:** arranca en metal desnudo vía Limine (`nest-boot`) en hardware `x86_64` (AMD-V en Dell, Intel VT-x en Toshiba Core i3 y modo legado Ring 3 en Toshiba Celeron).
* **Lenguajes (arquitectura híbrida estricta):**
  * **Ensamblador puro (`.S`):** confinado a `crates/nest-boot/src/arch/` (trampolines `vmrun`/`vmlaunch`, ISR/NMI, GDT/IDT) y arenas mínimas de prueba en `crates/molt-arena/`.
  * **Rust `#![no_std]` (`nightly`, `x86_64-unknown-none`):** toda la lógica de estructuras (`VMCB`/`VMCS`, tablas `NPT`/`EPT`), `nest-core`, `cairn-store`, `nest-host` y `eft-cli`.
  * **Python (`uv`):** puente MCP (`tools/oriel-mcp`).

### Mapa de nomenclatura obligatoria
Usa siempre los nombres oficiales en código, commits y documentación:
* **Ermine:** SO completo y CLI principal.
* **NEST:** kernel y formato de cápsulas `.nest`.
* **Molt:** motor del Protocolo Seppuku (abdicación temporal al metal desnudo).
* **Kaishakunin:** micro-monitor inmutable de hipervisor (menos de 32 KiB).
* **Cairn:** almacén ortogonal (`cairn-store`) con *shadow paging* y doble superbloque A/B.
* **`eft`:** gestor de paquetes CLI y transmutador AOT (`.wasm`, `.deb`, `.exe`).
* **Aerie:** registro comunitario de arenas y recetas.
* **Husk:** capa de compatibilidad AOT en la frontera (nunca en el núcleo).
* **Oriel:** canal binario **NKCP** (`COM2`) y puente MCP (`tools/oriel-mcp`).
* **Vellum:** manifiestos de capacidades (`.vellum`).

### Estado actual de implementación (Fase 4A)

| Componente | Estado | Alcance verificado |
|---|---|---|
| `crates/nest-boot` (AMD-V/SVM + NPT) | **Implementado** | Limine v8, GDT/TSS/IST propios, IDT 34 gates (`0..31`+`0x40`+`0xFF`), `HOST_VMCB` preservando `TR`, IOPM (12 KiB) + MSRPM (8 KiB) `0xFF`, NPT 4 niveles, Watchdog APIC calibrado con PIT Canal 2 y drenado `LAPIC IRR`, gate `make size-check < 32 KiB` (`16 607 B`) |
| `crates/molt-arena` (9 arenas ASM) | **Implementado** | 8 arenas bare-metal verificadas en QEMU/KVM + `arena_symbiotic_clean` (`ID=9`) para salida cooperativa en `/dev/kvm` |
| `crates/nest-core` (NKCP v1 + CRC-32) | **Implementado** | Contrato `#![no_std]` (`NkcpHeader`, `NkcpBootInfo` con `FEAT_KVM_SYMBIOTIC`, `NkcpForensicReport`, CRC-32 IEEE y *streaming* 4 KiB) con pruebas unitarias en host (5/5) |
| `crates/cairn-store` (Cairn v1 + Rollback) | **Implementado** | Motor ortogonal `#![no_std]` + `#![forbid(unsafe_code)]` con *shadow paging*, doble superbloque A/B, doble barrera `flush()`, rollback monótono de 1 paso `rollback_to_previous_slot()` (`G → G+1`), 20 pruebas de *power-loss testing* y backend real en disco (`FileBlockDevice`) |
| `crates/nest-host` + `capsules/*.vellum` | **Implementado** | Modo Simbiótico Linux sobre `/dev/kvm` con Watchdog `SIGUSR1`/`KVM_SET_SIGNAL_MASK`, `KVM_X86_SET_MSR_FILTER`, parser estricto `.vellum` v1, ejecución de payloads arbitrarios (`run_capsule_payload`), persistencia en `target/cairn-host.img` y emisión `NKCP v1` (9/9 tests) |
| `crates/eft-cli` (`eft` + `.nest` v1) | **Implementado (Fase 4A)** | `#![forbid(unsafe_code)]`, subcomandos `pack`, `verify`, `inspect`, `run`, `cairn init/inspect/rollback`, formato `.nest` v1 (cabecera 64 B, anti-DoS `16 842 816 B`, CRC-32 no criptográfico), guardas `--force`, `--json`, códigos `0/2/3/4/5` y exportación `NKCP v1` de 128 B |
| `tools/oriel-mcp` (Oriel offline + MCP) | **Implementado** | Decodificador CLI + servidor `FastMCP("oriel-nkcp")` sobre capturas `COM2` (688 B), `nest-host` (608 B), `eft run` (128 B) y `arena_id >= 10`, fixture *golden* y suite `pytest` (8/8) |
| Intel VT-x (`VMX`/`EPT`) y degradación Ring 3 | **Planificado** | Solo detección CPUID; sin backend VMCS/EPT aún |
| `Husk`, `Aerie`, driver bare-metal `virtio-blk`, Oriel *live* | **Planificado (vacío)** | Reservados para Fase 4B y posteriores |

---

## 2. Reglas inviolables de ingeniería y entorno

1. **Cero contaminación POSIX en el núcleo:** jamás introduzcas llamadas, rutas o abstracciones estilo Unix (`/etc`, `fork`, permisos UID/GID) dentro de `nest-core`, `nest-boot` o `cairn-store`. Toda compatibilidad heredada vive aislada en `Husk` y `eft`.
2. **Presupuesto del *Kaishakunin*:** la sección ejecutable y constantes (`.text + .rodata`) del monitor inmutable debe permanecer estrictamente por debajo de **32 KiB**. Verifica el tamaño tras cada cambio con `make size-check` y `cargo +nightly size --release -p nest-boot`.
3. **Respeto a `assets/` (propiedad visual del autor):** nunca modifiques ni sobrescribas archivos en `assets/brand/` o `assets/theme.toml` sin instrucción explícita. Solo consúmelos desde `build.rs` o `include_str!`.
4. **Seguridad en la Dell:**
   * Trabaja exclusivamente dentro de `~/dev/ermine-os`.
   * Nunca ejecutes `sudo`, comandos de particionado (`dd`, `mkfs`, `fdisk`) ni modifiques servicios del sistema anfitrión.
   * Toda ejecución de QEMU debe llevar límite de tiempo explícito (`timeout 15s make run`) para evitar bloqueos de sesión ante un cuelgue bare-metal.
   * Usa `gdb -batch` o sesiones `tmux` nombradas (`ermine-build`) al depurar fallos de ensamblador o `VMRUN`.

---

## 3. Protocolo de documentación automática para la Wiki

Cada tarea de programación se considera **incompleta** hasta que su evidencia técnica queda registrada en `docs/`. Sigue estas reglas automáticamente al terminar cualquier cambio significativo (nueva función, corrección de fallo ASM/QEMU, cambio en un formato binario o cierre de fase).

### 3.1. Dos niveles de documentación
1. **Bitácora diaria de desarrollo (`docs/devlog/YYYY-MM-DD.md`):** registro cronológico y técnico de cada sesión. Si el archivo del día ya existe, agrega una nueva sección `## [HH:MM] <Título breve>` al final sin borrar entradas previas.
2. **Wiki pública estructurada (`docs/wiki/`):** documentación limpia orientada a colaboradores y lectores de GitHub. Actualízala únicamente cuando se consolide un hito, cambie una estructura binaria (`NKCP`, `.nest`, `.vellum`, `VMCB`) o se cierre una fase de la hoja de ruta.

### 3.2. Plantilla obligatoria para `docs/devlog/YYYY-MM-DD.md`

```markdown
## [HH:MM] <Fase Título X cambio conciso del —>

* **Crates / archivos modificados:** lista exacta de rutas (`crates/...`).
* **Objetivo:** qué problema técnico o hito se resolvió en 1–2 frases.
* **Decisiones de arquitectura:** por qué se eligió esta implementación (registros, alineación, *flags* o *trade-offs*).
* **Errores encontrados y causa raíz:** (si hubo *Triple Fault*, `#NPF`, fallo de enlace o error de `VMRUN`, explica qué lo causó y cómo se corrigió).
* **Evidencia verificable:**
  * Comando ejecutado (`make run`, `cargo size`, `objdump`, `uv run pytest`, etc.).
  * Bloque literal con la salida real relevante de `COM1`, registros o tamaño ELF (máx. 25 líneas).
  * Referencia a captura si existe (`docs/demos/<archivo>.cast`).
* **Siguiente paso concreto:** próxima tarea atómica pendiente.
```

### 3.3. Reglas de actualización de `docs/wiki/`
* **Actualización de índice:** cada vez que crees un nuevo artículo en `docs/wiki/NN-nombre.md`, enlázalo en `docs/wiki/_Sidebar.md` y en la sección de documentación del `README.md`.
* **Contratos binarios sincronizados:** si modificas cualquier `#[repr(C)]` en `nest-core` (como `NkcpHeader`, `NkcpForensicReport`, superbloques de `cairn-store` o `VMCB`), actualiza de inmediato la tabla de offsets correspondiente en la Wiki y verifica que `tools/oriel-mcp/nest_mcp_bridge/protocol.py` siga coincidiendo byte a byte.
* **Prohibido inventar evidencia:** jamás escribas salidas de QEMU, hashes, ciclos TSC o tamaños ELF simulados como si fueran reales. Si algo no se pudo ejecutar en la Dell, márcalo explícitamente como `[PENDIENTE DE VERIFICACIÓN EN QEMU]`.

---

## 4. Flujo de trabajo por sesión

Al recibir una tarea técnica, ejecuta este ciclo en orden:

1. **Inspeccionar estado:** revisa `git status`, el último archivo en `docs/devlog/` y los archivos relevantes antes de editar.
2. **Implementar en pasos pequeños:** separa los cambios de ensamblador (`.S`) de la lógica Rust (`.rs`) para aislar fallos rápido.
3. **Compilar y verificar:** ejecuta `cargo build --release`, inspecciona el binario si se tocó ensamblador (`objdump -d -M intel` / `cargo size`) y valida en QEMU con `timeout 15s make run`.
4. **Documentar automáticamente:** redacta la entrada en `docs/devlog/YYYY-MM-DD.md` con la evidencia literal obtenida y actualiza `docs/wiki/` si corresponde.
5. **Preparar revisión para el autor:** muestra un resumen compacto de los archivos modificados, el resultado de las pruebas y el mensaje de commit sugerido (formato Conventional Commits: `feat(boot): ...`, `fix(svm): ...`, `docs(wiki): ...`), dejando la confirmación final del `git commit` al usuario.
