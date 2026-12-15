<h1 align="center">ERMINE // NEST</h1>

<p align="center">
  <strong>Shed the OS.</strong><br />
  An amphibious post-Unix operating system and co-kernel, built in <code>ASM + Rust no_std</code> for the era of direct silicon and autonomous agents.
</p>

---

## Manifesto

### 1. The end of the fossil inheritance
Modern operating systems carry more than fifty years of decisions made for teletypes, slow disks, and humans typing plain text. Every new layer tries to disguise the fragility of the one before it: mutable directory trees, 1970s permissions, ambiguous text pipes, and millions of lines of code standing between your software and the processor.

When an artificial intelligence tries to operate on that terrain, it has to pretend to be a human reading strings in Bash and praying that one error does not corrupt the system.

**Ermine does not patch Unix. It sheds its skin.**

---

### 2. Four architectural principles

#### I. Amphibious nature: from symbiotic to sovereign
A new system fails if it forces you to abandon the environment where you already work. Ermine is born amphibious:
* **Symbiotic mode:** runs alongside your current system (Linux `/dev/kvm`, macOS `Hypervisor.framework`, Windows `WHPX`), executing isolated, reproducible portable `.nest` capsules.
* **Sovereign mode:** boots on bare metal (`x86_64` via **Limine v8**) with hardware virtualization support (**AMD-V / SVM**, **Intel VT-x / VMX**) and controlled degradation to Ring 3 on legacy hardware.

#### II. The Seppuku Protocol (`Molt` + `Kaishakunin`)
The best operating system is the one that knows how to step aside. When a workload needs 100% of the silicon, **Molt** temporarily abdicates control and hands the machine over to the execution arena.

Beneath it remains a single immutable watcher: the **Kaishakunin**, a hypervisor micro-monitor strictly smaller than **32 KiB**. If an arena enters an infinite loop, tries to violate memory, or suffers a catastrophic fault, the system does not collapse: the *Kaishakunin* cuts execution in microseconds, extracts the forensic register report, and restores the clean state.

#### III. Orthogonal, indestructible state (`Cairn`)
In **NEST** there are no inherited paths (`/etc`, `/var`), no half-finished states, and no corruption from power outages. **Cairn** stores state orthogonally through *shadow paging* and dual A/B superblocks. Transactions are atomic and reversible by design: rolling back to the last valid state is a structural property of the kernel, not an optional feature of each program.

#### IV. Agent-native (`Oriel` + `NKCP` + `Vellum`)
AI is not an accessory bolted on top of a terminal; it is a first-class citizen under deterministic control.
* **Oriel** exposes a direct binary channel (**NKCP**) and an **MCP** bridge to inspect telemetry, run destructive tests, and audit faults without parsing ambiguous text.
* **Vellum** defines, through `.vellum` manifests, exactly which capabilities each arena or agent receives. No process and no model has implicit permissions.

---

### 3. Silicon discipline: a strict hybrid architecture

Ermine rejects both the dogma of writing everything in assembly and the opacity of hiding the hardware behind heavy layers:

* **Pure assembly (`.S`):** reserved strictly for the processor's physical boundary (`crates/nest-boot/src/arch/` and minimal arenas in `crates/molt-arena/`): `VMRUN`/`VMLAUNCH` trampolines, GDT/IDT tables, ISR/NMI routines, and bare-metal tests auditable instruction by instruction.
* **Rust `#![no_std]` (`nightly`, `x86_64-unknown-none`):** all kernel logic (`nest-boot`, `nest-core`, `cairn-store`, `nest-host`, `eft-cli`), `VMCB`/`VMCS` structures, nested page tables (`NPT`/`EPT`), and the `NKCP` binary protocol.
* **Clean boundary (`Husk` + `eft`):** the kernel keeps **zero POSIX contamination**. All compatibility with existing software (`.wasm`, `.deb`, `.exe`) is transmuted *Ahead-Of-Time* (AOT) exclusively at the boundary.

---

### 4. Current Implementation Status (Phase 3A)

| Subsystem / Crate | Status | Details |
|---|---|---|
| `crates/nest-boot` (AMD-V / SVM + NPT) | **Implemented & verified** | Limine v8 higher-half, own 64-bit GDT/TSS (`IST1`/`IST2`), 34-gate IDT (`0..31` + `0x40` + `0xFF`), `HOST_VMCB` preserving `TR`, IOPM (12 KiB) + MSRPM (8 KiB) `0xFF`, 4-level NPT, PIT Ch2-calibrated Local APIC Watchdog (`50 ms`), `LAPIC IRR` clean drain, `.text + .rodata = 16 607 B` (`< 32 KiB` enforced by `make size-check`) |
| `crates/molt-arena` (8 ASM arenas) | **Implemented & verified** | 8/8 arenas validated in QEMU/KVM (`arena_clean`, `arena_hostile_cli`, `arena_npf_violation`, `arena_infinite_spin`, `arena_hostile_clgi`, `arena_hostile_io`, `arena_hostile_msr`, `arena_hostile_invd`) |
| `crates/nest-core` (NKCP v1) | **Implemented & verified** | `#![no_std]` binary wire contract (`NkcpHeader` 16 B, `NkcpBootInfo` 32 B, `NkcpForensicReport` 64 B), bitwise CRC-32 IEEE, exact-length validation, host unit tests |
| `crates/cairn-store` (Cairn v1) | **Implemented & verified (Phase 3A)** | `#![no_std]` + `#![forbid(unsafe_code)]` orthogonal COW store with shadow paging, dual A/B superblocks, double `flush()` barrier and exhaustive power-loss/torn-write test suite (bare-metal/host block-driver integration in Phase 3B) |
| `tools/oriel-mcp` (Oriel offline + MCP) | **Implemented & verified** | Offline binary decoder (`COM2` 9 frames / 688 B), CLI JSON reporter, `FastMCP("oriel-nkcp")` server (16 MiB cap), golden fixture + live QEMU pytest suite |
| Intel VT-x (`VMX` / `EPT`) & Ring 3 fallback | **Planned** | CPUID detection active; VMCS/EPT monitor not implemented yet |
| `crates/nest-host`, `crates/eft-cli`, `Husk`, `Vellum`, `Aerie` | **Planned (empty)** | Symbiotic mode, AOT transmutation, `.vellum` manifests |
| Oriel live streaming (bi-directional `COM2`) | **Planned** | Currently offline capture (`target/oriel-com2.bin`) |

---

### 5. Steel rules of the project

1. **Inviolable budget:** the *Kaishakunin* executable (`.text + .rodata`) must always remain below **32 KiB** (enforced via `make size-check`).
2. **Zero POSIX in the kernel:** `fork`, Unix paths, and UID/GID models never enter `nest-core`, `nest-boot`, or `cairn-store`.
3. **Verifiable evidence:** every advance is validated on QEMU/KVM and real hardware with literal outputs, audited ELF sizes (`cargo size`), and a chronological record in [`docs/devlog/`](docs/devlog/).
4. **Reversibility first:** failing must be cheap, immediate, and harmless.

---

### Documentation and devlog

* [02. Kaishakunin: AMD-V (SVM) Hypervisor, VMCB, NPT & APIC Watchdog](docs/wiki/02-kaishakunin-svm-y-npt.md)
* [03. NKCP v1 Binary Protocol & Oriel Bridge (`COM2` + MCP)](docs/wiki/03-protocolo-nkcp.md)
* [04. Cairn: Orthogonal Transactional Store (`cairn-store`)](docs/wiki/04-cairn-almacen-ortogonal.md)
* [Engineering devlog](docs/devlog/)
* [Engineering rules manual (`GEMINI.md`)](GEMINI.md)
---

### Build and test (reproducible)

Requirements: Rust nightly with the `x86_64-unknown-none` target,
`nasm`, `qemu-system-x86_64` with KVM (nested virtualization enabled
for AMD-V: `kvm_amd nested=1`), Limine v8 binaries in `limine/`,
and `uv` for the Oriel bridge.

```sh
# Unit tests (host)
cargo test -p nest-core --target x86_64-unknown-linux-gnu
cargo test -p cairn-store --target x86_64-unknown-linux-gnu

# Build the bootable ISO and enforce the 32 KiB Kaishakunin budget
make iso && make size-check

# Boot in QEMU/KVM: 8 arenas rescued, NKCP frames captured on COM2
timeout 15s make run

# Decode the forensic capture and run the Oriel test suite
cd tools/oriel-mcp && uv run pytest -v
uv run python -m nest_mcp_bridge.cli ../../target/oriel-com2.bin
```

Expected result: `PHASE 2C OK — KAISHAKUNIN HARDENED (8/8 ARENAS)`,
9 NKCP frames (688 bytes) on COM2, all tests green.

### Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Bare-metal boot (Limine v8, COM1, CPUID) | ✅ Implemented & verified |
| 1 | Kaishakunin: AMD-V SVM + NPT, 3 arenas | ✅ Implemented & verified |
| 2A | IDT + LAPIC watchdog (infinite-loop rescue) | ✅ Implemented & verified |
| 2B | NKCP v1 binary protocol + Oriel MCP bridge | ✅ Implemented & verified |
| 2C | Hostile confinement (IOPM/MSRPM, GDT/TSS/IST, PIT calibration) | ✅ Implemented & verified |
| 3A | Cairn orthogonal store (shadow paging, A/B superblocks) | ✅ Implemented & verified |
| 3B | Block-device backend (virtio-blk / disk image) | 📋 Planned |
| 3C | Symbiotic mode: `nest-host` + `.vellum` capability manifests (`/dev/kvm`) | 📋 Planned |
| 4 | Sovereign bare-metal USB demo, IOMMU sealing, flagship arena (local LLM / DSP) | 📋 Planned |
| — | Intel VT-x/VMX backend, Ring 3 fallback, Husk, eft, Aerie | 📋 Planned |

### License

Dual-licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.

### Contributors

Built by a human-directed team of AI agents — see
[CONTRIBUTORS.md](CONTRIBUTORS.md).
