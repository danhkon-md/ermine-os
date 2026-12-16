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
The best operating system is the one that knows how to step aside. When a workload needs direct access to the silicon, **Molt** temporarily abdicates control and hands the machine over to the execution arena.

Beneath it remains a single immutable watcher: the **Kaishakunin**, a hypervisor micro-monitor whose executable code and read-only data (`.text + .rodata`, currently `16 607 B`) stay strictly below a **32 KiB** budget enforced by `make size-check`. That budget bounds code and read-only data size, not the total trusted surface (TCB): the measured ELF mutable RAM surface is `.data = 4 B` + `.bss = 98 304 B` (96 KiB covering IOPM 12 KiB, MSRPM 8 KiB, IST stacks 16 KiB, NPT/APIC page tables 28 KiB, VMCBs/HSAVE/ARENA/IDT 20 KiB, small statics 178 B, and 12 110 B of 4 KiB alignment padding; total loadable ELF = `115 147 B`, see [Wiki 02](docs/wiki/02-kaishakunin-svm-y-npt.md#6-superficie-medida-del-binario-elf-códigoconstantes-vs-ram-mutable)). Faults that intercept immediately (nested page faults, denied I/O or MSR access, hostile instructions) cut the arena on the intercept; a pure infinite loop is cut by the calibrated **50 ms** watchdog. In both cases the *Kaishakunin* extracts the forensic register report and restores the clean state.

#### III. Orthogonal, reversible state (`Cairn`)
In **NEST** there are no inherited paths (`/etc`, `/var`). **Cairn** stores state orthogonally through *shadow paging* and dual A/B superblocks, with double `flush()` barriers between index and superblock writes. Within its tested failure model — power loss or torn writes at any write step, assuming the block device honours `flush()`/`sync_all()` ordering — a transaction recovers as either the previous or the new generation, never a half-finished state; this is exercised by a 20-test power-loss/torn-write suite. Rolling back one generation (`G → G+1`, monotonic) is a structural property of the store, not an optional feature of each program. CRC-32 checksums detect accidental corruption; they are not cryptographic authenticity.

#### IV. Agent-native (`Oriel` + `NKCP` + `Vellum`)
AI is not an accessory bolted on top of a terminal; it is a first-class citizen under deterministic control.
* **Oriel** exposes a direct binary channel (**NKCP**) and an **MCP** bridge to inspect telemetry, run destructive tests, and audit faults without parsing ambiguous text.
* **Vellum** defines, through `.vellum` manifests, exactly which capabilities each arena or agent receives. No process and no model has implicit permissions.

---

### 3. Silicon discipline: a strict hybrid architecture

Ermine rejects both the dogma of writing everything in assembly and the opacity of hiding the hardware behind heavy layers:

* **Pure assembly (`.S`):** reserved strictly for the processor's physical boundary (`crates/nest-boot/src/arch/` and minimal arenas in `crates/molt-arena/`): `VMRUN`/`VMLAUNCH` trampolines, GDT/IDT tables, ISR/NMI routines, and bare-metal tests auditable instruction by instruction.
* **Rust `#![no_std]` (`nightly`, `x86_64-unknown-none`):** all kernel and storage core logic (`nest-boot`, `nest-core`, `cairn-store`), `VMCB`/`VMCS` structures, nested page tables (`NPT`/`EPT`), and the `NKCP` binary protocol. Host-side symbiotic tools (`nest-host`, `eft-cli`) are Linux `std` crates.
* **Clean boundary (`Husk` + `eft`):** the kernel keeps **zero POSIX contamination**. All compatibility with existing software (`.wasm`, `.deb`, `.exe`) is transmuted *Ahead-Of-Time* (AOT) exclusively at the boundary.

---

### 4. Current Implementation Status (Phase 4A)

| Subsystem / Crate | Status | Details |
|---|---|---|
| `crates/nest-boot` (AMD-V / SVM + NPT) | **Implemented & verified** | Limine v8 higher-half, own 64-bit GDT/TSS (`IST1`/`IST2`), 34-gate IDT (`0..31` + `0x40` + `0xFF`), `HOST_VMCB` preserving `TR`, IOPM (12 KiB) + MSRPM (8 KiB) `0xFF`, 4-level NPT, PIT Ch2-calibrated Local APIC Watchdog (`50 ms`), `LAPIC IRR` clean drain; `.text + .rodata = 16 607 B` (`< 32 KiB` via `make size-check`), mutable ELF `.data + .bss = 98 308 B` (total loadable ELF `115 147 B`) |
| `crates/molt-arena` (9 ASM arenas) | **Implemented & verified** | 8 bare-metal arenas validated in QEMU/KVM + `arena_symbiotic_clean` (`ID=9`) for cooperative `/dev/kvm` symbiotic execution |
| `crates/nest-core` (NKCP v1 + CRC-32) | **Implemented & verified** | `#![no_std]` binary wire contract (`NkcpHeader` 16 B, `NkcpBootInfo` 32 B with `FEAT_KVM_SYMBIOTIC`, `NkcpForensicReport` 64 B), bitwise & streaming 4 KiB CRC-32 IEEE, exact-length validation |
| `crates/cairn-store` (Cairn v1 + Rollback) | **Implemented & verified** | `#![no_std]` + `#![forbid(unsafe_code)]` orthogonal COW store with shadow paging, dual A/B superblocks, double `flush()` barrier, 1-step monotonic A/B `rollback_to_previous_slot()` (`G → G+1`), 20-test power-loss/torn-write suite, and real disk backend (`FileBlockDevice`) |
| `crates/nest-host` + `capsules/*.vellum` (Symbiotic Mode) | **Implemented & verified** | Linux `/dev/kvm` runner with race-free `SIGUSR1`/`KVM_SET_SIGNAL_MASK` Watchdog, `KVM_X86_SET_MSR_FILTER`, strict `.vellum` v1 capability parser (`#![forbid(unsafe_code)]`), arbitrary payload runner (`run_capsule_payload`), `FileBlockDevice` persistence + cold remount, and `NKCP v1` emission |
| `crates/eft-cli` (`eft` + `.nest` v1) | **Implemented & verified (Phase 4A)** | `#![forbid(unsafe_code)]` CLI (`pack`, `verify`, `inspect`, `run`, `cairn init/inspect/rollback`), 64-byte `.nest` v1 binary container with anti-DoS metadata cap (`16 842 816 B`), `--force` overwrite guards, `--json`, deterministic exit codes (`0/2/3/4/5`) and 128 B `NKCP v1` export. *(Note: `.nest` v1 CRC-32 checksums detect accidental corruption/truncation, NOT cryptographic authenticity; zero direct external deps, inherits `libc` transitively via `nest-host`.)* |
| `tools/oriel-mcp` (Oriel offline + MCP) | **Implemented & verified** | Offline binary decoder (`COM2` 688 B, `nest-host` 608 B, `eft run` 128 B, custom `arena_id >= 10`), CLI JSON reporter, `FastMCP("oriel-nkcp")` server (16 MiB cap), golden fixture + pytest suite (8/8) |
| Intel VT-x (`VMX` / `EPT`) & Ring 3 fallback | **Planned** | CPUID detection active; VMCS/EPT monitor not implemented yet |
| `Husk`, `Aerie`, bare-metal `virtio-blk`, Oriel live | **Planned (empty)** | AOT transmutation, package registry, sovereign block driver, bi-directional `COM2` |

---

### 5. Steel rules of the project

1. **Code-size budget:** the *Kaishakunin* executable and constants (`.text + .rodata`, currently `16 607 B`) must remain below **32 KiB** (enforced via `make size-check`). This bounds code/constants size, not the total TCB; mutable RAM (`.data = 4 B`, `.bss = 98 304 B`) and loadable metadata (`232 B`) are measured and documented separately in [Wiki 02](docs/wiki/02-kaishakunin-svm-y-npt.md#6-superficie-medida-del-binario-elf-códigoconstantes-vs-ram-mutable).
2. **Zero POSIX in the kernel:** `fork`, Unix paths, and UID/GID models never enter `nest-core`, `nest-boot`, or `cairn-store`.
3. **Verifiable evidence:** every advance is validated on QEMU/KVM and real hardware with literal outputs, audited ELF sizes (`cargo size`), and a chronological record in [`docs/devlog/`](docs/devlog/).
4. **Reversibility first:** failing must be cheap, immediate, and harmless.

---

### Documentation and devlog

* [02. Kaishakunin: AMD-V (SVM) Hypervisor, VMCB, NPT & APIC Watchdog](docs/wiki/02-kaishakunin-svm-y-npt.md)
* [03. NKCP v1 Binary Protocol & Oriel Bridge (`COM2` + MCP)](docs/wiki/03-protocolo-nkcp.md)
* [04. Cairn: Orthogonal Transactional Store (`cairn-store`)](docs/wiki/04-cairn-almacen-ortogonal.md)
* [05. Symbiotic Mode: `nest-host`, `.vellum` Manifests & `/dev/kvm`](docs/wiki/05-nest-host-y-vellum.md)
* [06. `eft-cli`, `.nest` v1 Capsules & COW Rollback](docs/wiki/06-eft-y-capsulas-nest.md)
* [Engineering devlog](docs/devlog/)
* [Engineering rules manual (`GEMINI.md`)](GEMINI.md)
---

### Build and test (reproducible)

Requirements: Rust nightly with the `x86_64-unknown-none` target,
`nasm`, `qemu-system-x86_64` with KVM (nested virtualization enabled
for AMD-V: `kvm_amd nested=1`, user in `kvm` group for `/dev/kvm`),
Limine v8 binaries in `limine/`, and `uv` for the Oriel bridge.

```sh
# Unit & integration tests (host + /dev/kvm + bare-metal no_std check)
cargo test -p nest-core --target x86_64-unknown-linux-gnu
cargo test -p cairn-store --target x86_64-unknown-linux-gnu
cargo +nightly check -p cairn-store --target x86_64-unknown-none
cargo test -p nest-host --target x86_64-unknown-linux-gnu
cargo test -p eft-cli --target x86_64-unknown-linux-gnu

# Symbiotic Mode: run 7 .vellum capsules on /dev/kvm, persist & remount Cairn, emit NKCP v1
cargo run --release -p nest-host --target x86_64-unknown-linux-gnu

# Sovereign Mode: build bootable ISO and enforce the 32 KiB Kaishakunin budget
make iso && make size-check
timeout 15s make run

# Decode forensic captures and run the Oriel test suite
cd tools/oriel-mcp && uv run pytest -v
uv run python -m nest_mcp_bridge.cli ../../target/oriel-com2.bin
uv run python -m nest_mcp_bridge.cli ../../target/oriel-host.bin
```

Expected results:
- Sovereign Mode: `PHASE 2C OK — KAISHAKUNIN HARDENED (8/8 ARENAS)`, 9 NKCP frames (688 bytes) on COM2, `.text + .rodata = 16 607 B` (`.data + .bss = 98 308 B`).
- Symbiotic Mode: `[NEST-HOST] PHASE 3B OK — SYMBIOTIC MODE VERIFIED`, 8 NKCP frames (608 bytes) in `target/oriel-host.bin`, `target/cairn-host.img` remounted `Clean`.
- `eft` CLI: `.nest` v1 pack/verify/inspect/run (128 B NKCP export verified by Oriel) + atomic A/B Cairn rollback (`G → G+1`).

### Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Bare-metal boot (Limine v8, COM1, CPUID) | ✅ Implemented & verified |
| 1 | Kaishakunin: AMD-V SVM + NPT, 3 arenas | ✅ Implemented & verified |
| 2A | IDT + LAPIC watchdog (infinite-loop rescue) | ✅ Implemented & verified |
| 2B | NKCP v1 binary protocol + Oriel MCP bridge | ✅ Implemented & verified |
| 2C | Hostile confinement (IOPM/MSRPM, GDT/TSS/IST, PIT calibration) | ✅ Implemented & verified |
| 3A | Cairn orthogonal store (shadow paging, A/B superblocks) | ✅ Implemented & verified |
| 3B | Symbiotic mode: `nest-host` + `.vellum` manifests (`/dev/kvm`) + `FileBlockDevice` disk backend for Cairn | ✅ Implemented & verified |
| 4A | `eft-cli` (`.nest` v1 capsule manager + Cairn monotonic A/B COW rollback) | ✅ Implemented & verified |
| 4B | Sovereign bare-metal USB demo, bare-metal block driver (`virtio-blk`/AHCI), IOMMU sealing, flagship arena | 📋 Planned |
| — | Intel VT-x/VMX backend, Ring 3 fallback, Husk, Aerie | 📋 Planned |

### License

Dual-licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.

### Contributors

Built by a human-directed team of AI agents — see
[CONTRIBUTORS.md](CONTRIBUTORS.md).
