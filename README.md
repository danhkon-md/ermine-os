<h1 align="center">ERMINE // NEST</h1>

<p align="center">
  <strong>Shed the OS.</strong><br />
  Post-Unix x86_64 hypervisor micro-monitor, orthogonal COW store, and symbiotic KVM capsule runtime in <code>ASM + Rust</code>.
</p>

<p align="center"><a href="https://github.com/danhkon-md/ermine-os/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/danhkon-md/ermine-os/actions/workflows/ci.yml/badge.svg" /></a></p>

---

## 1. What Ermine / NEST is (Current State: Phase 4B — hardening open)

Ermine / NEST splits execution across two complementary planes:
* **Sovereign plane (`crates/nest-boot`, `#![no_std]` + x86_64 ASM):** Limine v8 higher-half micro-monitor (*Kaishakunin*) for AMD-V (`SVM` + 4-level `NPT`), own 64-bit GDT/TSS/IST, 34-gate IDT, PIT Ch2-calibrated Local APIC Watchdog (`50 ms`), IOPM (12 KiB) + MSRPM (8 KiB), and binary forensic telemetry (`NKCP v1`) over `COM2`.
* **Symbiotic Linux plane (`crates/nest-host`, `crates/eft-cli`, `tools/oriel-mcp`):** executes `.nest` v1 binary capsules under `/dev/kvm` governed by declarative `.vellum` v1 manifests, persists reports in real disk-backed `cairn-store` volumes (`FileBlockDevice`), and exposes **Oriel Live** (`FastMCP`) with an MCP-perimeter fail-closed host policy (`ORIEL_POLICY_FILE`, admission-time `sha256` grants and revocation), cooperative same-UID `flock` coordination among Oriel clients, `0700` `.nest` staging across the hash-to-`eft` window, and live `NKCP v1` verification *(same-UID direct `eft` bypass, ancestor-path/`eft`-path TOCTOU, and native Rust `flock` remain open hardening work)*.

### CI & Hardware Evidence

* **Public GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** defines 3 jobs (`rust-host-and-nostd`, `oriel-mcp`, `kaishakunin-size-check`) on GitHub-hosted `ubuntu-latest` runners. The badge above reflects the latest public run. CI tests selected Linux host suites (nest-core, cairn-store, eft-cli), bare-metal `#![no_std]` compilation of `cairn-store`, Oriel unit/negative + golden fixture tests (`.b64`), and the `nest-boot` 32 KiB `.text + .rodata` budget — it does **not** claim AMD-V / KVM execution on GitHub runners.
* **Measured Kaishakunin ELF (`target/x86_64-unknown-none/release/nest-boot`, `readelf`/`size`/`nm` on an AMD-V Linux host):**
  * Code + read-only budget (`make size-check`): **`.text = 13 199 B` + `.rodata = 3 408 B` = `16 607 B`** (`50.7%` of the `32 768 B` budget).
  * Mutable RAM surface (separate from the 32 KiB code budget): **`.data = 4 B` + `.bss = 98 304 B` = `98 308 B`** (`115 147 B` total loadable ELF including `216 B` `.limine_requests` and `16 B` `.got`; full symbol breakdown in [Wiki 02](docs/wiki/02-kaishakunin-svm-y-npt.md#6-superficie-medida-del-binario-elf-códigoconstantes-vs-ram-mutable)).
* **Hardware-verified runs on AMD-V Linux host (QEMU/KVM nested AMD-V + `/dev/kvm`):**
  * Sovereign mode: 8/8 hostile & clean ASM arenas rescued, 9 `NKCP v1` frames (`688 B`) on `COM2`.
  * Symbiotic mode: 7/7 `.vellum` capsules rescued on `/dev/kvm`, 8 `NKCP v1` frames (`608 B`), Cairn cold remount `Clean`.
  * `eft` CLI + Cairn rollback: `.nest` v1 pack/verify/inspect/run (`128 B` `NKCP v1` verified by Oriel) + 20-test Cairn power-loss/torn-write/rollback suite.
  * Oriel Live MCP (MCP perimeter only, hardening open): 15 negative/unit + 1 live `/dev/kvm` integration tests (`ORIEL_POLICY_FILE` outside repo, admission-time `sha256` grants, `0700` `.nest` staging for the hash-to-`eft` window, ephemeral `128 B` NKCP, cooperative Oriel-to-Oriel `flock` contention, `verdict`/`halt_cause` separation, MCP `rollback -> policy_denied`).

---

## 2. Implementation Matrix (Real vs Planned)

| Subsystem / Target | Status | Scope & Limits |
|---|---|---|
| `crates/nest-boot` (AMD-V / SVM + NPT) | **Implemented & verified** | Limine v8 higher-half, 64-bit GDT/TSS (`IST1`/`IST2`), 34-gate IDT, `HOST_VMCB` preserving `TR`, IOPM (12 KiB) + MSRPM (8 KiB) `0xFF`, 4-level NPT, PIT Ch2-calibrated `50 ms` LAPIC Watchdog, `LAPIC IRR` drain; `.text + .rodata = 16 607 B`, `.data + .bss = 98 308 B` |
| `crates/molt-arena` (9 ASM arenas) | **Implemented & verified** | 8 bare-metal AMD-V arenas validated in QEMU/KVM + `arena_symbiotic_clean` (`ID=9`) for `/dev/kvm` |
| `crates/nest-core` (`#![no_std]`, NKCP v1) | **Implemented & verified** | Binary wire contract (`NkcpHeader` 16 B, `NkcpBootInfo` 32 B, `NkcpForensicReport` 64 B), bitwise & 4 KiB streaming CRC-32 IEEE (non-cryptographic), exact-length validation |
| `crates/cairn-store` (`#![no_std]`, Cairn v1) | **Implemented & verified** | `#![forbid(unsafe_code)]` COW orthogonal store, shadow paging, dual A/B superblocks, double `flush()` barrier, 1-step monotonic A/B `rollback_to_previous_slot()` (`G → G+1`), 20-test power-loss/torn-write suite |
| `crates/nest-host` + `capsules/*.vellum` (Linux `/dev/kvm`) | **Implemented & verified** | Linux `std` crate; race-free `SIGUSR1`/`KVM_SET_SIGNAL_MASK` Watchdog, `KVM_X86_SET_MSR_FILTER`, `#![forbid(unsafe_code)]` `.vellum` v1 parser, `FileBlockDevice` (`create_new` atomic; native Rust `flock` pending), `run_capsule_payload()`, `allow_io=true`, `allow_msr=true` (hard-deny), and bare-metal-only IDs `1`/`8` explicitly rejected |
| `crates/eft-cli` (`eft` + `.nest` v1) | **Implemented & verified** | Linux `std` crate (`#![forbid(unsafe_code)]`, zero direct external deps, inherits `libc` transitively via `nest-host`); `pack`/`verify`/`inspect`/`run`/`cairn init,inspect,rollback`; 64 B `.nest` v1 header, anti-DoS cap (`16 842 816 B`) + `O_NONBLOCK` FIFO guard, `--force` overwrite guards, `--json`, exit codes `0/2/3/4/5`. *CRC-32 detects accidental corruption/truncation, not cryptographic authenticity.* |
| `tools/oriel-mcp` (Oriel offline + **Oriel Live** MCP) | **Implemented (MCP perimeter; hardening open)** | Offline `NKCP v1` CLI (`O_NONBLOCK \| O_NOFOLLOW`, `<= 16 MiB`) + MCP-perimeter fail-closed `FastMCP("oriel-nkcp")` server (`ORIEL_POLICY_FILE` outside repo, admission-time `sha256` grants with `allowed_cairn_volumes`/`allowed_cairn_object_ids` and admission-time revocation/expiration, `allow_msr=true` unconditionally hard-denied, `0700` `.nest` staging for hash-to-`eft`, internal ephemeral `128 B` NKCP, cooperative same-UID `flock` among Oriel clients, separated `verdict`/`halt_cause`, `retryable: false`, MCP `rollback -> policy_denied`, zero `--force`). *Open limits:* does not block direct same-UID `eft` calls; `oriel_cairn_inspect` confines by `allowed_roots` only; ancestor-path TOCTOU, path-based `eft` launch, policy mode checks, and native Rust `flock` remain open. |
| macOS `Hypervisor.framework` (`HVF`) & Windows `WHPX` | **Planned (not implemented)** | Symbiotic mode currently implements Linux `/dev/kvm` only |
| Intel VT-x (`VMX`/`EPT`) & Ring 3 fallback | **Planned (not implemented)** | CPUID detection only; no VMCS/EPT monitor yet |
| `openat` ancestor confinement, FD-pinned `eft` exec, native Rust `flock` in `FileBlockDevice`, MSR allowlist, `.nest` v2 signing | **Planned (not implemented)** | Host-side Python and Rust hardening items tracked before certifying Oriel Live |
| Bare-metal USB demo, `virtio-blk`/AHCI, IOMMU, `Husk`, `Aerie` | **Planned (not implemented)** | Scheduled for Phase 5+ |

---

## 3. Build & Test from a Cold Clone

Pick the path that matches your machine. A fresh clone of this repository does **not** ship `./limine/` binaries (`limine/` is gitignored) or `target/` artifacts.

### Path A1 — Linux `x86_64` / CI runner (full CI scope, no `/dev/kvm`, no Limine)

Requirements: Linux `x86_64`, Rust `stable` + `nightly` with target `x86_64-unknown-none`, `nasm`, GNU `binutils` (`size`), and `uv` (Python `>= 3.11`).

```sh
# 1. Host unit tests & no_std check (no /dev/kvm required; eft-cli is Linux-only)
cargo test -p nest-core --target x86_64-unknown-linux-gnu
cargo test -p cairn-store --target x86_64-unknown-linux-gnu
cargo +nightly check -p cairn-store --target x86_64-unknown-none
cargo test -p eft-cli --target x86_64-unknown-linux-gnu -- --skip integration_eft_

# 2. Oriel MCP decoder, Oriel Live negative suite & hermetic golden fixture (.b64)
(cd tools/oriel-mcp && uv sync --frozen --python 3.13 && uv run pytest -v)

# 3. Build Kaishakunin ELF and check the 32 KiB .text + .rodata budget
cargo +nightly build --release -p nest-boot
size -A target/x86_64-unknown-none/release/nest-boot
```

### Path A2 — Non-Linux host subset (`nest-core`, `cairn-store`, `oriel-mcp` — `not yet tested` on non-Linux hosts)

`crates/nest-host` and `crates/eft-cli` are **Linux-only** (`x86_64-unknown-linux-gnu`). On non-Linux hosts (e.g. macOS), only the platform-independent subset is expected to run using your native host target (this path is **`not yet tested`** on physical macOS/Windows hardware):

```sh
HOST_TARGET="$(rustc -vV | awk '/host:/ {print $2}')"
cargo test -p nest-core --target "$HOST_TARGET"
cargo test -p cairn-store --target "$HOST_TARGET"
(cd tools/oriel-mcp && uv sync --frozen --python 3.13 && uv run pytest -v)
```

### Path B — Linux `x86_64` host with `/dev/kvm` (Symbiotic Mode + Oriel Live)

Requirements: Path A1 + read/write access to `/dev/kvm` (user in `kvm` group).

```sh
# Full symbiotic + KVM integration tests
cargo test -p nest-host --target x86_64-unknown-linux-gnu
cargo test -p eft-cli --target x86_64-unknown-linux-gnu
cargo build --release -p eft-cli --target x86_64-unknown-linux-gnu

# Execute all 7 .vellum capsules on /dev/kvm, persist & cold-remount Cairn, emit 608 B NKCP v1
cargo run --release -p nest-host --target x86_64-unknown-linux-gnu

# Decode the host capture with Oriel & run Oriel Live integration tests (including live /dev/kvm)
(cd tools/oriel-mcp && uv run python -m nest_mcp_bridge.cli ../../target/oriel-host.bin && uv run pytest -v)
```

Expected result: `[NEST-HOST] PHASE 3B OK — SYMBIOTIC MODE VERIFIED`, `target/oriel-host.bin` (`608 B`, 8 frames), `target/cairn-host.img` remounted `Clean`, and Oriel Live suite passing (including live `eft` + `/dev/kvm` + Cairn + `policy_denied` rollback test).

### Path C — Linux `x86_64` host with nested AMD-V (`kvm_amd nested=1`) + Limine v8 (Sovereign Mode in QEMU)

Requirements: Path B + `qemu-system-x86_64`, `xorriso`, `gcc`/`make` (for compiling `./limine/limine`), and `/sys/module/kvm_amd/parameters/nested == 1`.

**Step 1 — Fetch and verify Limine `v8.7.0-binary` (fail-closed SHA-256):**
`make iso` runs `./scripts/fetch-limine.sh --verify-only` automatically and aborts fail-closed if `./limine/` is missing, tampered, or if the host binary `./limine/limine` does not match a fresh build from the verified `limine.c`. On a cold clone, run:

```sh
./scripts/fetch-limine.sh
```

[`scripts/fetch-limine.sh`](scripts/fetch-limine.sh) restricts `LIMINE_DIR` to `./limine` inside the repository (or an explicit temporary path under `${TMPDIR:-/tmp}/ermine-limine-*`, rejecting `..`, symlinks, files, `$HOME`, and repo root/subdirectories), clones `limine-bootloader/limine` (`v8.7.0-binary`) into a temporary staging directory, verifies the exact commit SHA (`aad3edd370955449717a334f0289dee10e2c5f01`) and the SHA-256 of all 7 upstream files (`limine-bios.sys`, `limine-bios-cd.bin`, `limine-uefi-cd.bin`, `BOOTX64.EFI`, `limine.c`, `limine-bios-hdd.h`, `Makefile`) **fail-closed before compiling** `./limine/limine` (`CFLAGS="-O2 -pipe"`), records `.ermine-limine-host.sha256` and `.ermine-limine-managed`, and installs into `./limine/` only if every check passes. To re-verify an existing `./limine/` (upstream SHA-256 + `.ermine-limine-host.sha256` + byte-for-byte comparison against a fresh staging build of `limine.c`): `./scripts/fetch-limine.sh --verify-only`.

**Step 2 — Build ISO, enforce budget, boot in QEMU/KVM, and decode `COM2`:**

```sh
make iso && make size-check
timeout 15s make run
(cd tools/oriel-mcp && uv run python -m nest_mcp_bridge.cli ../../target/oriel-com2.bin)
```

Expected result: `PHASE 2C OK — KAISHAKUNIN HARDENED (8/8 ARENAS)`, 9 `NKCP v1` frames (`688 B`) in `target/oriel-com2.bin`, `.text + .rodata = 16 607 B` (`.data + .bss = 98 308 B`).

---

## 4. Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Bare-metal boot (Limine v8, COM1, CPUID) | ✅ Implemented & verified |
| 1 | Kaishakunin: AMD-V SVM + NPT, 3 arenas | ✅ Implemented & verified |
| 2A | IDT + LAPIC watchdog (infinite-loop rescue) | ✅ Implemented & verified |
| 2B | NKCP v1 binary protocol + Oriel MCP bridge | ✅ Implemented & verified |
| 2C | Hostile confinement (IOPM/MSRPM, GDT/TSS/IST, PIT calibration) | ✅ Implemented & verified |
| 3A | Cairn orthogonal store (shadow paging, A/B superblocks) | ✅ Implemented & verified |
| 3B | Symbiotic Linux mode: `nest-host` + `.vellum` (`/dev/kvm`) + `FileBlockDevice` | ✅ Implemented & verified |
| 4A | `eft-cli` (`.nest` v1 capsule manager + Cairn monotonic A/B COW rollback) | ✅ Implemented & verified |
| 4B | **Oriel Live** (MCP-perimeter `ORIEL_POLICY_FILE` outside repo, admission-time `sha256` grants/revocation, `0700` `.nest` staging for hash-to-`eft`, ephemeral NKCP, cooperative Oriel `flock`, named halt causes, MCP `rollback -> policy_denied`, `allow_msr` hard-deny) | 🚧 Implemented (hardening open) |
| 5+ | `openat` confinement, FD-pinned `eft` exec, native Rust `flock`, MSR allowlist, `.nest` v2 signing, sovereign bare-metal USB demo, bare-metal block driver (`virtio-blk`/AHCI), IOMMU sealing, flagship arena | 📋 Planned |
| — | Intel VT-x/VMX backend, Ring 3 fallback, macOS `HVF`, Windows `WHPX`, `Husk`, `Aerie` | 📋 Planned |

---

## 5. Documentation & Engineering Rules

### Technical Wiki & Logs
* [02. Kaishakunin: AMD-V (SVM) Hypervisor, VMCB, NPT, APIC Watchdog & Measured ELF Surface](docs/wiki/02-kaishakunin-svm-y-npt.md)
* [03. NKCP v1 Binary Protocol & Oriel Bridge (`COM2` + MCP)](docs/wiki/03-protocolo-nkcp.md)
* [04. Cairn: Orthogonal Transactional Store (`cairn-store`)](docs/wiki/04-cairn-almacen-ortogonal.md)
* [05. Symbiotic Mode: `nest-host`, `.vellum` Manifests & `/dev/kvm`](docs/wiki/05-nest-host-y-vellum.md)
* [06. `eft-cli`, `.nest` v1 Capsules & COW Rollback](docs/wiki/06-eft-y-capsulas-nest.md)
* [07. Oriel Live MCP: Confinement, SHA-256 Grants, `flock` & Named Halt Causes](docs/wiki/07-oriel-live-mcp.md)
* [Engineering devlog](docs/devlog/)
* [Engineering rules (`GEMINI.md`)](GEMINI.md) · [Multi-agent coordination (`AGENTS.md`)](AGENTS.md)

### Steel Rules
1. **Code-size budget:** the *Kaishakunin* executable and constants (`.text + .rodata`, currently `16 607 B`) must remain below **32 KiB** (enforced via `make size-check` and CI). This bounds code/constants size, not total TCB; mutable RAM (`.data = 4 B`, `.bss = 98 304 B`) and loadable metadata (`232 B`) are measured separately in [Wiki 02](docs/wiki/02-kaishakunin-svm-y-npt.md#6-superficie-medida-del-binario-elf-códigoconstantes-vs-ram-mutable).
2. **Zero POSIX in the kernel:** `fork`, Unix paths, and UID/GID models never enter `nest-core`, `nest-boot`, or `cairn-store`.
3. **Verifiable evidence:** every claim maps to reproducible commands, audited ELF sizes, and literal logs in [`docs/devlog/`](docs/devlog/).
4. **Reversibility first:** failing must be cheap, immediate, and harmless.

---

## 6. Vision & Manifesto

### The end of the fossil inheritance
Modern operating systems carry more than fifty years of decisions made for teletypes, slow disks, and humans typing plain text. Every new layer tries to disguise the fragility of the one before it: mutable directory trees, 1970s permissions, ambiguous text pipes, and millions of lines of code standing between your software and the processor.

When an artificial intelligence tries to operate on that terrain, it has to pretend to be a human reading strings in Bash and praying that one error does not corrupt the system.

**Ermine does not patch Unix. It sheds its skin.**

### Four architectural principles

#### I. Amphibious nature: from symbiotic to sovereign
* **Symbiotic mode:** runs alongside a host OS — implemented today on Linux `/dev/kvm`, with macOS `Hypervisor.framework` (`HVF`) and Windows `WHPX` planned (not yet implemented) — executing isolated, reproducible portable `.nest` capsules.
* **Sovereign mode:** boots on bare metal (`x86_64` via **Limine v8**) with hardware virtualization support (AMD-V / SVM implemented; Intel VT-x / VMX and Ring 3 degradation planned).

#### II. The Seppuku Protocol (`Molt` + `Kaishakunin`)
The best operating system is the one that knows how to step aside. When a workload needs direct access to the silicon, **Molt** temporarily abdicates control and hands the machine over to the execution arena.

Beneath it remains a single watcher: the **Kaishakunin**, whose executable code and read-only data (`.text + .rodata`, `16 607 B`) stay below a **32 KiB** budget while mutable RAM structures (`.data + .bss = 98 308 B`) are accounted separately. Faults that intercept immediately (nested page faults, denied I/O or MSR access, hostile instructions) cut the arena on the intercept; a pure infinite loop is cut by the calibrated **50 ms** watchdog. In both cases the *Kaishakunin* extracts the forensic register report and restores the clean state.

#### III. Orthogonal, reversible state (`Cairn`)
In **NEST** there are no inherited paths (`/etc`, `/var`). **Cairn** stores state orthogonally through *shadow paging* and dual A/B superblocks, with double `flush()` barriers between index and superblock writes. Within its tested failure model — power loss or torn writes at any write step, assuming the block device honours `flush()`/`sync_all()` ordering — a transaction recovers as either the previous or the new generation, never a half-finished state; this is exercised by a 20-test power-loss/torn-write suite. Rolling back one generation (`G → G+1`, monotonic) is a structural property of the store, not an optional feature of each program. CRC-32 checksums detect accidental corruption; they are not cryptographic authenticity.

#### IV. Agent-native (`Oriel` + `NKCP` + `Vellum`)
AI is not an accessory bolted on top of a terminal; it is a first-class citizen under deterministic control.
* **Oriel** exposes a direct binary channel (**NKCP**) and an MCP-perimeter fail-closed bridge (`Oriel Live`, hardening open) to inspect telemetry, verify `.nest` capsules, and run policy-authorized arenas without parsing ambiguous text.
* **Vellum** defines, through `.vellum` manifests, explicit capabilities for each arena.

### Silicon discipline: a strict hybrid architecture
* **Pure assembly (`.S`):** reserved strictly for the processor's physical boundary (`crates/nest-boot/src/arch/` and minimal arenas in `crates/molt-arena/`): `VMRUN` trampolines, GDT/IDT tables, ISR/NMI routines, and bare-metal tests auditable instruction by instruction.
* **Rust `#![no_std]` (`nightly`, `x86_64-unknown-none`):** kernel and storage core logic (`nest-boot`, `nest-core`, `cairn-store`), `VMCB` structures, nested page tables (`NPT`), and the `NKCP` binary protocol. Host-side symbiotic tools (`nest-host`, `eft-cli`) are Linux `std` crates.
* **Clean boundary (`Husk` + `eft`):** the kernel keeps **zero POSIX contamination**.

---

## License & Contributors

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Built by a human-directed team of AI agents — see [CONTRIBUTORS.md](CONTRIBUTORS.md).
