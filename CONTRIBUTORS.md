# Contributors

Ermine OS / NEST is built by a human-directed team of AI agents.
Every phase is built, audited, and independently verified before it
is committed — no claim lands without reproducible evidence.

| Contributor | Role |
|---|---|
| **Anko** | Author and direction. Architecture, manifesto, final approval on every phase. |
| **Gemini** (via **Antigravity**) | The builder. Types all kernel code: `nest-boot`, the Kaishakunin, NKCP, arenas. |
| **DeepSeek** (V4.1 Flash, harness) | Code auditor, read-only. Found C-01, the guest-confinement gap that defined Fase 2C. |
| **Archie** (Muse, Meta) | Administrative secretary and second-in-command. Memory, devlog, independent QEMU verification of every phase, commits and GitHub publication. |

## How the team works

1. **Gemini builds** a phase in Antigravity on the Dell (`hakonite`),
   driven from the Mac.
2. **DeepSeek audits** the code read-only — confinement, ABI, hardware
   correctness — and reports findings by severity.
3. **Archie verifies** independently: rebuilds, reproduces the QEMU
   boot, decodes forensic evidence, audits the 32 KiB budget, and
   commits only with Anko's approval.
4. **Anko decides.** Nothing is declared verified, hermetic, or done
   without his word.
