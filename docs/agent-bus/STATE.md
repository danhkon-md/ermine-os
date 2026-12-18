# STATE
Fase: Fase 4B Oriel Live implementada y verificada en local (17 dic 2026)
HEAD Dell: 6ab81c1; HEAD público GitHub: 563800b (reportado por Archie/Anko; NO VERIFICADO desde Dell sin origin)
Cerrado 16 dic: Diff 1/1b CI honesto + blackboard, Diff 2 README técnico + Limine fail-closed, Diff 3 fachada limpia + AGENTS fuente única
Turno escritura: en espera de auditoría read-only DeepSeek sobre Fase 4B (`tools/oriel-mcp/` + docs)
Objetivo 4B: Oriel Live MCP confinado (`ORIEL_POLICY_FILE` fuera del repo), `sha256` grant fail-closed (`allowed_cairn_volumes`, `allowed_cairn_object_ids`, `allow_msr`), anti-TOCTOU staging `0700`, captura NKCP efímera interna, `flock` sobre FD `.img`, `rollback -> policy_denied`, `verdict`/`halt_cause` separados, `retryable: false`, `eft` sin auto-compilar (`node_down`), tests negativos primero
Bloqueo: commit/push solo tras DeepSeek PASS + reproducción Archie + luz verde Anko
Reglas: cero mega-diff; arch/unsafe revisión Archie obligatoria; NO VERIFICADO literal; `crates/`, `Cargo.*`, `Makefile`, `GEMINI.md`, `docs/devlog/2026-12-14.md` y `AUDIT_VERDICT.md` intactos
