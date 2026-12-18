# STATE
Fase: Bloque 1a (docs-only de-claim post-4B) — Fase 4B NO CERTIFICADA; nota de seguridad congelada en 4/10
HEAD Dell: 8964a56 (commit local de 2A-bis: allow_msr hard-deny); HEAD público GitHub: fbd5325 (19 commits, 3/3 CI verde; padre 563800b) (reportado por Archie/Anko; NO VERIFICADO desde Dell sin origin)
Estado certificación 4B: certificado retirado formalmente por DeepSeek tras contraprueba adversarial 2.1–2.8 (nota: `docs/agent-bus/AUDIT_VERDICT.md` sigue mostrando Diff 3 PASS y no ha sido editado fuera del rol de DeepSeek)
Cerrado 17 dic: Fase 4B implementación inicial (`8974554`) + contraprueba adversarial 2.1–2.8 + micro-diff `2A-bis` (`8964a56`, `allow_msr` hard-deny, Rust 43/43, Oriel 23/1, `make size-check` 16 607 B)
Turno escritura: Gemini/agy completa Bloque 1a (de-claim en `README.md`, `Wiki 07`, `devlog 2026-12-17`, `STATE.md`, `EVIDENCE.md`, sin commit/push); espera auditoría DeepSeek, reproducción Archie y luz verde Anko
Secuencia aprobada: `2A-bis` cerrado (`8964a56`) → `1a` de-claim (en curso) → `1b + 2A` (`openat` ancestros, permisos `ORIEL_POLICY_FILE`, ejecución FD-pinned `eft`, `flock` nativo Rust + sin `O_TRUNC` previo) → `Gate 0 + 2B` → `Ruta 3`
Reglas: cero mega-diff; arch/unsafe revisión Archie obligatoria; NO VERIFICADO literal; `crates/`, `tools/`, `scripts/`, `Cargo.*`, `Makefile`, `GEMINI.md`, `docs/devlog/2026-12-14.md` y `AUDIT_VERDICT.md` intactos en `1a`
