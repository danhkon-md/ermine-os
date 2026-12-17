# AGENTS — Ermine/NEST
Arranque obligatorio: leer docs/agent-bus/STATE.md y docs/agent-bus/AUDIT_VERDICT.md antes de proponer o editar.
Roles: Anko preside y da luz verde. Gemini/agy implementa. DeepSeek V4.1 Flash audita read-only y solo escribe AUDIT_VERDICT.md. Archie verifica higiene, reproduce evidencia, revisa arch/ y unsafe, no commit/push sin luz verde.
Reglas: cero mega-diff; invariantes en CI/tests; fail-closed; sha256 grant; allow_msr rechazado sin grant; verdict separado de halt_cause; flock sobre FD .img; NO VERIFICADO literal.
