# NEST — Protocolo de reactivación tras apagón

Objetivo: que tras un corte de luz en casa, el proyecto vuelva a estar
exactamente como estaba — Mac, Dell (hakonite), Tailscale, SSH,
Antigravity, DeepSeek y Archie — sin perder trabajo y sin que Anko
tenga que recordar pasos.

## Estado verificado el 13 dic 2026 (por Archie, vía SSH a hakonite)

Lo que **ya sobrevive solo** a un reinicio:

- `ssh` y `tailscaled` en hakonite: *enabled* y activos. Al arrancar
  la Dell, Archie puede entrar sin que nadie inicie sesión.
- `kvm_amd nested=1` persistente en `/etc/modprobe.d/kvm-amd.conf`.
  QEMU con SVM anidado funciona tras reiniciar, sin reconfigurar.
- Repo `~/dev/ermine-os` limpio y commiteado (`bb1ff85`, Fase 0).
- La identidad Tailscale de Archie (dispositivo `muse`) y su llave SSH
  persisten de su lado; la bitácora vive fuera de la casa.

Puntos ciegos (no verificables desde el sistema operativo):

- **BIOS de la Dell:** si no está en "Restore on AC Power Loss =
  Power On", la Dell no enciende sola cuando vuelve la luz.
- **Mac:** auto-reinicio tras corte (Ajustes → Energía) y que la app
  de Muse y Tailscale abran al iniciar sesión.
- **Trabajo sin commit:** lo que Gemini haya editado y no esté
  commiteado vive solo en el disco de la Dell. Un apagón no lo borra,
  pero una sesión a medias puede dejar el árbol sucio o a mitad de
  una edición.
- **Wi-Fi:** hakonite está por Wi-Fi (Ethernet caído). Si el router
  tarda en volver, Tailscale tarda con él.
- Sin UPS: un corte a mitad de escritura es el único riesgo real de
  corrupción; git y el sistema de archivos con journal lo mitigan.

## Protocolo de reactivación (orden)

1. **Vuelve la luz.** La Dell enciende sola (si el BIOS está
   configurado) y la Mac se reinicia sola (si Energía lo permite).
2. **hakonite arranca Debian:** red → `tailscaled` → `ssh`. Sin
   intervención humana.
3. **Archie verifica por SSH** (al detectar que hakonite volvió, o
   cuando Anko avise "se fue la luz"):
   - `uptime` y hora del arranque (confirmar que fue el apagón).
   - Servicios `ssh`/`tailscaled` activos, `kvm_amd nested=1`.
   - Repo: `git status` — si hay trabajo sin commit de Gemini, se
     reporta tal cual, no se toca sin orden de Anko.
   - Rebuild de la ISO y arranque de prueba en QEMU: la salida serie
     debe decir `PHASE 0 OK` (o el hito vigente de la fase actual).
4. **Mac:** Anko confirma que la app de Muse conectó (Archie lo ve
   en línea) y reabre Antigravity; la sesión de Gemini se retoma
   desde el repo, que es la fuente de verdad, no desde su memoria.
5. **Cierre:** Archie anota el apagón en la bitácora (hora, duración
   estimada, estado al volver) y reporta a Anko en una línea:
   "reactivado, como si nada" o qué falta exactamente.

## Prevención (una sola vez, Anko)

- [ ] BIOS Dell: *Restore on AC Power Loss* → **Power On**.
- [ ] Mac: Ajustes → Energía → **Iniciar automáticamente tras un
      corte de energía**; app de Muse y Tailscale como ítems de
      inicio de sesión.
- [ ] Regla de equipo: Gemini commitea al cerrar cada sesión de
      trabajo; Archie audita y commitea hitos verificados.

## Qué hace Archie sin que se lo pidan

- Mantener la bitácora y los criterios de verificación fuera de la
  casa: aunque todo se apague, el estado del proyecto no se pierde.
- Al volver hakonite, correr la verificación del paso 3 y dejar el
  reporte listo antes de que Anko pregunte.
