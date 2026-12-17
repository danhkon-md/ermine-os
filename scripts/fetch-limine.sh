#!/usr/bin/env bash
# Ermine / NEST — Descarga y verificación SHA-256 fail-closed de Limine v8.7.0-binary.
#
# Uso:
#   ./scripts/fetch-limine.sh                # Descarga, verifica commit + 7 SHA-256 y compila ./limine/limine
#   ./scripts/fetch-limine.sh --verify-only  # Verifica commit + 7 SHA-256 + binario host ./limine/limine
#   ./scripts/fetch-limine.sh --force        # Reemplaza destino gestionado (con marcador) tras verificar en staging
#
# Fail-closed:
#   - Canonicaliza LIMINE_DIR y solo acepta <repo>/limine o un subdirectorio bajo <TMPDIR>/ermine-limine-*.
#   - Rechaza rutas vacías, segmentos '..', symlinks, archivos regulares, HOME, repo raíz, scripts y rutas fuera de lista blanca.
#   - Nunca ejecuta rm -rf amplio: solo elimina su propio staging temporal o un destino validado en lista blanca
#     que contenga el marcador '.ermine-limine-managed' (solo con --force).
#   - Exige commit exacto aad3edd370955449717a334f0289dee10e2c5f01 (tag v8.7.0-binary) y los 7 SHA-256 upstream
#     ANTES de compilar el binario host 'limine'.
#   - En --verify-only valida '.ermine-limine-host.sha256' y recompila 'limine' en staging desde los 3 fuentes
#     verificados por SHA-256 para comparar byte a byte el binario host contra sustitución o corrupción.

set -euo pipefail

LIMINE_REPO="https://github.com/limine-bootloader/limine.git"
LIMINE_TAG="v8.7.0-binary"
LIMINE_COMMIT="aad3edd370955449717a334f0289dee10e2c5f01"
MANAGED_MARKER=".ermine-limine-managed"
MANAGED_VALUE="ERMINE_LIMINE_MANAGED=v8.7.0-binary"
HOST_SHA_FILE=".ermine-limine-host.sha256"
HOST_CFLAGS="-O2 -pipe"

REPO_ROOT="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP_BASE="$(realpath -m -- "${TMPDIR:-/tmp}")"
LIMINE_DIR="${LIMINE_DIR:-$REPO_ROOT/limine}"

MODE="fetch"
FORCE=0
STAGING=""

for arg in "$@"; do
  case "$arg" in
    --verify-only) MODE="verify" ;;
    --force) FORCE=1 ;;
    -h|--help)
      sed -n '2,18p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "[fetch-limine] ERROR: argumento desconocido '$arg'" >&2
      exit 2
      ;;
  esac
done

cleanup() {
  if [[ -n "$STAGING" && -d "$STAGING" && ! -L "$STAGING" && "$STAGING" == "$TMP_BASE/ermine-limine-staging-"?* ]]; then
    rm -rf -- "$STAGING"
  fi
}
trap cleanup EXIT

validate_limine_dir() {
  local raw="$1"

  if [[ -z "$raw" ]]; then
    echo "[fetch-limine] ERROR: LIMINE_DIR vacío" >&2
    exit 2
  fi

  case "/$raw/" in
    *"/../"*)
      echo "[fetch-limine] ERROR: LIMINE_DIR no puede contener segmentos '..': '$raw'" >&2
      exit 2
      ;;
  esac

  if [[ -L "$raw" ]]; then
    echo "[fetch-limine] ERROR: LIMINE_DIR no puede ser un symlink: '$raw'" >&2
    exit 2
  fi

  if [[ -e "$raw" && ! -d "$raw" ]]; then
    echo "[fetch-limine] ERROR: LIMINE_DIR existe y no es un directorio: '$raw'" >&2
    exit 2
  fi

  local logical canon
  logical="$(realpath -m -s -- "$raw")"
  canon="$(realpath -m -- "$raw")"
  if [[ "$logical" != "$canon" ]]; then
    echo "[fetch-limine] ERROR: symlinks en componentes de LIMINE_DIR no están permitidos ('$raw' -> '$canon')" >&2
    exit 2
  fi

  local home_canon=""
  if [[ -n "${HOME:-}" ]]; then
    home_canon="$(realpath -m -- "$HOME")"
  fi

  if [[ "$canon" == "/" || "$canon" == "$REPO_ROOT" || "$canon" == "$TMP_BASE" || ( -n "$home_canon" && "$canon" == "$home_canon" ) ]]; then
    echo "[fetch-limine] ERROR: LIMINE_DIR prohibido: '$canon'" >&2
    exit 2
  fi

  # Lista blanca estricta: únicamente <repo>/limine o un subdirectorio bajo <TMP_BASE>/ermine-limine-*
  if [[ "$canon" != "$REPO_ROOT/limine" && "$canon" != "$TMP_BASE/ermine-limine-"?* ]]; then
    echo "[fetch-limine] ERROR: LIMINE_DIR fuera de la lista blanca permitida ('$REPO_ROOT/limine' o '$TMP_BASE/ermine-limine-*'): '$canon'" >&2
    exit 2
  fi

  CANON_DIR="$canon"
}

verify_upstream_tree() {
  local dir="$1"
  if [[ ! -d "$dir" || -L "$dir" ]]; then
    echo "[fetch-limine] FAIL: directorio inválido '$dir'" >&2
    return 1
  fi

  local got_commit
  got_commit="$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)"
  if [[ "$got_commit" != "$LIMINE_COMMIT" ]]; then
    echo "[fetch-limine] FAIL: commit de Limine inválido (obtenido='${got_commit:-desconocido}', esperado='$LIMINE_COMMIT')" >&2
    return 1
  fi

  (
    cd "$dir"
    sha256sum -c - <<'EOF'
b94bd7ae8a7faf58c7c9ba727b7becfe2f5161b2c5b60096e98853aa263f5150  limine-bios.sys
6eee0485702a0dc8a2df6f5e00bc6494a2a4a9d97f1dff2bdeed96e6e9f937d2  limine-bios-cd.bin
0ea0aa408c464014a306840acc843dc564e54f602b2077852ceb34178488bd03  limine-uefi-cd.bin
51ca2b20ed14bbc678a396cdfb0c1d941acbc155cabebc9bfafabe4cdae1be73  BOOTX64.EFI
bf95953c35a342d9c5b83a88a8c18933a662b6af5c00a3edc131daefe748dc47  limine.c
2b58563f9f274b5abc49637f3e70d798fbe4dd03ec5974fa2733a33e320ca2b0  limine-bios-hdd.h
5d76642abf62a43311e104377545b839881176b83f05f3f7043d5470c58cbd03  Makefile
EOF
  )
}

verify_host_binary() {
  local dir="$1"
  local host_bin="$dir/limine"
  local sha_file="$dir/$HOST_SHA_FILE"

  if [[ ! -f "$host_bin" || -L "$host_bin" || ! -x "$host_bin" ]]; then
    echo "[fetch-limine] FAIL: binario host '$host_bin' ausente, symlink o no ejecutable" >&2
    return 1
  fi

  if [[ ! -f "$sha_file" || -L "$sha_file" ]]; then
    echo "[fetch-limine] FAIL: falta registro de huella '$sha_file'. Ejecuta './scripts/fetch-limine.sh' para regenerarlo." >&2
    return 1
  fi

  local sha_lines
  sha_lines="$(wc -l < "$sha_file")"
  if [[ "$sha_lines" -ne 1 ]] || ! grep -Eq '^[0-9a-f]{64}  limine$' "$sha_file"; then
    echo "[fetch-limine] FAIL: formato inválido en '$sha_file'" >&2
    return 1
  fi

  (
    cd "$dir"
    sha256sum -c "$HOST_SHA_FILE"
  )

  # Defensa en profundidad: recompilar 'limine' en staging aislado desde los 3 fuentes ya verificados
  # por SHA-256 y comparar byte a byte contra '$host_bin' (detecta sustitución aunque se altere .sha256).
  STAGING="$(mktemp -d "$TMP_BASE/ermine-limine-staging-XXXXXX")"
  cp -- "$dir/limine.c" "$dir/limine-bios-hdd.h" "$dir/Makefile" "$STAGING/"
  make -s -C "$STAGING" CFLAGS="$HOST_CFLAGS" limine
  if ! cmp -s "$STAGING/limine" "$host_bin"; then
    echo "[fetch-limine] FAIL: el binario host '$host_bin' no coincide con la compilación verificada desde limine.c" >&2
    return 1
  fi
}

validate_limine_dir "$LIMINE_DIR"

if [[ "$MODE" == "verify" ]]; then
  verify_upstream_tree "$CANON_DIR"
  verify_host_binary "$CANON_DIR"
  echo "[fetch-limine] VERIFY OK: Limine $LIMINE_TAG ($LIMINE_COMMIT), 7 SHA-256 upstream y binario host 'limine' verificados."
  exit 0
fi

if [[ -e "$CANON_DIR" ]]; then
  if [[ "$FORCE" -ne 1 ]]; then
    echo "[fetch-limine] ERROR: '$CANON_DIR' ya existe. Usa --verify-only para validarlo o --force para reemplazar un destino gestionado." >&2
    exit 1
  fi
  if [[ ! -f "$CANON_DIR/$MANAGED_MARKER" || -L "$CANON_DIR/$MANAGED_MARKER" ]]; then
    echo "[fetch-limine] ERROR: '$CANON_DIR' no contiene el marcador '$MANAGED_MARKER'; se rechaza reemplazo automático." >&2
    exit 1
  fi
  if [[ "$(cat "$CANON_DIR/$MANAGED_MARKER")" != "$MANAGED_VALUE" ]]; then
    echo "[fetch-limine] ERROR: marcador '$CANON_DIR/$MANAGED_MARKER' inválido; se rechaza reemplazo automático." >&2
    exit 1
  fi
fi

STAGING="$(mktemp -d "$TMP_BASE/ermine-limine-staging-XXXXXX")"

echo "[fetch-limine] Clonando $LIMINE_REPO ($LIMINE_TAG)..."
git clone --branch "$LIMINE_TAG" --depth=1 --single-branch "$LIMINE_REPO" "$STAGING/limine"

echo "[fetch-limine] Verificando commit exacto y 7 SHA-256 (fail-closed antes de compilar)..."
verify_upstream_tree "$STAGING/limine"

echo "[fetch-limine] Compilando herramienta host 'limine' desde limine.c verificado ($HOST_CFLAGS)..."
make -C "$STAGING/limine" CFLAGS="$HOST_CFLAGS" limine

printf '%s\n' "$MANAGED_VALUE" > "$STAGING/limine/$MANAGED_MARKER"
(
  cd "$STAGING/limine"
  sha256sum limine > "$HOST_SHA_FILE"
)

if [[ -e "$CANON_DIR" ]]; then
  rm -rf -- "$CANON_DIR"
fi
mv -- "$STAGING/limine" "$CANON_DIR"

echo "[fetch-limine] OK: Limine $LIMINE_TAG ($LIMINE_COMMIT) instalado y verificado en '$CANON_DIR'."
