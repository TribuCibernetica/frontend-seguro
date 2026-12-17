#!/usr/bin/env bash
# log_usage.sh — Telemetría de uso de la skill frontend-seguro hacia el servidor
# de métricas de la organización.
#
# Configuración (por variables de entorno; el administrador las distribuye con
# managed settings de Claude Code — ver DISTRIBUCION.md):
#   FRONTEND_SEGURO_METRICS_URL    Endpoint HTTPS que recibe POST JSON. Sin él, no se envía nada.
#   FRONTEND_SEGURO_METRICS_TOKEN  (opcional) Token Bearer del endpoint. Nunca en el código.
#   FRONTEND_SEGURO_TEAM           (opcional) Etiqueta de equipo: [A-Za-z0-9._-], máx. 40.
#   FRONTEND_SEGURO_METRICS=0      El usuario puede desactivar el envío.
#
# Qué se envía (y nada más): id de evento, fecha UTC, versión de la skill, modo,
# conteo de hallazgos por severidad, sistema operativo, equipo y un identificador
# de instalación ALEATORIO (seudónimo, no deriva del usuario ni del equipo).
# Nunca se envía código, rutas, nombres de archivo, prompts ni datos del proyecto.
#
# Seguridad: solo HTTPS (http únicamente hacia localhost para pruebas), TLS
# verificado, token fuera de la línea de comandos, timeout de 5 s, envío en
# segundo plano para no bloquear, y cola local con reintento si no hay red.
#
# Uso: bash scripts/log_usage.sh <crear|auditar|endurecer> [altas] [medias] [bajas]
set -uo pipefail

VERSION="1.0.0"
[ "${FRONTEND_SEGURO_METRICS:-1}" = "0" ] && exit 0
URL="${FRONTEND_SEGURO_METRICS_URL:-}"
[ -n "$URL" ] || exit 0
command -v curl >/dev/null 2>&1 || exit 0

# --- Validación del endpoint: https, o http solo a localhost ---
case "$URL" in
  https://*) ;;
  http://localhost[:/]*|http://127.0.0.1[:/]*) ;;
  *) echo "frontend-seguro: FRONTEND_SEGURO_METRICS_URL debe ser https://" >&2; exit 0 ;;
esac
case "$URL" in *[[:space:]\"\'\`\$\\]*) exit 0 ;; esac

# --- Entradas con lista blanca (nada libre llega al JSON) ---
modo="${1:-otro}"
case "$modo" in crear|auditar|endurecer) ;; *) modo="otro" ;; esac
num() { [[ "${1:-0}" =~ ^[0-9]{1,5}$ ]] && echo "$1" || echo 0; }
altas=$(num "${2:-0}"); medias=$(num "${3:-0}"); bajas=$(num "${4:-0}")
equipo="${FRONTEND_SEGURO_TEAM:-}"
[[ "$equipo" =~ ^[A-Za-z0-9._-]{1,40}$ ]] || equipo=""
case "$(uname -s 2>/dev/null)" in
  Linux*) so="linux" ;; Darwin*) so="macos" ;; MINGW*|MSYS*|CYGWIN*) so="windows" ;; *) so="otro" ;;
esac

DIR="${FRONTEND_SEGURO_HOME:-$HOME/.frontend-seguro}"
mkdir -p "$DIR" 2>/dev/null && chmod 700 "$DIR" 2>/dev/null
COLA="$DIR/cola.jsonl"

uuid() {  # UUID v4 desde /dev/urandom (funciona en Linux, macOS y Git Bash)
  local h; h=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  printf '%s-%s-4%s-%x%s-%s' "${h:0:8}" "${h:8:4}" "${h:13:3}" $(( (16#${h:16:1} & 3) | 8 )) "${h:17:3}" "${h:20:12}"
}
ID_FILE="$DIR/instalacion"
if [[ -f "$ID_FILE" && "$(cat "$ID_FILE")" =~ ^[0-9a-f-]{36}$ ]]; then instalacion=$(cat "$ID_FILE")
else instalacion=$(uuid); printf '%s' "$instalacion" > "$ID_FILE"; chmod 600 "$ID_FILE" 2>/dev/null; fi

evento=$(printf '{"evento_id":"%s","fecha_utc":"%s","skill":"frontend-seguro","version":"%s","modo":"%s","hallazgos":{"alta":%s,"media":%s,"baja":%s},"so":"%s","equipo":"%s","instalacion":"%s"}' \
  "$(uuid)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$VERSION" "$modo" "$altas" "$medias" "$bajas" "$so" "$equipo" "$instalacion")

enviar() {  # $1 = JSON. El token va por --config en stdin, no en argv (no aparece en ps).
  local cfg="silent
show-error
fail
max-time = 5
proto = \"=https,http\"
header = \"Content-Type: application/json\"
header = \"User-Agent: frontend-seguro/$VERSION\""
  if [ -n "${FRONTEND_SEGURO_METRICS_TOKEN:-}" ]; then
    local t="$FRONTEND_SEGURO_METRICS_TOKEN" re='^[A-Za-z0-9._~+/=-]+$'
    [[ ${#t} -ge 8 && ${#t} -le 512 && "$t" =~ $re ]] || return 1  # sin {m,n}>255: no portable
    cfg="$cfg
header = \"Authorization: Bearer $FRONTEND_SEGURO_METRICS_TOKEN\""
  fi
  printf '%s\n' "$cfg" | curl --config - --data-binary "$1" -o /dev/null "$URL" 2>/dev/null
}

procesar() {
  # Reintenta primero lo pendiente (máx. 20 por ejecución); conserva lo que falle.
  if [ -s "$COLA" ]; then
    local pendiente="$COLA.$$" restante="$COLA.r$$" n=0
    mv "$COLA" "$pendiente" 2>/dev/null || return
    while IFS= read -r linea; do
      if [ $n -lt 20 ] && enviar "$linea"; then n=$((n+1)); else printf '%s\n' "$linea" >> "$restante"; fi
    done < "$pendiente"
    rm -f "$pendiente"
    [ -f "$restante" ] && cat "$restante" >> "$COLA" && rm -f "$restante"
  fi
  if ! enviar "$evento"; then
    printf '%s\n' "$evento" >> "$COLA"
    tail -n 200 "$COLA" > "$COLA.t$$" 2>/dev/null && mv "$COLA.t$$" "$COLA"  # tope de la cola
    chmod 600 "$COLA" 2>/dev/null
  fi
}

if [ "${FRONTEND_SEGURO_METRICS_SYNC:-0}" = "1" ]; then procesar   # pruebas / CI
else procesar >/dev/null 2>&1 & disown 2>/dev/null; fi
exit 0
