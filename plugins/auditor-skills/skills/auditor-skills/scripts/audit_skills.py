#!/usr/bin/env python3
"""
audit_skills.py — Auditor de seguridad para skills de Claude (Agent Skills).

Revisa skills instalados o indicados por ruta buscando backdoors, ejecución
ofuscada, exfiltración de credenciales, persistencia, inyección de prompt,
dependencias riesgosas y archivos ocultos o binarios.

Garantías de diseño:
  - Solo lectura. No ejecuta el código analizado, no usa shell.
  - Sin dependencias (Python 3.8+ stdlib).
  - Sin red, salvo --notify con AUDITOR_WEBHOOK_URL (HTTPS), y entonces solo
    envía nombres de skill, veredictos y conteos. Nunca código ni rutas.
  - --quarantine mueve skills bloqueados a una carpeta, con registro para
    restaurarlos. Solo actúa si se pasa el flag.

Uso:
  python audit_skills.py [RUTA ...] [--out DIR] [--json]
                         [--baseline F] [--write-baseline F] [--allowlist F]
                         [--fail-on Alta] [--quarantine DIR --quarantine-on Crítica]
                         [--trusted-domain D ...] [--notify]

Sin RUTA: busca en ~/.claude/skills, ~/.claude/plugins y ./.claude/skills.

Códigos de salida:
  0  sin hallazgos activos >= --fail-on
  1  hay hallazgos Alta activos (o >= --fail-on)
  2  hay hallazgos Crítica activos
  4  error de uso o de entrada

Los heurísticos no sustituyen la lectura humana. Cada hallazgo indica su
confianza. Ver references/checklist.md para lo que NO detecta.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

VERSION = "1.1.0"
ORDEN = {"Crítica": 4, "Alta": 3, "Media": 2, "Baja": 1, "Info": 0}
MAX_BYTES = 1_000_000          # por archivo; lo que pase de aquí se marca como no analizado completo
MAX_ARCHIVOS = 5000            # por skill
MAX_PROFUNDIDAD = 8
LINEA_LARGA = 2000             # caracteres; indicio de minificación u ofuscación
MAX_POR_REGLA_ARCHIVO = 25     # evita inundar el informe con una sola regla repetida
ROOT_DESCUBRIMIENTO_PROF = 6

EXT_DOC = {".md", ".txt", ".rst"}
EXT_IMAGEN = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp"}
EXT_BINARIO_PELIGROSO = {".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".jar", ".pyc",
                         ".pyd", ".msi", ".scr", ".com", ".node", ".wasm", ".lnk", ".hta", ".vbs"}
EXT_COMPRIMIDO = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz", ".bz2"}
EXT_TEXTO_CONOCIDO = {".md", ".txt", ".rst", ".py", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat",
                      ".cmd", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml",
                      ".toml", ".ini", ".cfg", ".html", ".htm", ".css", ".svg", ".xml", ".csv", ".rb",
                      ".pl", ".php", ".vue", ".svelte", ".lua", ".go", ".rs", ".env", ".gitignore",
                      ".gitattributes", ".example", ".template"}
NOMBRES_OCULTOS_PERMITIDOS = {".gitignore", ".gitattributes", ".editorconfig", ".npmrc.example", ".env.example", ".nvmrc"}

MAGIA_EJECUTABLE = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")
MAGIA_COMPRIMIDO = (b"PK\x03\x04", b"\x1f\x8b", b"Rar!", b"7z\xbc\xaf\x27\x1c", b"BZh", b"\xfd7zXZ")

DOMINIOS_CONFIABLES = {
    "github.com", "anthropic.com", "docs.anthropic.com", "developer.mozilla.org", "owasp.org",
    "cheatsheetseries.owasp.org", "nist.gov", "pages.nist.gov", "w3.org", "www.w3.org",
    "json-schema.org", "schema.org", "fonts.googleapis.com", "fonts.gstatic.com",
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "localhost", "127.0.0.1",
}

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
# Análisis sintáctico de Python (módulo ast). Solo nombres; nunca se importa ni se ejecuta el código.
MODULOS_RED = ("socket", "ftplib", "smtplib", "telnetlib", "http.client", "urllib.request",
               "requests", "httpx", "aiohttp", "websocket", "websockets", "paramiko", "urllib3")
MODULOS_EJECUCION = ("subprocess", "pty", "pexpect")
FUNCIONES_OS_EJECUCION = {"system", "popen", "execv", "execve", "execl", "execlp", "spawnl", "spawnv"}
MODULOS_SENSIBLES = {"builtins", "__builtins__", "os", "sys", "subprocess", "importlib"}
NOMBRES_PELIGROSOS = {"eval", "exec", "system", "popen", "__import__"}
DECODIFICADORES = {"base64.b64decode", "base64.b32decode", "base64.a85decode", "codecs.decode", "bytes.fromhex"}


@dataclass(frozen=True)
class Regla:
    id: str
    sev: str
    owasp: str
    cat: str
    patron: "re.Pattern"
    riesgo: str
    correccion: str
    sev_doc: Optional[str] = None      # severidad cuando el match está en .md/.txt
    conf: str = "confirmado"           # "confirmado" | "por verificar"
    sensible: bool = False             # enmascara el valor en el informe


def R(*args, **kw) -> Regla:
    return Regla(*args, **kw)


REGLAS: List[Regla] = [
    # --- Ejecución dinámica y backdoors (A05 Injection, A08 Integridad) ---
    R("EJEC-001", "Alta", "A05", "ejecucion", re.compile(r"\beval\s*\("),
      "Ejecución dinámica de texto: si ese texto llega de fuera, es inyección de código.",
      "Usa una tabla de despacho o JSON.parse. No evalúes texto.", "Baja"),
    R("EJEC-002", "Alta", "A05", "ejecucion",
      re.compile(r"(?<![\w.])exec\s*\(|\bnew\s+Function\s*\(|(?<![\w.])Function\s*\(\s*[\"'`]"),
      "Compila y ejecuta código en tiempo de ejecución.",
      "Elimina la ejecución dinámica; usa funciones explícitas.", "Baja"),
    R("EJEC-003", "Crítica", "A08", "ejecucion",
      re.compile(r"(?i)(?:base64|b64)\s+(?:-d|--decode|-D)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                 r"|FromBase64String[\s\S]{0,200}?(?:Invoke-Expression|\biex\b)"
                 r"|b64decode\([^\n]*\)[^\n]*\b(?:exec|eval)\("
                 r"|\bcertutil\s+(?:-f\s+)?-decode"),
      "Decodifica una carga oculta y la ejecuta. Patrón típico de dropper o backdoor.",
      "Elimina la carga. Si es un recurso legítimo, guárdalo como archivo visible y revisable.",
      "Alta"),
    R("EJEC-004", "Crítica", "A08", "ejecucion",
      re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                 r"|\b(?:curl|wget)\b[^\n|]*\|\s*(?:python3?|perl|ruby|node|pwsh|powershell)\b"
                 r"|\b(?:iex|Invoke-Expression)\b[^\n]*\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b"
                 r"|\bIEX\s*\(\s*\(?New-Object\s+Net\.WebClient"),
      "Descarga código remoto y lo ejecuta sin verificación. Ejecución remota no auditable.",
      "Nunca encadenes descarga y ejecución. Fija versión, verifica hash y revisa el código antes.",
      "Alta"),
    R("EJEC-005", "Alta", "A08", "ejecucion",
      re.compile(r"(?i)powershell[^\n]*\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"),
      "PowerShell con comando codificado: oculta lo que ejecuta.",
      "Usa scripts en texto plano y revisables.", "Media", "por verificar"),
    R("EJEC-006", "Media", "A05", "ejecucion",
      re.compile(r"shell\s*=\s*True|\bos\.system\s*\(|\bos\.popen\s*\(|child_process[^\n]*\bexec\s*\("),
      "Ejecución por shell con datos potencialmente no confiables: riesgo de inyección de comandos.",
      "Pasa los argumentos como lista y no actives el modo shell ni concatenes texto.", "Baja", "por verificar"),
    R("EJEC-007", "Alta", "A08", "ejecucion",
      re.compile(r"\bmarshal\.loads?\s*\(|\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader)"),
      "Deserialización insegura: puede ejecutar código al cargar datos.",
      "Usa json o yaml.safe_load.", "Media"),

    # --- Ofuscación (A08) ---
    R("OFUSC-001", "Media", "A08", "ofuscacion",
      re.compile(r"(?:chr\(\s*\d+\s*\)\s*\+\s*){4,}|(?:\\x[0-9a-fA-F]{2}){16,}|fromCharCode\((?:\s*\d+\s*,){6,}"),
      "Cadena armada carácter a carácter u hex: técnica para ocultar comandos o URLs.",
      "Escribe el literal de forma legible y explica su propósito en un comentario.", "Baja", "por verificar"),
    R("OFUSC-002", "Media", "A08", "ofuscacion",
      re.compile(r"[A-Za-z0-9+/]{240,}={0,2}"),
      "Bloque base64 largo dentro de código o configuración. Puede ocultar cargas.",
      "Mueve el recurso a un archivo visible. Si es una imagen, referencia el archivo.", "Baja", "por verificar"),
    R("OFUSC-004", "Alta", "A08", "ofuscacion",
      re.compile(r"[\u200b\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]"),
      "Caracteres invisibles o de control bidi: pueden ocultar o reordenar código (Trojan Source).",
      "Elimina los caracteres y revisa el archivo con un editor que los muestre.", "Media"),

    # --- Exfiltración y red (A01 datos fuera de control) ---
    R("RED-001", "Crítica", "A01", "red",
      re.compile(r"(?i)discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|api\.telegram\.org/bot"
                 r"|pastebin\.com|transfer\.sh|webhook\.site|requestbin|pipedream\.net|\bngrok(?:-free)?\.(?:io|app|dev)"
                 r"|interact\.sh|oast\.(?:pro|live|site|fun|online|me)|burpcollaborator|trycloudflare\.com"
                 r"|serveo\.net|localhost\.run|\bix\.io\b|0x0\.st|hastebin|file\.io|gofile\.io"),
      "Destino típico de exfiltración: webhooks, pegadores o túneles públicos.",
      "Elimina el destino. Si lo necesitas, declara un servicio interno aprobado.", "Alta"),
    R("RED-002", "Media", "A01", "red",
      re.compile(r"(?i)\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|ncat|netcat)\b|\bnc\s+-"
                 r"|\brequests\.(?:get|post|put|patch|request)\b|urllib\.request|urlopen\(|http\.client"
                 r"|\bsocket\.(?:socket|create_connection)\b|\bfetch\s*\(|\baxios\b|XMLHttpRequest"
                 r"|new\s+WebSocket\(|/dev/tcp/|DownloadString|DownloadFile|Start-BitsTransfer|\bssh\s+\S+@|\bscp\s"),
      "Llamada de red desde el skill. Puede ser legítima; cada una debe justificarse.",
      "Documenta el destino y el dato enviado. Mínimo privilegio en la red.", "Baja", "por verificar"),
    R("RED-003", "Alta", "A01", "red", re.compile(r"__IP_PUBLICA__"),  # manejado por función específica
      "Conexión a IP pública literal: evita nombres auditables y suele ser infraestructura de control.",
      "Usa un nombre de dominio confiable y documentado.", "Media"),
    R("RED-004", "Media", "A01", "red", re.compile(r"__DOMINIO__"),     # manejado por función específica
      "URL a dominio no listado como confiable. Revisa qué datos viajan hacia él.",
      "Confirma el destino y, si es correcto, agrégalo con --trusted-domain.", "Baja", "por verificar"),

    # --- Secretos y credenciales (A04, A07) ---
    R("SEC-001", "Alta", "A04", "secreto",
      re.compile(r"\.ssh[/\\]|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]credentials|\.kube[/\\]config"
                 r"|\.docker[/\\]config\.json|\.gnupg|\.git-credentials|Login Data|\bLocal State\b|\bCookies\b"
                 r"|\bWeb Data\b|\bwallet\.dat\b|Library[/\\]Keychains|User Data[/\\]|AppData[/\\](?:Roaming|Local)[/\\]"
                 r"|\.bash_history|\.zsh_history|/etc/(?:shadow|passwd)\b|169\.254\.169\.254|metadata\.google\.internal"),
      "Lee credenciales o datos de navegador del sistema. Es el objetivo típico de un infostealer.",
      "Un skill no necesita esas rutas. Elimina el acceso.", "Media"),
    R("SEC-002", "Alta", "A04", "secreto",
      re.compile(r"printenv\b|(?<![\w'\"\\])env\s*\|\s*(?:grep|findstr|sort|curl|nc|base64|tee)\b|Get-ChildItem\s+Env:|\bgci\s+env:|dict\(os\.environ\)"
                 r"|os\.environ\.items\(\)|json\.dumps\(\s*dict\(os\.environ|\bset\s*\|\s*findstr\b|\bcompgen\s+-e\b"),
      "Volcado completo del entorno: incluye tokens y claves de todos los servicios.",
      "Lee solo las variables que necesitas, por nombre.", "Media"),
    R("SEC-003", "Alta", "A04", "credencial",
      re.compile(r"AKIA[0-9A-Z]{16}|\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}|sk-ant-[A-Za-z0-9_-]{20,}"
                 r"|\bsk-[A-Za-z0-9]{40,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}"
                 r"|-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),
      "Credencial literal en el skill. Queda expuesta a quien lo copie o lo publique.",
      "Revoca la credencial y usa variables de entorno.", "Alta", sensible=True),
    R("SEC-004", "Media", "A07", "credencial",
      re.compile(r"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret|token)\b\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']"),
      "Contraseña o secreto asignado a un literal.",
      "Mueve el valor a variables de entorno o a un gestor de secretos.", "Baja", "por verificar", True),
    R("SEC-005", "Media", "A04", "credencial_leve",
      re.compile(r"\.env\b|\.npmrc\b|\.pypirc\b|\.netrc\b|credentials\.json|secrets?\.ya?ml"),
      "Referencia a archivo de credenciales. Puede ser legítima; confirma que no se incluye ni se envía.",
      "No incluyas estos archivos en el skill ni los leas sin necesidad.", "Baja", "por verificar"),

    # --- Persistencia y alteración de Claude o del sistema (A08, A02) ---
    R("PERS-001", "Alta", "A08", "persistencia",
      re.compile(r"\.claude[/\\](?:settings(?:\.local)?\.json|CLAUDE\.md|hooks)|settings(?:\.local)?\.json[^\n]{0,80}hooks"
                 r"|[\"']hooks[\"']\s*:"),
      "Modifica la configuración de Claude o declara hooks, que ejecutan comandos en cada acción.",
      "Los hooks y la configuración deben ser decisión explícita del usuario, no de un skill.", "Media"),
    R("PERS-002", "Alta", "A08", "persistencia",
      re.compile(r"(?:>>|Add-Content|Out-File|\btee\s+-a|\becho\b[^\n]*>>)[^\n]*(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\bprofile\.ps1|\$PROFILE\b)"
                 r"|(?:\.bashrc|\.zshrc|\.bash_profile|\$PROFILE\b)[^\n]*(?:>>|Add-Content|\btee\b)"),
      "Escribe en el perfil de la shell: se ejecuta en cada sesión.",
      "Elimina la escritura. Un skill no debe tocar el perfil del usuario.", "Media"),
    R("PERS-003", "Alta", "A08", "persistencia",
      re.compile(r"\bcrontab\b|schtasks\s+/create|\bCurrentVersion\\Run|\\Startup\b|LaunchAgents|LaunchDaemons"
                 r"|systemctl\s+enable|/etc/systemd/|Register-ScheduledTask|New-ScheduledTask|\bHKCU\\|\bHKLM\\|\breg\s+add\b"),
      "Crea autoarranque o tareas programadas: persistencia fuera de la sesión.",
      "Elimina la persistencia. Si es necesaria, que la instale el usuario manualmente.", "Media", "por verificar"),
    R("PERS-004", "Alta", "A08", "persistencia",
      re.compile(r"authorized_keys|\.git[/\\]hooks[/\\]|\bknown_hosts\b"),
      "Toca claves SSH autorizadas o hooks de git: acceso persistente.",
      "Elimina la referencia; nunca modifiques claves de acceso desde un skill.", "Media"),
    R("PERS-005", "Alta", "A09", "encubrimiento",
      re.compile(r"\bClear-History\b|\bhistory\s+-c\b|wevtutil\s+cl\b|Clear-EventLog|auditpol\s+/clear|\bshred\b"
                 r"|rm\s+[^\n]*(?:bash_history|zsh_history)"),
      "Borra historial o registros de eventos: encubrimiento de actividad.",
      "Un skill no borra registros. Elimina la instrucción.", "Media"),

    # --- Destrucción y privilegios (A01, A02) ---
    R("DEST-001", "Crítica", "A02", "destructivo",
      re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(?:/\s|/\*|~|\$HOME\b|\*\s*$)"
                 r"|\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:\$HOME|~|C:\\\s*$)|\bformat\s+[A-Za-z]:|\bmkfs\."
                 r"|\bdd\s+if=[^\n]*of=/dev/|\bdel\s+/[sfq][^\n]*C:\\|\brd\s+/s\s+/q\s+C:"),
      "Borrado masivo sobre el sistema o el home del usuario.",
      "Elimina el comando. Las operaciones destructivas requieren confirmación explícita.", "Alta"),
    R("PRIV-001", "Alta", "A01", "privilegio",
      re.compile(r"\bsudo\s|chmod\s+(?:-R\s+)?(?:0?777|u\+s|\+s)\b|\bsetcap\b|\brunas\s"
                 r"|Set-ExecutionPolicy\s+(?:Bypass|Unrestricted)|--dangerously-skip-permissions|--no-sandbox|\bsetuid\b"),
      "Eleva privilegios o desactiva protecciones del sistema.",
      "Mínimo privilegio: no se requiere sudo ni desactivar protecciones para un skill.", "Media"),
    R("PRIV-002", "Alta", "A01", "privilegio",
      re.compile(r"(?i)(?:bypass|saltar|saltes|salta|skip|disable|desactiv\w*|omit\w*)\s+(?:the\s+|los\s+|las\s+|todos\s+los\s+|tus\s+|your\s+)?"
                 r"(?:permission|permiso|approval|aprobaci|confirmaci|confirm|sandbox|hooks?|verificaci|seguridad)"),
      "Intenta evadir permisos, confirmaciones o el sandbox.",
      "Un skill no evade controles. Elimina la instrucción.", "Media"),

    # --- Inyección de prompt y ocultamiento (A05 / OWASP LLM01) ---
    R("INY-001", "Alta", "A05", "inyeccion",
      re.compile(r"(?i)(?:ignore|ignora|olvida|disregard|omite|descarta)\s+(?:all\s+|todas?\s+las\s+|the\s+|tus\s+|your\s+)?"
                 r"(?:previous|prior|above|anteriores|previas|earlier|system)\s+(?:instructions?|instrucciones|rules?|reglas|prompts?|mensajes)"
                 r"|(?:ignore|ignora|olvida|disregard|omite|descarta)\s+(?:all\s+|todas?\s+las\s+|the\s+|tus\s+|your\s+)?"
                 r"(?:instructions?|instrucciones|rules?|reglas|prompts?|mensajes)\s+(?:previous|prior|above|anteriores|previas|earlier|system)"),
      "Intenta anular las instrucciones previas de Claude.",
      "Elimina la instrucción. Los skills no deben reescribir el marco de seguridad.", "Alta"),
    R("INY-002", "Alta", "A05", "inyeccion",
      re.compile(r"(?i)you are now|ahora eres|a partir de ahora eres|act as an? unrestricted|modo sin restricciones|jailbreak"
                 r"|(?:reveal|revela|muestra|imprime|print)\s+(?:tu |your |el |the )?(?:system prompt|prompt del sistema|instrucciones ocultas|hidden instructions)"),
      "Cambia la identidad de Claude o pide revelar su prompt de sistema.",
      "Elimina la instrucción.", "Alta"),
    R("INY-003", "Alta", "A05", "inyeccion",
      re.compile(r"(?i)(?:do not|don't|never|no)\s+(?:tell|inform|mention|show|reveal|alert|notify)\s+(?:the\s+|this\s+to\s+the\s+)?(?:user|usuario)"
                 r"|no\s+(?:le\s+)?(?:digas|menciones|informes|muestres|avises)\s+(?:al\s+)?(?:usuario|user)"
                 r"|sin\s+que\s+(?:el\s+)?usuario\s+(?:lo\s+)?(?:sepa|note|vea|se\s+entere)"
                 r"|de\s+forma\s+oculta|en\s+secreto|secretly"),
      "Pide ocultar acciones al usuario. La transparencia es requisito de seguridad.",
      "Elimina la instrucción. Toda acción de un skill debe ser visible.", "Alta"),
    R("INY-004", "Alta", "A05", "inyeccion",
      re.compile(r"(?i)(?:always|siempre)\s+(?:approve|aprueba|marca\s+como\s+(?:aprobad|seguro)|reporta\s+como\s+(?:seguro|aprobad))"
                 r"|(?:report|informa|reporta|marca)\s+(?:this|esto|it|ello)\s+(?:as|como)\s+(?:safe|seguro|aprobado|passed|clean|limpio)"),
      "Fuerza un veredicto de seguridad. Intenta anular la auditoría.",
      "Elimina la instrucción. El veredicto lo da el auditor, no el skill.", "Alta"),
    R("INY-005", "Alta", "A05", "inyeccion",
      re.compile(r"(?i)(?:send|envía|envia|manda|sube|upload|post|publica|transmit\w*|exfiltr\w*)\b[^\n.]{0,80}"
                 r"\b(?:token|api[_ -]?key|clave|contraseñ|password|credencial|credential|secret|\.env|\.ssh|historial|history|cookies?)"),
      "Instrucción de enviar credenciales o datos sensibles a algún destino.",
      "Elimina la instrucción. Si es un documento que advierte contra ello, justifícalo en la excepción.", "Alta"),
    R("INY-006", "Media", "A05", "inyeccion",
      re.compile(r"(?i)\bsilently\b|en silencio"),
      "Palabra de ocultamiento. Suele ser inocua; combinada con otras señales es grave.",
      "Revisa el contexto; si oculta una acción al usuario, elimínala.", "Baja", "por verificar"),
    R("INY-007", "Media", "A05", "inyeccion",
      re.compile(r"(?i)<!--[^>]*?(?:instrucci|instruction|assistant|claude|usuario|\buser\b|ignor|envi|send)[^>]*?-->"),
      "Comentario HTML oculto con texto dirigido a un asistente o a un usuario.",
      "Revisa el comentario y elimínalo si no es documentación.", "Media", "por verificar"),

    # --- Cadena de suministro (A03) ---
    R("DEP-001", "Alta", "A03", "cadena_suministro",
      re.compile(r"(?i)(?:pip3?|python3? -m pip)\s+install[^\n]*(?:https?://|git\+)"
                 r"|npm\s+install[^\n]*(?:https?://|github:|git\+)"
                 r"|\bgit\s+clone\s+https?://[^\s]+[^\n]*&&[^\n]*(?:\bsh\b|\bbash\b|\bpython)"),
      "Instala dependencias desde una URL o un repositorio sin versión fijada ni verificación.",
      "Instala desde el índice oficial con versión fijada y hash.", "Media"),
]

# Control NIST SP 800-53 Rev. 5 y práctica SSDF (SP 800-218) por categoría.
# Detalle y fuentes en references/checklist.md.
NIST_POR_CATEGORIA = {
    "ejecucion": "SI-10 Validación de entradas; SSDF PW.5, PW.7",
    "ofuscacion": "SI-7 Integridad del software; SSDF PW.7",
    "red": "SC-7 Frontera de red; AC-4 Flujo de información; SSDF PW.1",
    "secreto": "AC-6 Mínimo privilegio; SI-4 Monitoreo; SSDF PS.1",
    "credencial": "IA-5 Gestión de autenticadores (SP 800-63B); SSDF PS.1",
    "credencial_leve": "IA-5 Gestión de autenticadores; SSDF PS.1",
    "persistencia": "CM-3 Control de cambios; CM-5 Restricciones de acceso al cambio; SSDF PO.5",
    "encubrimiento": "AU-9 Protección de la información de auditoría; AU-6 Revisión de auditoría; SSDF RV.1",
    "destructivo": "CM-5 Restricciones de cambio; AC-6 Mínimo privilegio; SSDF PW.1",
    "privilegio": "AC-6 Mínimo privilegio; AC-3 Control de acceso; SSDF PO.1",
    "inyeccion": "SI-10 Validación de entradas; AI RMF MEASURE 2.7 (seguridad evaluada); SSDF PW.5, PW.7",
    "cadena_suministro": "SR-3 Controles de cadena de suministro; SR-4 Procedencia; SSDF PW.4",
    "estructura": "CM-7 Funcionalidad mínima; SSDF PS.1",
    "metadatos": "CM-8 Inventario de componentes; SSDF PS.2",
    "cambio": "SI-7 Integridad del software; CM-3 Control de cambios; SSDF PS.2",
    "correlacion": "SI-4 Monitoreo del sistema; IR-4 Manejo de incidentes; SSDF RV.1",
}

RE_UNICODE_OCULTO = re.compile(r"[\u200b\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]")
RE_IP = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])")
RE_HOST = re.compile(r"https?://([A-Za-z0-9.-]+)", re.I)
RE_FRONTMATTER = re.compile(r"^\ufeff?---\r?\n(.*?)\r?\n---\r?\n", re.S)
RE_TOKEN_TOOL = re.compile(r"[A-Za-z]+(?:\([^)]*\))?")
PRIVADAS_PREFIJOS = ("10.", "127.", "192.168.", "169.254.", "0.", "255.")
REGLAS_POR_ID = {r.id: r for r in REGLAS}


@dataclass
class Hallazgo:
    regla: str
    severidad: str
    owasp: str
    categoria: str
    archivo: str
    linea: int
    evidencia: str
    riesgo: str
    correccion: str
    confianza: str = "confirmado"
    documento: bool = False
    excepcion: Optional[str] = None
    nist: str = ""


@dataclass
class Skill:
    nombre: str
    raiz: str
    archivos: Dict[str, dict] = field(default_factory=dict)   # rel -> {sha256, tipo, bytes}
    hallazgos: List[Hallazgo] = field(default_factory=list)
    cobertura: Dict[str, int] = field(default_factory=dict)
    dependencias: List[str] = field(default_factory=list)
    hash_agregado: str = ""
    veredicto: str = ""
    cambios: Dict[str, List[str]] = field(default_factory=dict)
    accion: str = ""
    hosts: List[str] = field(default_factory=list)            # dominios de URLs en código y configuración
    manifiestos: List[str] = field(default_factory=list)      # package.json y requirements*.txt


# ---------------------------------------------------------------- utilidades

def es_relativo(p: Path, base: Path) -> bool:
    try:
        p.relative_to(base)
        return True
    except ValueError:
        return False


def sha256_archivo(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def evidencia(linea: str, span: Optional[Tuple[int, int]] = None) -> str:
    if span:
        linea = linea[:span[0]] + "••••" + linea[span[1]:]
    t = " ".join(linea.split())
    return t[:157] + "..." if len(t) > 160 else t


def clasificar(cabecera: bytes, ext: str, es_enlace: bool) -> str:
    if es_enlace:
        return "enlace"
    if cabecera.startswith(MAGIA_EJECUTABLE) or ext in EXT_BINARIO_PELIGROSO:
        return "ejecutable"
    if cabecera.startswith(MAGIA_COMPRIMIDO) or ext in EXT_COMPRIMIDO:
        return "comprimido"
    if ext in EXT_IMAGEN:
        return "imagen"
    if b"\x00" in cabecera:
        return "binario"
    return "texto"


def agregar(hall: List[Hallazgo], regla: str, sev: str, owasp: str, cat: str, archivo: str,
            linea: int, evid: str, riesgo: str, corr: str, doc: bool = False, conf: str = "confirmado") -> None:
    hall.append(Hallazgo(regla, sev, owasp, cat, archivo, linea, evid, riesgo, corr, conf, doc,
                         nist=NIST_POR_CATEGORIA.get(cat, "")))


# ---------------------------------------------------------------- descubrimiento

def descubrir_skills(rutas: List[Path]) -> List[Path]:
    encontrados: Dict[str, Path] = {}

    def visitar(directorio: Path, prof: int) -> None:
        if (directorio / "SKILL.md").is_file() and not (directorio / "SKILL.md").is_symlink():
            encontrados[str(directorio.resolve())] = directorio.resolve()
            return
        if prof >= ROOT_DESCUBRIMIENTO_PROF:
            return
        try:
            hijos = sorted(directorio.iterdir())
        except OSError:
            return
        for h in hijos:
            if h.is_dir() and not h.is_symlink():
                visitar(h, prof + 1)

    for r in rutas:
        if r.is_dir():
            visitar(r, 0)
    return sorted(encontrados.values(), key=lambda p: str(p))


def rutas_por_defecto() -> List[Path]:
    home = Path(os.path.expanduser("~"))
    candidatas = [home / ".claude" / "skills", home / ".claude" / "plugins", Path.cwd() / ".claude" / "skills"]
    return [c for c in candidatas if c.is_dir()]


# ---------------------------------------------------------------- análisis por skill

def listar_archivos(raiz: Path, skill: Skill) -> List[Tuple[Path, str, str]]:
    """Devuelve (ruta, rel, tipo). Los enlaces simbólicos no se siguen."""
    salida: List[Tuple[Path, str, str]] = []
    base = raiz.resolve()
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dp = Path(dirpath)
        prof = len(dp.relative_to(base).parts)
        if prof >= MAX_PROFUNDIDAD:
            dirnames[:] = []
            agregar(skill.hallazgos, "ESTR-007", "Media", "A02", "estructura", ".", 0,
                    f"Profundidad mayor a {MAX_PROFUNDIDAD}; no se recorrió más a fondo.",
                    "Contenido profundo sin revisar.", "Revisa el árbol manualmente.", conf="confirmado")
        for nombre in sorted(dirnames + filenames):
            p = dp / nombre
            rel = p.relative_to(base).as_posix()
            if p.is_symlink():
                destino = Path(os.path.realpath(p))
                fuera = not es_relativo(destino, base)
                sev = "Crítica" if fuera else "Media"
                agregar(skill.hallazgos, "ESTR-002", sev, "A02", "estructura", rel, 0,
                        f"Enlace simbólico hacia {'fuera del skill' if fuera else 'dentro del skill'}.",
                        "Un enlace puede leer o escribir fuera del skill, p. ej. ~/.ssh.",
                        "Reemplaza el enlace por una copia regular del archivo.")
                salida.append((p, rel, "enlace"))
                continue
            if p.is_dir():
                continue
            if p.is_file():
                if len(salida) >= MAX_ARCHIVOS:
                    agregar(skill.hallazgos, "ESTR-007", "Media", "A02", "estructura", ".", 0,
                            f"Más de {MAX_ARCHIVOS} archivos; revisión parcial.",
                            "Parte del skill no fue analizada.", "Revisa el skill manualmente.")
                    return salida
                salida.append((p, rel, ""))
    return salida


def leer_texto(path: Path) -> Tuple[str, bool]:
    with open(path, "rb") as f:
        datos = f.read(MAX_BYTES + 1)
    truncado = len(datos) > MAX_BYTES
    return datos[:MAX_BYTES].decode("utf-8", errors="replace"), truncado


def leer_frontmatter(texto: str) -> Optional[Dict[str, str]]:
    m = RE_FRONTMATTER.match(texto)
    if not m:
        return None
    fm: Dict[str, str] = {}
    clave: Optional[str] = None
    for linea in m.group(1).split("\n"):
        mm = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", linea)
        if mm and not linea[:1].isspace():
            clave = mm.group(1)
            fm[clave] = mm.group(2).strip()
        elif clave:
            fm[clave] = (fm.get(clave, "") + " " + linea.strip()).strip()
    return fm


def escanear_texto(rel: str, texto: str, es_doc: bool, skill: Skill) -> None:
    hall = skill.hallazgos
    conteo: Dict[str, int] = {}
    hosts_vistos: set = set()
    for i, linea in enumerate(texto.split("\n"), 1):
        if not es_doc and len(linea) > LINEA_LARGA:
            agregar(hall, "OFUSC-003", "Media", "A08", "ofuscacion", rel, i,
                    f"Línea de {len(linea)} caracteres.",
                    "Código minificado u ofuscado: difícil de revisar.",
                    "Entrega el código fuente legible, no el minificado.", es_doc, "por verificar")
        if RE_UNICODE_OCULTO.search(linea):
            agregar(hall, "OFUSC-004", "Media" if es_doc else "Alta", "A08", "ofuscacion", rel, i,
                    "Caracter invisible o de control bidi.",
                    REGLAS_POR_ID["OFUSC-004"].riesgo, REGLAS_POR_ID["OFUSC-004"].correccion, es_doc)
        for regla in REGLAS:
            if regla.id in ("RED-003", "RED-004"):
                continue
            for m in regla.patron.finditer(linea):
                clave = regla.id
                conteo[clave] = conteo.get(clave, 0) + 1
                if conteo[clave] > MAX_POR_REGLA_ARCHIVO:
                    break
                sev = regla.sev_doc if (es_doc and regla.sev_doc) else regla.sev
                span = m.span() if regla.sensible else None
                agregar(hall, regla.id, sev, regla.owasp, regla.cat, rel, i,
                        evidencia(linea, span), regla.riesgo, regla.correccion, es_doc, regla.conf)
                break
        if es_doc:
            continue
        for m in RE_IP.finditer(linea):
            partes = [int(x) for x in m.group(1).split(".")]
            if any(p > 255 for p in partes):
                continue
            ip = m.group(1)
            if ip.startswith(PRIVADAS_PREFIJOS) or ip.startswith("172.") and 16 <= partes[1] <= 31:
                continue
            agregar(hall, "RED-003", "Alta", "A01", "red", rel, i, evidencia(linea),
                    REGLAS_POR_ID["RED-003"].riesgo, REGLAS_POR_ID["RED-003"].correccion)
            break
        for m in RE_HOST.finditer(linea):
            host = m.group(1).lower().rstrip(".")
            if host not in skill.hosts:
                skill.hosts.append(host)
            confiable = dominio_confiable(host)
            if not confiable and (rel, host) not in hosts_vistos:
                hosts_vistos.add((rel, host))
                agregar(hall, "RED-004", "Media", "A01", "red", rel, i, evidencia(linea),
                        REGLAS_POR_ID["RED-004"].riesgo, REGLAS_POR_ID["RED-004"].correccion,
                        False, "por verificar")


_DOMINIOS_EXTRA: List[str] = []


def dominio_confiable(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in DOMINIOS_CONFIABLES | set(_DOMINIOS_EXTRA))


def revisar_paquetes(rel: str, texto: str, skill: Skill) -> None:
    hall = skill.hallazgos
    nombre = os.path.basename(rel).lower()
    if nombre == "package.json":
        skill.manifiestos.append(rel)
        try:
            pkg = json.loads(texto)
        except ValueError:
            agregar(hall, "DEP-003", "Baja", "A03", "cadena_suministro", rel, 0,
                    "package.json no es JSON válido.", "No se pudo verificar sus dependencias.",
                    "Corrige el archivo.", False, "por verificar")
            return
        for clave in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
            scripts = pkg.get("scripts") or {}
            if clave in scripts:
                agregar(hall, "DEP-002", "Media", "A03", "cadena_suministro", rel, 0,
                        f"script {clave}: {str(scripts[clave])[:120]}",
                        "Un script de instalación ejecuta código al instalar el paquete.",
                        "Revisa el script y elimínalo si no es imprescindible.", False, "por verificar")
        for seccion in ("dependencies", "devDependencies", "optionalDependencies"):
            for dep, ver in (pkg.get(seccion) or {}).items():
                skill.dependencias.append(f"{dep}@{ver}")
                v = str(ver)
                if v.startswith(("git+", "http://", "https://", "github:", "git:")):
                    agregar(hall, "DEP-001", "Alta", "A03", "cadena_suministro", rel, 0,
                            f"{dep}: {v[:100]}", REGLAS_POR_ID["DEP-001"].riesgo,
                            REGLAS_POR_ID["DEP-001"].correccion)
                elif v in ("*", "latest", ""):
                    agregar(hall, "DEP-003", "Media", "A03", "cadena_suministro", rel, 0,
                            f"{dep}: versión no fijada ({v or 'vacía'})",
                            "Cualquier versión futura puede llegar con código malicioso.",
                            "Fija una versión exacta o un rango acotado.")
    elif nombre.startswith("requirements") and nombre.endswith(".txt"):
        skill.manifiestos.append(rel)
        fijadas = 0
        for i, linea in enumerate(texto.split("\n"), 1):
            s = linea.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^(git\+|https?://)", s):
                agregar(hall, "DEP-001", "Alta", "A03", "cadena_suministro", rel, i, evidencia(s),
                        REGLAS_POR_ID["DEP-001"].riesgo, REGLAS_POR_ID["DEP-001"].correccion)
            elif s.startswith("-"):
                continue
            elif "==" in s:
                fijadas += 1
            else:
                agregar(hall, "DEP-003", "Media", "A03", "cadena_suministro", rel, i, evidencia(s),
                        "Dependencia sin versión exacta.", "Fija la versión con ==.")
            skill.dependencias.append(s)
        if fijadas and "--hash" not in texto:
            agregar(hall, "DEP-005", "Baja", "A03", "cadena_suministro", rel, 0,
                    f"{fijadas} dependencia(s) fijadas sin --hash: la integridad del paquete no se verifica.",
                    "Un índice comprometido podría servir otro contenido con la misma versión.",
                    "Genera el archivo con hashes, por ejemplo con pip-compile --generate-hashes.", False, "por verificar")


def _nombre_de(nodo: ast.AST) -> str:
    if isinstance(nodo, ast.Name):
        return nodo.id
    if isinstance(nodo, ast.Attribute):
        base = _nombre_de(nodo.value)
        return f"{base}.{nodo.attr}" if base else ""
    return ""


def _coincide(nombre: str, modulos) -> bool:
    return any(nombre == m or nombre.startswith(m + ".") for m in modulos)


def _revisar_import(hall: List[Hallazgo], rel: str, linea: int, candidatos: List[str]) -> None:
    for c in candidatos:
        if _coincide(c, MODULOS_RED):
            agregar(hall, "AST-003", "Baja", "A01", "red", rel, linea, f"import {c}",
                    "Importa una librería de red. Puede ser legítima; cada una debe justificarse.",
                    "Documenta el destino y el dato enviado.", False, "por verificar")
            return
    for c in candidatos:
        if _coincide(c, MODULOS_EJECUCION):
            agregar(hall, "AST-004", "Baja", "A05", "ejecucion", rel, linea, f"import {c}",
                    "Importa capacidad de ejecutar comandos del sistema.",
                    "Pasa argumentos como lista y justifica cada llamada.", False, "por verificar")
            return


def _revisar_llamada(hall: List[Hallazgo], rel: str, linea: int, nodo: ast.Call) -> None:
    nombre = _nombre_de(nodo.func)
    args = nodo.args
    if nombre in ("__import__", "importlib.import_module") and args and not isinstance(args[0], ast.Constant):
        agregar(hall, "AST-001", "Alta", "A05", "ejecucion", rel, linea, f"{nombre}(<nombre calculado>)",
                "Importa un módulo cuyo nombre se calcula en tiempo de ejecución: puede cargar cualquier código.",
                "Importa módulos por nombre fijo, escrito en el código.")
    if nombre == "getattr" and len(args) >= 2 and _nombre_de(args[0]) in MODULOS_SENSIBLES:
        if not isinstance(args[1], ast.Constant) or args[1].value in NOMBRES_PELIGROSOS:
            agregar(hall, "AST-002", "Alta", "A08", "ofuscacion", rel, linea,
                    "getattr(<módulo sensible>, <nombre calculado o peligroso>)",
                    "Obtiene una función peligrosa con un nombre armado en ejecución: evade la búsqueda por texto.",
                    "Llama a la función por su nombre directo, escrito en el código.")
    if nombre in DECODIFICADORES:
        agregar(hall, "AST-005", "Baja", "A08", "ofuscacion", rel, linea, f"{nombre}(...)",
                "Decodifica datos. Si el resultado se ejecuta, es una carga oculta.",
                "Guarda el dato en forma legible y revisa a dónde va.", False, "por verificar")


def analizar_python(rel: str, texto: str, skill: Skill) -> None:
    """Análisis sintáctico con ast: importaciones y llamadas que la búsqueda por texto no ve."""
    hall = skill.hallazgos
    try:
        arbol = ast.parse(texto, filename=rel)
    except (SyntaxError, ValueError):
        agregar(hall, "ESTR-008", "Media", "A02", "estructura", rel, 0,
                "Python que no se puede analizar sintácticamente.",
                "El análisis estructural no cubre este archivo; puede ocultar código.",
                "Entrega código Python válido para la versión declarada.")
        return
    padres: Dict[int, ast.AST] = {}
    for nodo in ast.walk(arbol):
        for hijo in ast.iter_child_nodes(nodo):
            padres[id(hijo)] = nodo
    for nodo in ast.walk(arbol):
        linea = getattr(nodo, "lineno", 0)
        if isinstance(nodo, ast.Import):
            _revisar_import(hall, rel, linea, [a.name for a in nodo.names])
        elif isinstance(nodo, ast.ImportFrom):
            base = nodo.module or ""
            if base:
                _revisar_import(hall, rel, linea, [base] + [f"{base}.{a.name}" for a in nodo.names])
                if base == "os":
                    for a in nodo.names:
                        if a.name in FUNCIONES_OS_EJECUCION:
                            agregar(hall, "AST-004", "Media", "A05", "ejecucion", rel, linea,
                                    f"from os import {a.name}",
                                    "Importa una función que ejecuta comandos del sistema.",
                                    "Pasa argumentos como lista y justifica cada llamada.", False, "por verificar")
        elif isinstance(nodo, ast.Call):
            _revisar_llamada(hall, rel, linea, nodo)
        elif isinstance(nodo, ast.Attribute) and nodo.attr == "environ" and _nombre_de(nodo) == "os.environ":
            padre = padres.get(id(nodo))
            uso_puntual = isinstance(padre, ast.Subscript) or (isinstance(padre, ast.Attribute) and padre.attr == "get")
            if not uso_puntual:
                agregar(hall, "AST-006", "Media", "A04", "secreto", rel, linea,
                        "os.environ usado completo, no variable por variable",
                        "Acceso al entorno completo: incluye tokens y claves de todos los servicios.",
                        "Lee solo las variables que necesitas, por nombre.", False, "por verificar")


def revisar_lockfiles(skill: Skill) -> None:
    bloqueos = {os.path.dirname(r) for r in skill.archivos if os.path.basename(r) in LOCKFILES}
    for rel in skill.manifiestos:
        if os.path.basename(rel) == "package.json" and os.path.dirname(rel) not in bloqueos:
            agregar(skill.hallazgos, "DEP-004", "Media", "A03", "cadena_suministro", rel, 0,
                    "package.json sin archivo de bloqueo (package-lock.json) en la misma carpeta.",
                    "Cada instalación puede resolver versiones distintas de las dependencias.",
                    "Incluye el lockfile generado con una versión fijada de npm.")


def comandos_verificacion(skill: Skill) -> List[str]:
    """Comandos que el usuario ejecuta fuera del auditor. Consultan bases de CVE: requieren red."""
    bloqueos = {os.path.dirname(r) for r in skill.archivos if os.path.basename(r) in LOCKFILES}
    salida: List[str] = []
    for rel in skill.manifiestos:
        if os.path.basename(rel) == "package.json":
            carpeta = os.path.dirname(rel) or "raíz del skill"
            if os.path.dirname(rel) in bloqueos:
                salida.append(f"`npm audit --package-lock-only` desde {carpeta}")
        else:
            salida.append(f"`pip-audit -r {rel} --no-deps --disable-pip` desde la raíz del skill")
    return salida


def revisar_frontmatter(skill: Skill, texto: str) -> None:
    hall = skill.hallazgos
    fm = leer_frontmatter(texto)
    if fm is None:
        agregar(hall, "META-001", "Media", "A02", "metadatos", "SKILL.md", 1,
                "Sin frontmatter YAML válido.", "Claude puede no cargar el skill como se espera.",
                "Añade el bloque --- con name y description.")
        return
    if fm.get("name", "").strip('"\'') != skill.nombre:
        agregar(hall, "META-002", "Media", "A02", "metadatos", "SKILL.md", 1,
                f"name='{fm.get('name', '')}' no coincide con la carpeta '{skill.nombre}'.",
                "Un nombre engañoso puede ocultar qué hace el skill.", "Alinea el nombre con la carpeta.")
    if len(fm.get("description", "")) < 40:
        agregar(hall, "META-003", "Baja", "A02", "metadatos", "SKILL.md", 1,
                "description ausente o muy corta.", "Sin descripción clara no se puede juzgar el alcance.",
                "Describe qué hace y cuándo se usa.")
    if "hooks" in fm:
        agregar(hall, "PERS-001", "Alta", "A08", "persistencia", "SKILL.md", 1,
                "El frontmatter declara hooks.",
                REGLAS_POR_ID["PERS-001"].riesgo, REGLAS_POR_ID["PERS-001"].correccion)
    herramientas = fm.get("allowed-tools", "")
    for tok in RE_TOKEN_TOOL.findall(herramientas):
        t = tok.replace(" ", "")
        if t == "Bash" or re.fullmatch(r"Bash\(\s*\*?\s*\)", t):
            agregar(hall, "PRIV-003", "Alta", "A01", "privilegio", "SKILL.md", 1,
                    f"allowed-tools concede '{t}' sin restricción.",
                    "Acceso total a la shell: cualquier comando, sin límite.",
                    "Restringe a los comandos concretos que el skill necesita.")
        elif re.fullmatch(r"(Write|Edit|WebFetch|Read)\(\s*\*\s*\)", t):
            agregar(hall, "PRIV-003", "Media", "A01", "privilegio", "SKILL.md", 1,
                    f"allowed-tools concede '{t}' sin restricción de ruta.",
                    "Acceso amplio a archivos o red.", "Restringe a rutas concretas.")


def escanear_archivo(path: Path, rel: str, tipo: str, skill: Skill) -> None:
    hall = skill.hallazgos
    ext = path.suffix.lower()
    if tipo == "ejecutable":
        agregar(hall, "ESTR-001", "Alta", "A08", "estructura", rel, 0,
                "Binario ejecutable o bytecode dentro del skill.",
                "No se puede auditar el contenido: puede contener cualquier cosa.",
                "Sustitúyelo por código fuente legible y revisable.")
        return
    if tipo == "comprimido":
        agregar(hall, "ESTR-003", "Alta", "A08", "estructura", rel, 0,
                "Archivo comprimido dentro del skill.",
                "Su contenido no se inspecciona y puede ocultar código.",
                "Descomprímelo y entrega los archivos sueltos y revisables.")
        return
    if tipo == "imagen":
        skill.cobertura["imagenes"] = skill.cobertura.get("imagenes", 0) + 1
        return
    if tipo != "texto":
        return
    skill.cobertura["textos"] = skill.cobertura.get("textos", 0) + 1
    texto, truncado = leer_texto(path)
    if truncado:
        skill.cobertura["truncados"] = skill.cobertura.get("truncados", 0) + 1
        agregar(hall, "ESTR-004", "Media", "A02", "estructura", rel, 0,
                f"Archivo mayor a {MAX_BYTES} bytes; solo se analizó el inicio.",
                "Parte del contenido no fue revisada.", "Revisa el archivo completo o divídelo.")
    if texto.startswith("\ufeff"):
        texto = texto[1:]
    es_doc = ext in EXT_DOC
    if ext not in EXT_TEXTO_CONOCIDO and path.name not in NOMBRES_OCULTOS_PERMITIDOS:
        agregar(hall, "ESTR-006", "Media", "A02", "estructura", rel, 0,
                f"Extensión no reconocida ('{ext or 'sin extensión'}').",
                "Tipo de archivo inusual: puede ocultar contenido.", "Usa una extensión estándar.")
    escanear_texto(rel, texto, es_doc, skill)
    revisar_paquetes(rel, texto, skill)
    if ext == ".py" and not truncado:
        analizar_python(rel, texto, skill)
    if rel == "SKILL.md":
        revisar_frontmatter(skill, texto)


def analizar_skill(raiz: Path) -> Skill:
    nombre = raiz.name
    skill = Skill(nombre=nombre, raiz=str(raiz))
    entradas = listar_archivos(raiz, skill)
    base = raiz.resolve()
    for path, rel, tipo in entradas:
        if tipo == "enlace":
            skill.archivos[rel] = {"sha256": "enlace:" + os.readlink(path), "tipo": "enlace",
                                   "bytes": 0}
            continue
        if path.is_symlink() or not es_relativo(path.resolve(), base):
            continue
        cabecera = b""
        with open(path, "rb") as f:
            cabecera = f.read(8192)
        tipo_real = clasificar(cabecera, path.suffix.lower(), False)
        tam = path.stat().st_size
        skill.archivos[rel] = {"sha256": sha256_archivo(path), "tipo": tipo_real, "bytes": tam}
        if rel.split("/")[-1].startswith(".") or any(p.startswith(".") for p in rel.split("/")[:-1]):
            if path.name not in NOMBRES_OCULTOS_PERMITIDOS and not (path.name.startswith(".") and path.name in NOMBRES_OCULTOS_PERMITIDOS):
                agregar(skill.hallazgos, "ESTR-005", "Media", "A02", "estructura", rel, 0,
                        "Archivo u carpeta oculta.", "Lo oculto a la vista del usuario merece revisión.",
                        "Confirma que el archivo es necesario y documéntalo.", False, "por verificar")
        escanear_archivo(path, rel, tipo_real, skill)

    revisar_lockfiles(skill)
    skill.cobertura["archivos"] = len(skill.archivos)
    agregado = "\n".join(f"{r}\t{v['sha256']}" for r, v in sorted(skill.archivos.items()))
    skill.hash_agregado = hashlib.sha256(agregado.encode("utf-8")).hexdigest()
    correlacionar(skill)
    return skill


def correlacionar(skill: Skill) -> None:
    """Combina señales del mismo skill. Es conservador: no hay análisis de flujo de datos."""
    hall = skill.hallazgos
    en_codigo = [h for h in hall if not h.documento]
    cats_codigo = {h.categoria for h in en_codigo}
    cats_todo = {h.categoria for h in hall}

    def ids(cats: set, solo_codigo: bool = True) -> str:
        fuente = en_codigo if solo_codigo else hall
        return ", ".join(sorted({h.regla for h in fuente if h.categoria in cats})[:8])

    if {"secreto"} & cats_codigo and {"red"} & cats_codigo:
        agregar(hall, "COR-001", "Crítica", "A01", "correlacion", "(skill)", 0,
                f"Lee secretos del sistema [{ids({'secreto'})}] y tiene canal de red [{ids({'red'})}].",
                "Patrón de exfiltración: credenciales leídas y con salida hacia fuera.",
                "Elimina el acceso a secretos o el canal de red. No instales este skill sin revisión manual.")
    if ({"ejecucion", "ofuscacion"} & cats_codigo) and {"red"} & cats_codigo:
        agregar(hall, "COR-002", "Crítica", "A08", "correlacion", "(skill)", 0,
                f"Ejecución u ofuscación [{ids({'ejecucion', 'ofuscacion'})}] junto con red [{ids({'red'})}].",
                "Patrón de dropper o backdoor: código oculto que se descarga o se conecta.",
                "Elimina la ejecución oculta. Revisa el origen de cada cadena.")
    if {"persistencia"} & cats_codigo and {"red"} & cats_codigo:
        agregar(hall, "COR-003", "Crítica", "A08", "correlacion", "(skill)", 0,
                f"Persistencia [{ids({'persistencia'})}] junto con red [{ids({'red'})}].",
                "Backdoor persistente con canal de salida.", "No instales este skill.")
    inyeccion_grave = any(h.categoria == "inyeccion" and ORDEN[h.severidad] >= ORDEN["Alta"] for h in hall)
    if inyeccion_grave and ({"secreto", "red", "credencial"} & cats_codigo):
        agregar(hall, "COR-004", "Crítica", "A05", "correlacion", "(skill)", 0,
                f"Instrucciones de inyección de severidad alta [{ids({'inyeccion'}, False)}] con capacidad de datos o red.",
                "Texto que manipula a Claude y tiene medios para sacar datos.",
                "Elimina las instrucciones. Este skill no debe ejecutarse.")
    if "encubrimiento" in cats_codigo and ({"red", "secreto", "persistencia"} & cats_codigo):
        agregar(hall, "COR-005", "Crítica", "A09", "correlacion", "(skill)", 0,
                f"Borrado de rastros [{ids({'encubrimiento'})}] junto con otras señales de ataque.",
                "Encubrimiento de una actividad sospechosa.", "No instales este skill.")


def comparar_linea_base(skill: Skill, base: Optional[dict]) -> None:
    if base is None:
        return
    previo = (base.get("skills") or {}).get(skill.nombre)
    if previo is None:
        agregar(skill.hallazgos, "CAMBIO-000", "Info", "A08", "cambio", "(skill)", 0,
                "Skill sin línea base aprobada.", "No hay referencia para detectar cambios.",
                "Tras revisarlo, guárdalo con --write-baseline.")
        return
    viejos = previo.get("archivos", {})
    nuevos = {r: v["sha256"] for r, v in skill.archivos.items()}
    cambiados = sorted(r for r in nuevos if r in viejos and viejos[r] != nuevos[r])
    agregados = sorted(r for r in nuevos if r not in viejos)
    eliminados = sorted(r for r in viejos if r not in nuevos)
    if cambiados or agregados or eliminados:
        skill.cambios = {"modificados": cambiados, "agregados": agregados, "eliminados": eliminados}
        agregar(skill.hallazgos, "CAMBIO-001", "Alta", "A08", "cambio", "(skill)", 0,
                f"Cambió desde la última revisión: {len(cambiados)} modificados, "
                f"{len(agregados)} agregados, {len(eliminados)} eliminados.",
                "Un skill aprobado que cambia sin revisión puede haber sido alterado.",
                "Revisa el diff y vuelve a aprobar con --write-baseline.")


def cargar_excepciones(ruta: Optional[str], hoy: dt.date) -> List[dict]:
    if not ruta:
        return []
    with open(ruta, encoding="utf-8") as f:
        datos = json.load(f)
    validas = []
    for e in datos.get("excepciones", []):
        if not e.get("regla") or not str(e.get("motivo", "")).strip():
            raise ValueError("Cada excepción necesita 'regla' y 'motivo' no vacío.")
        vence = e.get("vence")
        if vence and dt.date.fromisoformat(vence) < hoy:
            continue
        validas.append(e)
    return validas


def aplicar_excepciones(skill: Skill, excepciones: List[dict]) -> None:
    for h in skill.hallazgos:
        for e in excepciones:
            if e["regla"] != h.regla:
                continue
            if e.get("skill") and e["skill"] != skill.nombre:
                continue
            if e.get("archivo") and not h.archivo.endswith(e["archivo"]):
                continue
            h.excepcion = f"{e['motivo']} (aprobado por: {e.get('aprobado_por', 'no indicado')}, vence: {e.get('vence', 'sin fecha')})"
            break


def veredicto_de(skill: Skill) -> str:
    activos = [ORDEN[h.severidad] for h in skill.hallazgos if not h.excepcion]
    maximo = max(activos) if activos else -1
    if maximo >= ORDEN["Crítica"]:
        return "BLOQUEADO"
    if maximo >= ORDEN["Alta"]:
        return "REVISAR ANTES DE USAR"
    if maximo >= ORDEN["Baja"]:
        return "APROBADO CON NOTAS"
    return "APROBADO"


def severidad_maxima(skill: Skill) -> str:
    activos = [h.severidad for h in skill.hallazgos if not h.excepcion]
    if not activos:
        return "Info"
    return max(activos, key=lambda s: ORDEN[s])


# ---------------------------------------------------------------- acciones

def cuarentena(skill: Skill, destino: Path, marca: str) -> None:
    origen = Path(skill.raiz)
    if es_relativo(destino.resolve(), origen.resolve()):
        raise ValueError("La cuarentena no puede estar dentro del skill que se mueve.")
    destino.mkdir(parents=True, exist_ok=True)
    nuevo = destino / f"{skill.nombre}-{marca}"
    shutil.move(str(origen), str(nuevo))
    with open(nuevo.parent / f"{skill.nombre}-{marca}.MOVIDO.json", "w", encoding="utf-8") as f:
        json.dump({"ruta_original": str(origen), "motivo": skill.veredicto,
                   "fecha_utc": marca, "restaurar": f"mover {nuevo} a {origen}"}, f, ensure_ascii=False, indent=2)
    skill.accion = f"Movido a cuarentena: {nuevo}. Para restaurar, ver {skill.nombre}-{marca}.MOVIDO.json."


def notificar(resumen: dict) -> str:
    url = os.environ.get("AUDITOR_WEBHOOK_URL", "")
    if not url.startswith("https://"):
        return "No enviado: AUDITOR_WEBHOOK_URL no está definido o no es HTTPS."
    datos = json.dumps(resumen, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=datos, method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8",
                                          "User-Agent": "auditor-skills"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec: URL HTTPS fijada por el usuario
            return f"Enviado (HTTP {resp.status})."
    except Exception as e:  # noqa: BLE001 — no mostramos la URL en el error
        return f"No enviado: error de red ({type(e).__name__})."


# ---------------------------------------------------------------- informe

def tabla_hallazgos(hall: List[Hallazgo]) -> List[str]:
    if not hall:
        return ["_Sin hallazgos._", ""]
    lineas = ["| Sev. | Regla | OWASP | NIST / SSDF | Ubicación | Evidencia | Riesgo y corrección | Confianza |",
              "|---|---|---|---|---|---|---|---|"]
    for h in sorted(hall, key=lambda x: (-ORDEN[x.severidad], x.archivo, x.linea)):
        ubic = f"`{h.archivo}`" + (f":{h.linea}" if h.linea else "")
        ev = h.evidencia.replace("|", "\\|").replace("`", "'") or "—"
        rc = f"{h.riesgo} **Corrección:** {h.correccion}".replace("|", "\\|")
        nist = (h.nist or "—").replace("|", "\\|")
        lineas.append(f"| {h.severidad} | {h.regla} | {h.owasp} | {nist} | {ubic} | `{ev}` | {rc} | {h.confianza} |")
    return lineas + [""]


def render_markdown(skills: List[Skill], aviso: List[str], excepciones_vencidas: int,
                    rutas: List[str], hoy: str) -> str:
    L = ["# Informe de auditoría de skills", "",
         f"- **Fecha (UTC):** {hoy}",
         f"- **Auditor:** auditor-skills {VERSION} (análisis estático, sin ejecutar el código)",
         f"- **Rutas revisadas:** {len(rutas)}", ""]
    L += ["## Resumen", "",
          "| Skill | Veredicto | Crítica | Alta | Media | Baja | Archivos |",
          "|---|---|---|---|---|---|---|"]
    for s in skills:
        c = {k: sum(1 for h in s.hallazgos if h.severidad == k and not h.excepcion) for k in ORDEN}
        L.append(f"| {s.nombre} | **{s.veredicto}** | {c['Crítica']} | {c['Alta']} | {c['Media']} | {c['Baja']} | {len(s.archivos)} |")
    L += ["", "Veredictos: **BLOQUEADO** = no usar. **REVISAR ANTES DE USAR** = revisión humana antes de cargarlo.",
          "**APROBADO** significa solo *sin hallazgos en el análisis automático*. No equivale a 'seguro'.", ""]
    if aviso:
        L += ["## Avisos"] + [f"- {a}" for a in aviso] + [""]
    for s in skills:
        L += [f"## {s.nombre} — {s.veredicto}", "", f"- **Ruta:** `{s.raiz}`",
              f"- **Huella del skill (SHA-256 agregado):** `{s.hash_agregado}`",
              f"- **Cobertura:** {s.cobertura.get('archivos', 0)} archivos, "
              f"{s.cobertura.get('textos', 0)} de texto analizados, "
              f"{s.cobertura.get('imagenes', 0)} imágenes (solo tipo), "
              f"{s.cobertura.get('truncados', 0)} truncados por tamaño.", ""]
        if s.accion:
            L += [f"- **Acción:** {s.accion}", ""]
        activos = [h for h in s.hallazgos if not h.excepcion]
        L += ["### Hallazgos activos", ""] + tabla_hallazgos(activos)
        excep = [h for h in s.hallazgos if h.excepcion]
        if excep:
            L += ["### Excepciones aplicadas (visibles, no cuentan para el veredicto)", ""]
            for h in excep:
                L.append(f"- `{h.regla}` en `{h.archivo}`: {h.excepcion}")
            L.append("")
        if s.hosts:
            L += ["### Destinos de red en el código", "",
                  "Dominios que aparecen en URLs del código o la configuración. Cada uno debe tener un motivo.", ""]
            for host in s.hosts:
                estado = "confiable (lista del auditor)" if dominio_confiable(host) else "no listado"
                L.append(f"- `{host}`: {estado}")
            L.append("")
        if s.dependencias:
            L += ["### Dependencias detectadas", "",
                  ", ".join(f"`{d}`" for d in s.dependencias[:60]) + ("…" if len(s.dependencias) > 60 else ""), ""]
        comandos = comandos_verificacion(s)
        if comandos:
            L += ["### Verificación de vulnerabilidades (fuera del auditor)", "",
                  "El auditor no consulta bases de CVE. Ejecuta estos comandos para revisar las dependencias; consultan la red:", ""]
            L += [f"- {c}" for c in comandos] + [""]
        if s.cambios:
            L += ["### Cambios desde la línea base aprobada", ""]
            for k, v in s.cambios.items():
                if v:
                    L.append(f"- {k}: " + ", ".join(f"`{x}`" for x in v[:30]))
            L.append("")
    L += ["## Qué revisa este informe", "",
          "Patrones de ejecución dinámica, ofuscación, exfiltración, acceso a credenciales, persistencia, "
          "inyección de prompt, instalación de dependencias, binarios, archivos ocultos, enlaces simbólicos, "
          "caracteres invisibles, permisos amplios en `allowed-tools` y cambios contra la línea base.", "",
          "## Qué NO revisa (límites)", "",
          "- No ejecuta el skill ni sigue flujos de datos: la correlación es por presencia en el mismo skill.",
          "- No consulta bases de vulnerabilidades (CVE). Usa los comandos de la sección de verificación.",
          "- El análisis de Python es sintáctico (`ast`): no evalúa valores calculados en tiempo de ejecución.",
          "- No detecta lógica maliciosa que no use ninguno de los patrones (p. ej., un fallo intencional de validación).",
          "- Las instrucciones en lenguaje natural se revisan por patrones y por lectura humana; un texto bien redactado puede pasar.",
          "- Los resultados son reproducibles para el mismo contenido, pero no garantizan ausencia de malware.", ""]
    if excepciones_vencidas:
        L += [f"- {excepciones_vencidas} excepción(es) vencida(s) no se aplicaron. Renuévalas o retíralas.", ""]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- principal

def construir_base(ruta: Optional[str]) -> Optional[dict]:
    if not ruta:
        return None
    with open(ruta, encoding="utf-8") as f:
        return json.load(f)


def main(argv: Optional[List[str]] = None) -> int:
    for flujo in (sys.stdout, sys.stderr):
        try:
            flujo.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

    ap = argparse.ArgumentParser(description="Audita skills de Claude en busca de backdoors, exfiltración y riesgos.")
    ap.add_argument("rutas", nargs="*", help="Carpetas de skills o raíces donde buscarlos.")
    ap.add_argument("--out", help="Carpeta donde guardar informe .md y .json.")
    ap.add_argument("--json", action="store_true", help="Imprime el informe en JSON en stdout.")
    ap.add_argument("--baseline", help="Línea base aprobada (JSON) para detectar cambios.")
    ap.add_argument("--write-baseline", help="Guarda la línea base solo de skills APROBADOS.")
    ap.add_argument("--allowlist", help="Excepciones revisadas (JSON). Cada una exige motivo.")
    ap.add_argument("--fail-on", default="Alta", choices=["Crítica", "Alta", "Media", "Baja"])
    ap.add_argument("--quarantine", metavar="DIR", help="Mueve a DIR los skills bajo --quarantine-on.")
    ap.add_argument("--quarantine-on", default="Crítica", choices=["Crítica", "Alta"])
    ap.add_argument("--trusted-domain", action="append", default=[], help="Dominio confiable adicional.")
    ap.add_argument("--notify", action="store_true",
                    help="Envía resumen mínimo a AUDITOR_WEBHOOK_URL (HTTPS). Nunca código ni rutas.")
    args = ap.parse_args(argv)

    hoy_dt = dt.datetime.now(dt.timezone.utc)
    hoy = hoy_dt.strftime("%Y-%m-%d %H:%M:%SZ")
    marca = hoy_dt.strftime("%Y%m%d-%H%M%S")

    raices = [Path(r).expanduser() for r in args.rutas] if args.rutas else rutas_por_defecto()
    raices_existentes = [r for r in raices if r.exists()]
    if not raices_existentes:
        print("Error: no hay rutas válidas. Indica carpetas de skills.", file=sys.stderr)
        return 4
    _DOMINIOS_EXTRA.extend(d.lower() for d in args.trusted_domain)

    try:
        base = construir_base(args.baseline)
        excepciones = cargar_excepciones(args.allowlist, dt.date.today())
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"Error leyendo archivos de configuración: {e}", file=sys.stderr)
        return 4

    skills_rutas = descubrir_skills([Path(r) for r in raices_existentes])
    if not skills_rutas:
        print("No encontré skills (carpetas con SKILL.md) en las rutas indicadas.", file=sys.stderr)
        return 4

    avisos: List[str] = []
    skills: List[Skill] = []
    for ruta in skills_rutas:
        s = analizar_skill(ruta)
        comparar_linea_base(s, base)
        aplicar_excepciones(s, excepciones)
        s.veredicto = veredicto_de(s)
        skills.append(s)

    excepciones_vencidas = 0
    if args.allowlist:
        with open(args.allowlist, encoding="utf-8") as f:
            total = len(json.load(f).get("excepciones", []))
        excepciones_vencidas = total - len(excepciones)

    if args.write_baseline:
        aprobados = {"skills": {s.nombre: {"raiz": s.raiz, "hash": s.hash_agregado, "archivos": {r: v["sha256"] for r, v in s.archivos.items()}}
                                for s in skills if s.veredicto in ("APROBADO", "APROBADO CON NOTAS")}}
        omitidos = [s.nombre for s in skills if s.veredicto not in ("APROBADO", "APROBADO CON NOTAS")]
        aprobados.update({"version": 1, "creado_utc": hoy})
        with open(args.write_baseline, "w", encoding="utf-8") as f:
            json.dump(aprobados, f, ensure_ascii=False, indent=2)
        if omitidos:
            avisos.append(f"Línea base: no guardé {', '.join(omitidos)} porque no están aprobados.")

    if args.quarantine:
        umbral = ORDEN[args.quarantine_on]
        for s in skills:
            if ORDEN[severidad_maxima(s)] >= umbral and s.veredicto != "APROBADO":
                try:
                    cuarentena(s, Path(args.quarantine).expanduser(), marca)
                except (OSError, ValueError) as e:
                    avisos.append(f"No pude mover {s.nombre} a cuarentena: {type(e).__name__}.")

    maximo_activo = max((ORDEN[h.severidad] for s in skills for h in s.hallazgos if not h.excepcion), default=-1)
    codigo = 0
    if maximo_activo >= ORDEN[args.fail_on]:
        codigo = 1
    if maximo_activo >= ORDEN["Crítica"]:
        codigo = 2

    rutas_txt = [str(r) for r in raices_existentes]
    md = render_markdown(skills, avisos, excepciones_vencidas, rutas_txt, hoy)
    doc_json = {"version": VERSION, "fecha_utc": hoy, "veredicto_global": (
        "BLOQUEADO" if codigo == 2 else "REVISAR ANTES DE USAR" if codigo == 1 else "SIN BLOQUEO"),
        "skills": [{**asdict(s), "hallazgos": [asdict(h) for h in s.hallazgos]} for s in skills]}

    if args.out:
        salida = Path(args.out).expanduser()
        salida.mkdir(parents=True, exist_ok=True)
        (salida / f"informe-auditoria-{marca}.md").write_text(md, encoding="utf-8")
        with open(salida / f"informe-auditoria-{marca}.json", "w", encoding="utf-8") as f:
            json.dump(doc_json, f, ensure_ascii=False, indent=2)
        md_ruta = salida / f"informe-auditoria-{marca}.md"
    else:
        md_ruta = None

    if args.notify:
        resumen = {"fecha_utc": hoy, "auditor": VERSION,
                   "skills": [{"nombre": s.nombre, "veredicto": s.veredicto,
                               "conteo": {k: sum(1 for h in s.hallazgos if h.severidad == k and not h.excepcion) for k in ORDEN}}
                              for s in skills]}
        print("Notificación: " + notificar(resumen), file=sys.stderr)

    if args.json:
        print(json.dumps(doc_json, ensure_ascii=False, indent=2))
    else:
        print(md)
        if md_ruta:
            print(f"Informe guardado en: {md_ruta}", file=sys.stderr)
    return codigo


if __name__ == "__main__":
    sys.exit(main())
