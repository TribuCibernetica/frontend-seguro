#!/usr/bin/env python3
"""
scan_frontend.py — Escáner estático de patrones inseguros en código frontend.

Solo lectura, sin dependencias (Python 3.8+ stdlib). No ejecuta el código
analizado ni hace peticiones de red.

Uso:
  python scripts/scan_frontend.py <ruta> [<ruta> ...] [--json] [--fail-on Alta|Media|Baja]

Salida: tabla Markdown (por defecto) o JSON. Código de salida 1 si hay
hallazgos con severidad >= --fail-on (útil en CI / pre-commit).

Suprimir un falso positivo: añade el comentario `fs-ignore` en la misma línea
(explica por qué en el propio comentario).

Los hallazgos marcados "por verificar" son heurísticos: confírmalos leyendo
el código antes de reportarlos como vulnerabilidad.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from typing import Iterable, List, Optional

SEVERIDAD_ORDEN = {"Alta": 3, "Media": 2, "Baja": 1, "Info": 0}

EXTENSIONES = {
    ".html", ".htm", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".vue", ".svelte", ".astro", ".php", ".erb", ".hbs", ".ejs", ".njk",
    ".env", ".json",
}
DIRS_IGNORADOS = {
    "node_modules", ".git", "dist", "build", ".next", ".nuxt", ".svelte-kit",
    "coverage", ".output", "vendor", "__pycache__", ".turbo", ".cache",
}
MAX_BYTES = 2_000_000  # no analizar archivos enormes (bundles)


@dataclass
class Hallazgo:
    regla: str
    severidad: str
    owasp: str
    archivo: str
    linea: int
    fragmento: str
    riesgo: str
    correccion: str
    confianza: str  # "confirmado" | "por verificar"


@dataclass
class Regla:
    id: str
    severidad: str
    owasp: str
    patron: re.Pattern
    riesgo: str
    correccion: str
    confianza: str = "confirmado"
    extensiones: Optional[set] = None  # None = todas
    excluir_si: Optional[re.Pattern] = None  # si la línea casa, no reportar
    excluir_contexto: Optional[re.Pattern] = None  # si casa en las 6 líneas previas, no reportar


def r(p: str, flags: int = re.IGNORECASE) -> re.Pattern:
    return re.compile(p, flags)


JS_LIKE = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro", ".html", ".htm"}
MARKUP = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".astro", ".php", ".erb", ".hbs", ".ejs", ".njk"}

REGLAS: List[Regla] = [
    # ---------- A05 Inyección / XSS ----------
    Regla("FS-XSS-001", "Alta", "A05 Inyección (XSS)",
          r(r"\.(innerHTML|outerHTML)\s*\+?=\s*(?!\s*['\"][^'\"$`]*['\"]\s*;?\s*$)"),
          "Asignar HTML construido con datos permite ejecutar scripts (XSS DOM).",
          "Usa textContent / createElement; si necesitas HTML, sanea con DOMPurify.sanitize().",
          "por verificar", JS_LIKE, r(r"DOMPurify\.sanitize|\.innerHTML\s*=\s*['\"]{2}")),
    Regla("FS-XSS-002", "Alta", "A05 Inyección (XSS)",
          r(r"\binsertAdjacentHTML\s*\("),
          "insertAdjacentHTML interpreta HTML: con datos externos es XSS.",
          "Usa insertAdjacentText o nodos DOM; sanea con DOMPurify si es HTML real.",
          "por verificar", JS_LIKE, r(r"DOMPurify\.sanitize")),
    Regla("FS-XSS-003", "Alta", "A05 Inyección (XSS)",
          r(r"\bdocument\.(write|writeln)\s*\("),
          "document.write inyecta HTML sin escapar y bloquea el renderizado.",
          "Construye el DOM con createElement/textContent.",
          "confirmado", JS_LIKE),
    Regla("FS-XSS-004", "Alta", "A05 Inyección (XSS)",
          r(r"dangerouslySetInnerHTML"),
          "Renderiza HTML sin escapar en React.",
          "Elimínalo o envuelve el valor con DOMPurify.sanitize() (versión fijada).",
          "por verificar", None, r(r"DOMPurify\.sanitize|sanitize\(")),
    Regla("FS-XSS-005", "Alta", "A05 Inyección (XSS)",
          r(r"\sv-html\s*="),
          "v-html renderiza HTML crudo en Vue.",
          "Usa interpolación {{ }} o sanea con DOMPurify en un computed.",
          "por verificar", {".vue", ".html", ".js", ".ts"}, r(r"sanitize")),
    Regla("FS-XSS-006", "Alta", "A05 Inyección (XSS)",
          r(r"\{@html\s"),
          "{@html} renderiza HTML crudo en Svelte.",
          "Usa {valor} (escapado) o sanea con DOMPurify.",
          "por verificar", {".svelte"}, r(r"sanitize")),
    Regla("FS-XSS-007", "Alta", "A05 Inyección (XSS)",
          r(r"bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)"),
          "Desactiva el saneado de Angular.",
          "Evítalo; si es imprescindible, sanea antes con DOMPurify y documenta por qué.",
          "confirmado", {".ts", ".js"}),
    Regla("FS-XSS-008", "Alta", "A05 Inyección (XSS)",
          r(r"href\s*=\s*['\"`{]?\s*['\"]?\s*javascript:"),
          "Enlace con esquema javascript: ejecuta código.",
          "Usa <button> con un manejador; valida URLs contra http(s): con new URL().",
          "confirmado", MARKUP | JS_LIKE),
    Regla("FS-XSS-009", "Media", "A05 Inyección (XSS)",
          r(r"\$\(\s*[^)]*\)\.(html|append|prepend|after|before|replaceWith)\s*\(\s*([a-zA-Z_$]|['\"][^'\"]*['\"]\s*\+|`[^`]*\$\{)"),
          "jQuery .html()/.append() con variable interpreta HTML.",
          "Usa .text() o crea nodos con $('<el>').text(valor).",
          "por verificar", JS_LIKE),
    # ---------- Ejecución dinámica de código ----------
    Regla("FS-CODE-001", "Alta", "A05 Inyección (código)",
          r(r"(?<![\w.])eval\s*\("),
          "eval ejecuta texto como código; incompatible con CSP estricta.",
          "Usa JSON.parse para datos o un mapa de funciones permitidas.",
          "confirmado", JS_LIKE),
    Regla("FS-CODE-002", "Alta", "A05 Inyección (código)",
          r(r"\bnew\s+Function\s*\("),
          "new Function equivale a eval.",
          "Reemplaza por funciones definidas estáticamente.",
          "confirmado", JS_LIKE),
    Regla("FS-CODE-003", "Media", "A05 Inyección (código)",
          r(r"\bset(Timeout|Interval)\s*\(\s*['\"`]"),
          "setTimeout/setInterval con string se evalúa como código.",
          "Pasa una función: setTimeout(() => accion(), ms).",
          "confirmado", JS_LIKE),
    # ---------- A01 / A06 navegación, redirecciones, mensajería ----------
    Regla("FS-NAV-001", "Baja", "A01 Control de acceso (tabnabbing)",
          r(r"<a\b(?=[^>]*target\s*=\s*['\"]?_blank)(?![^>]*rel\s*=\s*['\"{][^'\"}]*noopener)[^>]*>"),
          "target=_blank sin rel=noopener permite reverse tabnabbing en navegadores antiguos y filtra el Referer.",
          "Añade rel=\"noopener noreferrer\".",
          "confirmado", MARKUP),
    Regla("FS-NAV-002", "Media", "A01 Control de acceso (open redirect)",
          r(r"(window\.)?location(\.href)?\s*=\s*(?!['\"`]/)(?!(?-i:[A-Z][A-Z0-9_]*)\s*[;)])[a-zA-Z_$][\w.$\[\]'\"]*\s*;?|location\.(assign|replace)\s*\(\s*(?!['\"`])(?!(?-i:[A-Z][A-Z0-9_]*)\s*\))"),
          "Redirección con valor dinámico: posible open redirect o javascript:.",
          "Valida con new URL(v, location.origin): origen permitido y protocolo https:.",
          "por verificar", JS_LIKE, None, r(r"new URL\(.*\)[\s\S]*\.(origin|protocol)\b")),
    Regla("FS-NAV-003", "Media", "A01 Control de acceso (postMessage)",
          r(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]"),
          "postMessage con targetOrigin '*' puede filtrar datos a cualquier ventana.",
          "Indica el origen exacto: win.postMessage(data, 'https://app.ejemplo.com').",
          "confirmado", JS_LIKE),
    # ---------- A04/A07 almacenamiento y sesión ----------
    Regla("FS-STOR-001", "Alta", "A07 Fallos de autenticación",
          r(r"(localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['\"`][^'\"`]*(token|jwt|auth|session|password|passwd|secret|refresh)[^'\"`]*['\"`]"),
          "Tokens en Web Storage son legibles por cualquier XSS.",
          "Sesión en cookie HttpOnly; Secure; SameSite=Lax/Strict emitida por el backend.",
          "confirmado", JS_LIKE),
    Regla("FS-STOR-002", "Alta", "A07 Fallos de autenticación",
          r(r"(localStorage|sessionStorage)\s*\[\s*['\"`][^'\"`]*(token|jwt|auth|password|secret)[^'\"`]*['\"`]\s*\]\s*="),
          "Tokens en Web Storage son legibles por cualquier XSS.",
          "Sesión en cookie HttpOnly; Secure; SameSite emitida por el backend.",
          "confirmado", JS_LIKE),
    Regla("FS-STOR-004", "Media", "A07 Fallos de autenticación",
          r(r"(localStorage|sessionStorage)\s*\.\s*getItem\s*\(\s*['\"`][^'\"`]*(token|jwt|auth|session|password|secret|refresh)[^'\"`]*['\"`]"),
          "Se lee un token desde Web Storage: indica que la sesión vive donde un XSS puede robarla.",
          "Migra la sesión a cookie HttpOnly; Secure; SameSite y usa fetch con credentials: 'include'.",
          "confirmado", JS_LIKE),
    Regla("FS-STOR-003", "Media", "A07 Fallos de autenticación",
          r(r"document\.cookie\s*=\s*.*(token|session|auth|jwt)"),
          "Cookie de sesión creada desde JS: no puede ser HttpOnly.",
          "Emite la cookie desde el servidor con HttpOnly; Secure; SameSite.",
          "confirmado", JS_LIKE),
    # ---------- A04 secretos y criptografía ----------
    Regla("FS-SEC-001", "Alta", "A04 Fallos criptográficos (secreto expuesto)",
          r(r"AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{10,}|rk_live_[0-9a-zA-Z]{10,}|ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}|xox[abpr]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|sk-ant-[0-9A-Za-z_\-]{20,}|sk-(proj-)?[A-Za-z0-9]{32,}", 0),
          "Credencial con formato real en el código: cualquiera que abra el sitio la ve.",
          "Revócala YA, muévela al backend y lee de variables de entorno del servidor.",
          "confirmado"),
    Regla("FS-SEC-002", "Alta", "A04 Fallos criptográficos (secreto expuesto)",
          r(r"\b(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|ADMIN)[A-Z0-9_]*", 0),
          "Variable con prefijo público se incrusta en el bundle del navegador.",
          "Quita el prefijo público y úsala solo en código de servidor.",
          "confirmado"),
    Regla("FS-SEC-003", "Media", "A04 Fallos criptográficos (secreto expuesto)",
          r(r"\b(api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)\b\s*[:=]\s*['\"`][^'\"`\s]{12,}['\"`]"),
          "Posible credencial escrita en el código.",
          "Si es real: revócala y sírvela desde el backend. Si es una clave pública (p. ej. publishable key), márcala con fs-ignore.",
          "por verificar", None, r(r"placeholder|example|ejemplo|your[_-]|xxxx|<|process\.env|import\.meta\.env|pk_(live|test)_")),
    Regla("FS-NET-002", "Media", "A04 Fallos criptográficos (transporte)",
          r(r"=\s*['\"`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[\w.-]+"),
          "URL base por HTTP sin cifrar: todo lo que se envíe a ella (tokens, datos) viaja en claro.",
          "Usa https:// (o una ruta relativa del mismo origen) y activa HSTS.",
          "confirmado", {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro"}, r(r"xmlns|w3\.org|schemas\.")),
    Regla("FS-INJ-001", "Media", "A01 Control de acceso (path injection / IDOR)",
          r(r"(fetch|axios(\.\w+)?|\$http\.\w+|ky(\.\w+)?)\s*\(\s*`[^`]*\$\{\s*(params|searchParams|query|route\.params|router\.query|location)[^}]*\}"),
          "Parámetro de URL insertado sin codificar en la ruta de la API: permite ../ o cambiar de recurso (IDOR si el servidor no autoriza).",
          "Valida el formato (p. ej. /^\\d+$/) y usa encodeURIComponent(); el servidor debe autorizar cada recurso.",
          "por verificar", JS_LIKE, r(r"encodeURIComponent")),
    Regla("FS-CRYPTO-001", "Media", "A04 Fallos criptográficos",
          r(r"Math\.random\s*\(\s*\).*(token|nonce|secret|password|otp|id|key|salt)|(token|nonce|secret|password|otp|salt)\w*\s*[:=].*Math\.random"),
          "Math.random no es criptográficamente seguro.",
          "Usa crypto.getRandomValues() o crypto.randomUUID().",
          "por verificar", JS_LIKE),
    Regla("FS-NET-001", "Media", "A04 Fallos criptográficos (transporte)",
          r(r"(fetch|axios\.\w+|open|src|href|action|url|baseURL)\s*[(:=]\s*\(?\s*['\"`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])"),
          "Recurso o API por HTTP sin cifrar (contenido mixto / MITM).",
          "Usa https:// y activa HSTS en el servidor.",
          "confirmado", None, r(r"xmlns|w3\.org|schemas\.")),
    # ---------- A03 / A08 cadena de suministro ----------
    Regla("FS-SUP-001", "Media", "A08 Integridad de software (SRI)",
          r(r"<script\b(?=[^>]*\bsrc\s*=\s*['\"](https?:)?//)(?![^>]*\bintegrity\s*=)[^>]*>"),
          "Script de terceros sin SRI: si el CDN se compromete, ejecuta código en tu sitio.",
          "Fija la versión y añade integrity=\"sha384-…\" crossorigin=\"anonymous\".",
          "confirmado", MARKUP),
    Regla("FS-SUP-002", "Baja", "A08 Integridad de software (SRI)",
          r(r"<link\b(?=[^>]*rel\s*=\s*['\"]?stylesheet)(?=[^>]*href\s*=\s*['\"](https?:)?//)(?![^>]*integrity\s*=)[^>]*>"),
          "Hoja de estilos de terceros sin SRI.",
          "Añade integrity + crossorigin o autoalójala.",
          "confirmado", MARKUP, r(r"fonts\.googleapis\.com")),
    Regla("FS-SUP-003", "Media", "A03 Cadena de suministro",
          r(r"(cdn|unpkg|jsdelivr|cdnjs)[^'\"]*@(latest|\^|~|\*)|unpkg\.com/[a-z@][^@'\"]*['\"]"),
          "Dependencia de CDN sin versión fija: puede cambiar sin aviso.",
          "Fija versión exacta (paquete@1.2.3) y añade SRI.",
          "confirmado", MARKUP | JS_LIKE),
    # ---------- A02 configuración / CSP ----------
    Regla("FS-CSP-001", "Baja", "A02 Configuración insegura (CSP)",
          r(r"\son(click|load|error|submit|change|input|mouseover|focus|blur|keydown|keyup)\s*=\s*['\"]"),
          "Manejador inline: impide una CSP sin 'unsafe-inline' y es vector de XSS.",
          "Usa addEventListener desde un script externo.",
          "confirmado", {".html", ".htm", ".php", ".erb", ".hbs", ".ejs", ".njk"}),
    Regla("FS-CSP-002", "Media", "A02 Configuración insegura (CSP)",
          r(r"Content-Security-Policy[^>]*(unsafe-inline|unsafe-eval|\*\s*;|script-src[^;]*\s\*)"),
          "CSP con 'unsafe-inline', 'unsafe-eval' o comodines anula buena parte de su protección.",
          "Usa nonces/hashes y 'strict-dynamic'; ver references/headers-csp.md.",
          "confirmado"),
    # ---------- A09 logging ----------
    Regla("FS-LOG-001", "Media", "A09 Fallos de registro (datos sensibles)",
          r(r"console\.(log|info|debug|warn|error)\s*\(.*\b(password|passwd|contraseña|token|secret|cvv|cvc|card(number)?|tarjeta|curp|rfc|ssn)\b"),
          "Datos sensibles en la consola quedan en herramientas y extensiones del usuario.",
          "Elimina el log o registra solo identificadores no sensibles.",
          "por verificar", JS_LIKE),
    # ---------- A07 formularios ----------
    Regla("FS-FORM-001", "Baja", "A07 Fallos de autenticación (UX segura)",
          r(r"<input\b(?=[^>]*type\s*=\s*['\"]?password)(?![^>]*autocomplete\s*=)[^>]*>"),
          "Campo de contraseña sin autocomplete: dificulta gestores de contraseñas (NIST 800-63B lo recomienda permitir).",
          "Usa autocomplete=\"current-password\" o \"new-password\".",
          "confirmado", MARKUP),
    Regla("FS-FORM-002", "Media", "A07 Fallos de autenticación",
          r(r"<input\b(?=[^>]*type\s*=\s*['\"]?password)(?=[^>]*(onpaste\s*=\s*['\"][^'\"]*(return\s+false|preventDefault)|autocomplete\s*=\s*['\"]off))[^>]*>"),
          "Bloquear pegado o autocompletado en contraseñas va contra NIST 800-63B y empuja a contraseñas débiles.",
          "Permite pegar y usa autocomplete current-password/new-password.",
          "confirmado", MARKUP),
    Regla("FS-FORM-003", "Alta", "A04 Fallos criptográficos (transporte)",
          r(r"<form\b[^>]*action\s*=\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
          "Formulario que envía datos por HTTP sin cifrar.",
          "Usa https:// en action.",
          "confirmado", MARKUP),
    # ---------- Prototype pollution ----------
    Regla("FS-PROTO-001", "Media", "A05 Inyección (prototype pollution)",
          r(r"\[\s*['\"]__proto__['\"]\s*\]|\.__proto__\s*=|constructor\s*\]\s*\[\s*['\"]prototype"),
          "Acceso a __proto__/prototype con claves dinámicas permite prototype pollution.",
          "Usa Object.create(null) o Map, y rechaza claves __proto__/constructor/prototype.",
          "por verificar", JS_LIKE),
]


def iter_archivos(rutas: Iterable[str]) -> Iterable[str]:
    for ruta in rutas:
        if os.path.isfile(ruta):
            yield ruta
            continue
        for raiz, dirs, archivos in os.walk(ruta):
            dirs[:] = [d for d in dirs if d not in DIRS_IGNORADOS]
            for nombre in archivos:
                ext = os.path.splitext(nombre)[1].lower()
                if nombre.startswith(".env"):
                    ext = ".env"
                if ext in EXTENSIONES and not nombre.endswith((".min.js", ".map", "package-lock.json")):
                    yield os.path.join(raiz, nombre)


def extension(path: str) -> str:
    nombre = os.path.basename(path)
    return ".env" if nombre.startswith(".env") else os.path.splitext(nombre)[1].lower()


def recortar(s: str, n: int = 110) -> str:
    s = s.strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def analizar_package_json(path: str, texto: str) -> List[Hallazgo]:
    out: List[Hallazgo] = []
    try:
        data = json.loads(texto)
    except ValueError:
        return out
    if not isinstance(data, dict):
        return out
    flojas = []
    for seccion in ("dependencies", "devDependencies"):
        deps = data.get(seccion) or {}
        if isinstance(deps, dict):
            for nombre, ver in deps.items():
                if isinstance(ver, str) and (ver in ("*", "latest", "") or ver.startswith((">", "x"))):
                    flojas.append(f"{nombre}@{ver}")
    if flojas:
        out.append(Hallazgo("FS-DEP-001", "Media", "A03 Cadena de suministro", path, 1,
                            ", ".join(flojas[:6]),
                            "Dependencias sin límite de versión: cualquier release (incluida una maliciosa) entra sin revisión.",
                            "Fija rangos acotados, commitea el lockfile y usa `npm ci` + `npm audit` en CI.",
                            "confirmado"))
    lock = any(os.path.exists(os.path.join(os.path.dirname(path) or ".", f))
               for f in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"))
    if not lock and (data.get("dependencies") or data.get("devDependencies")):
        out.append(Hallazgo("FS-DEP-002", "Baja", "A03 Cadena de suministro", path, 1, "sin lockfile",
                            "Sin lockfile las instalaciones no son reproducibles.",
                            "Genera y versiona el lockfile; instala con `npm ci`.", "confirmado"))
    return out


def analizar_postmessage(path: str, lineas: List[str]) -> List[Hallazgo]:
    out = []
    for i, linea in enumerate(lineas):
        if re.search(r"addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=", linea) and "fs-ignore" not in linea:
            ventana = "\n".join(lineas[i:i + 15])
            if not re.search(r"\.origin\b", ventana) and not re.search(
                    r"\.origin\s*(!==|===|!=|==)|\.has\(\s*\w+\.origin\s*\)|\.includes\(\s*\w+\.origin\s*\)", "\n".join(lineas)):
                out.append(Hallazgo("FS-NAV-004", "Alta", "A01 Control de acceso (postMessage)", path, i + 1,
                                    recortar(linea),
                                    "Listener de 'message' sin comprobar event.origin: cualquier sitio puede enviarle órdenes.",
                                    "if (event.origin !== 'https://origen-permitido') return; y valida la forma de event.data.",
                                    "por verificar"))
    return out


def analizar_html_csp(path: str, texto: str) -> List[Hallazgo]:
    if extension(path) not in (".html", ".htm"):
        return []
    if re.search(r"<script\b", texto, re.I) and not re.search(r"Content-Security-Policy", texto, re.I):
        return [Hallazgo("FS-CSP-003", "Info", "A02 Configuración insegura (CSP)", path, 1, "<head> sin CSP",
                         "No se ve CSP en el HTML (puede venir como cabecera del servidor).",
                         "Confirma la cabecera Content-Security-Policy en el servidor; si no existe, añádela (references/headers-csp.md).",
                         "por verificar")]
    return []


def analizar_archivo(path: str) -> List[Hallazgo]:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return []
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            texto = f.read()
    except OSError:
        return []
    ext = extension(path)
    if os.path.basename(path) == "package.json":
        return analizar_package_json(path, texto)
    if ext == ".json":
        return []  # solo package.json entre los JSON
    lineas = texto.splitlines()
    hallazgos: List[Hallazgo] = []
    for n, linea in enumerate(lineas, start=1):
        if "fs-ignore" in linea or len(linea) > 2000:  # líneas minificadas
            continue
        for regla in REGLAS:
            if regla.extensiones is not None and ext not in regla.extensiones:
                continue
            if ext == ".env" and not regla.id.startswith("FS-SEC"):
                continue
            if regla.patron.search(linea):
                if regla.excluir_si is not None and regla.excluir_si.search(linea):
                    continue
                if regla.excluir_contexto is not None and regla.excluir_contexto.search(
                        "\n".join(lineas[max(0, n - 7):n])):
                    continue
                sev, riesgo = regla.severidad, regla.riesgo
                if regla.id.startswith("FS-XSS") and "DOMPurify.sanitize" in texto:
                    sev, riesgo = "Media", riesgo + " El archivo usa DOMPurify: confirma que este valor sale de sanitize()."
                hallazgos.append(Hallazgo(regla.id, sev, regla.owasp, path, n,
                                          recortar(linea), riesgo, regla.correccion, regla.confianza))
    if ext in JS_LIKE:
        hallazgos += analizar_postmessage(path, lineas)
    hallazgos += analizar_html_csp(path, texto)
    return hallazgos


def a_markdown(hallazgos: List[Hallazgo], n_archivos: int) -> str:
    if not hallazgos:
        return (f"Escaneados {n_archivos} archivos: sin patrones inseguros detectados.\n"
                "Esto no prueba que el código sea seguro: revisa también lógica, backend y cabeceras.")
    conteo = {s: sum(1 for h in hallazgos if h.severidad == s) for s in SEVERIDAD_ORDEN}
    filas = ["| # | Severidad | Regla | OWASP 2025 | Ubicación | Fragmento | Confianza |",
             "|---|---|---|---|---|---|---|"]
    for i, h in enumerate(hallazgos, 1):
        frag = h.fragmento.replace("|", "\\|").replace("`", "'")
        filas.append(f"| {i} | {h.severidad} | {h.regla} | {h.owasp} | {h.archivo}:{h.linea} | `{frag}` | {h.confianza} |")
    resumen = ", ".join(f"{v} {k}" for k, v in conteo.items() if v)
    detalle = ["", "### Riesgo y corrección por regla"]
    vistos = set()
    for h in hallazgos:
        if h.regla not in vistos:
            vistos.add(h.regla)
            detalle.append(f"- **{h.regla}** — {h.riesgo} → {h.correccion}")
    return f"Escaneados {n_archivos} archivos — {len(hallazgos)} hallazgos ({resumen}).\n\n" + "\n".join(filas + detalle)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Escáner estático de seguridad frontend (OWASP Top 10:2025).")
    ap.add_argument("rutas", nargs="+", help="Archivos o carpetas a analizar")
    ap.add_argument("--json", action="store_true", help="Salida JSON")
    ap.add_argument("--fail-on", choices=["Alta", "Media", "Baja"], default=None,
                    help="Sale con código 1 si hay hallazgos de esa severidad o mayor")
    args = ap.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8")  # consolas Windows
    except (AttributeError, ValueError):
        pass

    archivos = sorted({a.replace(os.sep, "/") for a in iter_archivos(args.rutas)})
    hallazgos: List[Hallazgo] = []
    for a in archivos:
        hallazgos.extend(analizar_archivo(a))
    hallazgos.sort(key=lambda h: (-SEVERIDAD_ORDEN[h.severidad], h.confianza != "confirmado", h.archivo, h.linea))

    if args.json:
        print(json.dumps({"archivos": len(archivos), "hallazgos": [asdict(h) for h in hallazgos]},
                         ensure_ascii=False, indent=2))
    else:
        print(a_markdown(hallazgos, len(archivos)))

    if args.fail_on:
        umbral = SEVERIDAD_ORDEN[args.fail_on]
        if any(SEVERIDAD_ORDEN[h.severidad] >= umbral for h in hallazgos):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
