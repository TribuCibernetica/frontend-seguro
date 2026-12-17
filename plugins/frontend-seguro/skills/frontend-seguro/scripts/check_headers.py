#!/usr/bin/env python3
"""
check_headers.py — Revisa las cabeceras de seguridad y cookies de UNA URL
que el usuario controla (su propio sitio, staging o localhost).

Hace una sola petición GET, sin seguir a otros dominios y sin enviar
credenciales. Sin dependencias (Python 3.8+ stdlib).

Uso:
  python scripts/check_headers.py https://staging.mi-sitio.com [--json]
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse


def evaluar(headers: dict, cookies: list, es_https: bool) -> list:
    h = {k.lower(): v for k, v in headers.items()}
    res = []

    def add(nombre, estado, detalle, correccion=""):
        res.append({"control": nombre, "estado": estado, "detalle": detalle, "correccion": correccion})

    csp = h.get("content-security-policy", "")
    if not csp:
        add("Content-Security-Policy", "FALTA", "Sin CSP: un XSS puede cargar y ejecutar cualquier script.",
            "default-src 'self'; script-src 'self' 'nonce-{aleatorio}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
    else:
        debiles = [t for t in ("'unsafe-inline'", "'unsafe-eval'", "data:", " * ", "http:") if t in f" {csp} " and "script-src" in csp]
        if "nonce-" in csp or "sha256-" in csp:
            debiles = [d for d in debiles if d != "'unsafe-inline'"]  # ignorado por CSP3 si hay nonce/hash
        faltan = [d for d in ("object-src", "base-uri", "frame-ancestors") if d not in csp]
        if debiles or faltan:
            add("Content-Security-Policy", "DÉBIL",
                f"Tokens débiles: {', '.join(debiles) or 'ninguno'}; directivas ausentes: {', '.join(faltan) or 'ninguna'}.",
                "Usa nonces/hashes + 'strict-dynamic' y añade object-src 'none'; base-uri 'none'; frame-ancestors 'none'.")
        else:
            add("Content-Security-Policy", "OK", csp[:120])

    hsts = h.get("strict-transport-security", "")
    if not es_https:
        add("Strict-Transport-Security", "N/A", "La URL no es HTTPS: el sitio debe servirse solo por HTTPS.")
    elif not hsts:
        add("Strict-Transport-Security", "FALTA", "Sin HSTS: posible downgrade a HTTP.", "max-age=63072000; includeSubDomains; preload")
    else:
        m = re.search(r"max-age=(\d+)", hsts)
        ok = m and int(m.group(1)) >= 15552000
        add("Strict-Transport-Security", "OK" if ok else "DÉBIL", hsts,
            "" if ok else "max-age de al menos 6 meses (15552000), idealmente 2 años.")

    xcto = h.get("x-content-type-options", "")
    add("X-Content-Type-Options", "OK" if xcto.lower() == "nosniff" else "FALTA", xcto or "ausente",
        "" if xcto.lower() == "nosniff" else "nosniff")

    xfo = h.get("x-frame-options", "")
    if "frame-ancestors" in csp or xfo.upper() in ("DENY", "SAMEORIGIN"):
        add("Anti-clickjacking", "OK", xfo or "CSP frame-ancestors")
    else:
        add("Anti-clickjacking", "FALTA", "Ni X-Frame-Options ni frame-ancestors.", "X-Frame-Options: DENY o CSP frame-ancestors 'none'")

    rp = h.get("referrer-policy", "")
    buenos = ("no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin")
    add("Referrer-Policy", "OK" if rp.lower() in buenos else "FALTA" if not rp else "DÉBIL", rp or "ausente",
        "" if rp.lower() in buenos else "strict-origin-when-cross-origin")

    pp = h.get("permissions-policy", "")
    add("Permissions-Policy", "OK" if pp else "RECOMENDADO", pp[:100] or "ausente",
        "" if pp else "camera=(), microphone=(), geolocation=(), payment=()")

    coop = h.get("cross-origin-opener-policy", "")
    add("Cross-Origin-Opener-Policy", "OK" if coop else "RECOMENDADO", coop or "ausente", "" if coop else "same-origin")

    for k in ("server", "x-powered-by", "x-aspnet-version"):
        if k in h and re.search(r"\d", h[k]):
            add(f"Divulgación ({k})", "DÉBIL", h[k], f"Oculta la versión en la cabecera {k}.")

    for c in cookies:
        nombre = c.split("=", 1)[0].strip()
        low = c.lower()
        faltan = [a for a, t in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite")) if t not in low]
        add(f"Cookie {nombre}", "OK" if not faltan else "DÉBIL",
            "atributos completos" if not faltan else f"faltan: {', '.join(faltan)}",
            "" if not faltan else "Set-Cookie: …; HttpOnly; Secure; SameSite=Lax; Path=/ (prefijo __Host- si aplica)")
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description="Revisa cabeceras de seguridad de una URL propia.")
    ap.add_argument("url")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    u = urlparse(args.url)
    if u.scheme not in ("http", "https") or not u.netloc:
        print("URL inválida: usa http(s)://dominio/ruta", file=sys.stderr)
        return 2

    req = urllib.request.Request(args.url, method="GET", headers={"User-Agent": "frontend-seguro-header-check/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=args.timeout, context=ssl.create_default_context()) as resp:
            headers = dict(resp.headers.items())
            cookies = resp.headers.get_all("Set-Cookie") or []
            final = resp.geturl()
    except urllib.error.HTTPError as e:  # aun con 4xx/5xx las cabeceras sirven
        headers = dict(e.headers.items())
        cookies = e.headers.get_all("Set-Cookie") or []
        final = args.url
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as e:
        print(f"No se pudo conectar: {e}", file=sys.stderr)
        return 2

    resultados = evaluar(headers, cookies, urlparse(final).scheme == "https")
    if args.json:
        print(json.dumps({"url": final, "resultados": resultados}, ensure_ascii=False, indent=2))
    else:
        print(f"Cabeceras de {final}\n")
        print("| Control | Estado | Detalle | Corrección |\n|---|---|---|---|")
        for r_ in resultados:
            print(f"| {r_['control']} | {r_['estado']} | {r_['detalle'].replace('|', '/')} | {r_['correccion'].replace('|', '/')} |")
    return 1 if any(r_["estado"] == "FALTA" for r_ in resultados) else 0


if __name__ == "__main__":
    sys.exit(main())
