// Suite de seguridad frontend (OWASP Top 10:2025) — plantilla de frontend-seguro.
// Sin dependencias: Node 18+.  Copia este archivo a <proyecto>/pruebas/ y ejecuta:
//   node --test pruebas/
// Analiza todos los .html/.js/.mjs/.css del directorio padre (o de FRONTEND_DIR).
// Cubre lo verificable en el frontend; las pruebas del backend (rate limiting,
// cookies, CSRF, cabeceras reales) pertenecen a la suite del servidor.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, extname, relative } from 'node:path';

const RAIZ = process.env.FRONTEND_DIR ?? join(dirname(fileURLToPath(import.meta.url)), '..');
const IGNORAR = new Set(['node_modules', '.git', 'dist', 'build', 'pruebas', 'tests', 'vendor']);

function listar(dir, out = []) {
  for (const n of readdirSync(dir)) {
    if (IGNORAR.has(n)) continue;
    const p = join(dir, n);
    if (statSync(p).isDirectory()) listar(p, out);
    else if (['.html', '.htm', '.js', '.mjs', '.css'].includes(extname(n)) && !n.endsWith('.min.js')) out.push(p);
  }
  return out;
}

const archivos = listar(RAIZ).map((p) => ({ p, rel: relative(RAIZ, p), txt: readFileSync(p, 'utf8') }));
const html = archivos.filter((a) => /\.html?$/.test(a.p));
const js = archivos.filter((a) => /\.m?js$/.test(a.p))
  .map((a) => ({ ...a, txt: a.txt.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1') }));

function sinCoincidencias(lista, patron, mensaje) {
  const malos = lista.filter((a) => patron.test(a.txt)).map((a) => a.rel);
  assert.deepEqual(malos, [], `${mensaje}: ${malos.join(', ')}`);
}

test('hay archivos que analizar', () => assert.ok(archivos.length > 0, `nada en ${RAIZ}`));

test('A05 Inyección: sin sinks de HTML ni ejecución dinámica', () => {
  for (const [patron, nombre] of [
    [/\.(innerHTML|outerHTML)\s*\+?=(?!\s*['"]{2})(?!\s*(DOMPurify\.sanitize|\w+\.createHTML)\()/, 'innerHTML/outerHTML sin sanear'],
    [/insertAdjacentHTML\s*\(/, 'insertAdjacentHTML'],
    [/document\.write(ln)?\s*\(/, 'document.write'],
    [/(^|[^\w.])eval\s*\(/m, 'eval'],
    [/new\s+Function\s*\(/, 'new Function'],
    [/set(Timeout|Interval)\s*\(\s*['"`]/, 'setTimeout con string'],
  ]) sinCoincidencias(js, patron, `uso de ${nombre}`);
});

test('A02 Configuración: sin manejadores ni scripts inline (permite CSP estricta)', () => {
  sinCoincidencias(html, /\son[a-z]+\s*=\s*["']/i, 'manejador inline on*=');
  sinCoincidencias(html, /<script(?![^>]*\bsrc=)(?![^>]*\bnonce=)[^>]*>\s*\S/i, 'script inline sin nonce');
});

test('A02 Configuración: CSP sin unsafe-inline/unsafe-eval en script-src (si está en <meta>)', () => {
  for (const a of html) {
    const csp = a.txt.match(/http-equiv=["']Content-Security-Policy["'][^>]*content=(["'])([\s\S]*?)\1/i)?.[2];
    if (!csp) continue; // puede venir como cabecera del servidor: verifícalo con check_headers.py
    const scriptSrc = csp.match(/script-src([^;]*)/)?.[1] ?? csp.match(/default-src([^;]*)/)?.[1] ?? '';
    assert.doesNotMatch(scriptSrc, /unsafe-inline|unsafe-eval|\s\*/, `${a.rel}: script-src débil`);
    assert.match(csp, /object-src 'none'/, `${a.rel}: falta object-src 'none'`);
    assert.match(csp, /base-uri/, `${a.rel}: falta base-uri`);
  }
});

test('A03/A08 Cadena de suministro: scripts externos con SRI y versión fija', () => {
  for (const a of html) {
    for (const tag of a.txt.match(/<script[^>]+src=["'](https?:)?\/\/[^>]+>/gi) ?? []) {
      assert.match(tag, /integrity=["']sha(256|384|512)-/, `${a.rel}: sin SRI → ${tag}`);
      assert.doesNotMatch(tag, /@latest|-latest/, `${a.rel}: versión flotante → ${tag}`);
    }
  }
});

test('A04 Criptografía: sin secretos con formato real ni http:// en recursos', () => {
  sinCoincidencias(archivos, /AKIA[0-9A-Z]{16}|sk_live_\w{10,}|ghp_\w{30,}|sk-ant-[\w-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY/, 'posible secreto');
  sinCoincidencias(archivos, /(src|href|action|fetch\()\s*=?\s*["'`]http:\/\/(?!localhost|127\.0\.0\.1)/i, 'recurso por HTTP');
});

test('A07 Autenticación: sin tokens en Web Storage y contraseñas usables', () => {
  sinCoincidencias(js, /(local|session)Storage\.(setItem|getItem)\(\s*['"`][^'"`]*(token|jwt|auth|session|secret)/i, 'token en Web Storage');
  for (const a of html) {
    for (const input of a.txt.match(/<input[^>]+type=["']?password[^>]*>/gi) ?? []) {
      assert.match(input, /autocomplete=["'](current|new)-password["']/, `${a.rel}: password sin autocomplete correcto`);
      assert.doesNotMatch(input, /onpaste/i, `${a.rel}: bloquea pegar (contra NIST 800-63B)`);
    }
  }
});

test('A01 Acceso: target=_blank con rel=noopener', () => {
  for (const a of html) {
    for (const link of a.txt.match(/<a[^>]+target=["']_blank["'][^>]*>/gi) ?? []) {
      assert.match(link, /rel=["'][^"']*noopener/, `${a.rel}: ${link}`);
    }
  }
});

test('A09 Registro: sin datos sensibles en consola', () => {
  sinCoincidencias(js, /console\.\w+\([^)]*\b(password|contraseña|token|secret|cvv|tarjeta)\b/i, 'dato sensible en consola');
});

test('Accesibilidad: cada campo visible tiene etiqueta', () => {
  for (const a of html) {
    const ids = new Set([...a.txt.matchAll(/<label[^>]+for=["']([^"']+)["']/gi)].map((m) => m[1]));
    for (const campo of a.txt.match(/<(input|select|textarea)\b[^>]*>/gi) ?? []) {
      if (/type=["']?(hidden|submit|button|reset)/i.test(campo) || /aria-label(ledby)?=/i.test(campo)) continue;
      if (/tabindex=["']-1["']/.test(campo) && /aria-hidden|autocomplete=["']off/.test(campo)) continue; // honeypot
      const id = campo.match(/\bid=["']([^"']+)["']/)?.[1];
      assert.ok(id && ids.has(id), `${a.rel}: campo sin <label for>: ${campo}`);
    }
  }
});
