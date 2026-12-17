# Cabeceras de seguridad y CSP — plantillas por plataforma

Valores base recomendados (ajusta `connect-src`, `img-src`, etc. a tus
dominios reales):

| Cabecera | Valor |
|---|---|
| Content-Security-Policy | `default-src 'self'; script-src 'nonce-{N}' 'strict-dynamic'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests` |
| Strict-Transport-Security | `max-age=63072000; includeSubDomains; preload` (solo tras confirmar que todo subdominio sirve HTTPS) |
| X-Content-Type-Options | `nosniff` |
| X-Frame-Options | `DENY` (respaldo de `frame-ancestors` para navegadores antiguos) |
| Referrer-Policy | `strict-origin-when-cross-origin` |
| Permissions-Policy | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| Cross-Origin-Opener-Policy | `same-origin` |
| Cross-Origin-Resource-Policy | `same-origin` (en APIs/recursos propios) |

Cookies de sesión: `Set-Cookie: __Host-sid=<valor>; Path=/; Secure; HttpOnly; SameSite=Lax`

Despliegue gradual: empieza con `Content-Security-Policy-Report-Only` y un
endpoint `report-to`, revisa una o dos semanas, luego activa.

Sitio estático sin servidor capaz de generar nonces: usa
`script-src 'self'` (sin scripts inline) o hashes `'sha256-…'`.

---

## Nginx
```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests" always;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
server_tokens off;
```
Ojo: `add_header` en un `location` anula los del `server`; repítelos o usa
un `include`.

## Express (Node)
```js
import helmet from 'helmet';      // versión exacta en package.json
import crypto from 'node:crypto';

app.disable('x-powered-by');
app.use((req, res, next) => { res.locals.nonce = crypto.randomBytes(16).toString('base64'); next(); });
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      scriptSrc: [(req, res) => `'nonce-${res.locals.nonce}'`, "'strict-dynamic'"],
      objectSrc: ["'none'"], baseUri: ["'none'"], frameAncestors: ["'none'"],
    },
  },
  strictTransportSecurity: { maxAge: 63072000, includeSubDomains: true },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
}));
// En la plantilla: <script nonce="<%= nonce %>" src="/app.js"></script>
```

## Next.js (App Router) — CSP con nonce
```ts
// middleware.ts
import { NextResponse, type NextRequest } from 'next/server';

export function middleware(req: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64');
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'", // Next inyecta estilos; quítalo si tu stack lo permite
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'",
    'upgrade-insecure-requests',
  ].join('; ');
  const headers = new Headers(req.headers);
  headers.set('x-nonce', nonce);
  const res = NextResponse.next({ request: { headers } });
  res.headers.set('Content-Security-Policy', csp);
  return res;
}
export const config = { matcher: [{ source: '/((?!api|_next/static|_next/image|favicon.ico).*)' }] };
```
Resto de cabeceras en `next.config.js`:
```js
module.exports = {
  poweredByHeader: false,
  async headers() {
    return [{ source: '/(.*)', headers: [
      { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'X-Frame-Options', value: 'DENY' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
    ]}];
  },
};
```
Nota: `'unsafe-inline'` en `style-src` es un compromiso menor que en
`script-src`; documenta por qué está.

## Vercel (`vercel.json`)
```json
{
  "headers": [{
    "source": "/(.*)",
    "headers": [
      { "key": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" },
      { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" },
      { "key": "X-Content-Type-Options", "value": "nosniff" },
      { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
      { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
    ]
  }]
}
```

## Netlify (`_headers`)
```
/*
  Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```

## Cloudflare Pages / Workers
Pages usa el mismo formato `_headers` de Netlify. En Workers:
```js
const res = await fetch(request);
const h = new Headers(res.headers);
h.set('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
h.set('X-Content-Type-Options', 'nosniff');
return new Response(res.body, { status: res.status, headers: h });
```

## Apache (`.htaccess`)
```apache
Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header unset X-Powered-By
ServerTokens Prod
```

## Verificación
- `python scripts/check_headers.py https://tu-sitio` (solo sitios propios).
- Consola del navegador: las violaciones de CSP aparecen como errores.
- Herramientas públicas como el evaluador de CSP de Google o el observatorio
  de Mozilla, si el usuario quiere una segunda opinión.
