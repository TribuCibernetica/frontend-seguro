# OWASP para frontend — patrón vulnerable → corrección

Mapeado a **OWASP Top 10:2025** y **ASVS 5.0** (capítulos V1 Codificación y
sanitización, V3 Seguridad del frontend web, V6/V7 Autenticación y sesión).
Cada ficha: qué es, por qué importa en el navegador, código malo, código
bueno y qué depende del backend.

## Índice
- A01 Control de acceso roto (redirecciones, postMessage, tabnabbing, UI ≠ autorización)
- A02 Configuración insegura (CSP, cabeceras, clickjacking)
- A03 Fallos de la cadena de suministro
- A04 Fallos criptográficos (secretos, transporte, aleatoriedad)
- A05 Inyección (XSS DOM/reflejado/almacenado, eval, prototype pollution, CSS injection)
- A06 Diseño inseguro
- A07 Fallos de autenticación (tokens, contraseñas, MFA)
- A08 Integridad de software y datos (SRI, deserialización)
- A09 Fallos de registro y alertas
- A10 Manejo incorrecto de condiciones excepcionales
- Subida de archivos
- Tabla de severidad

---

## A01 — Control de acceso roto

### Ocultar ≠ autorizar
```jsx
// ❌ El botón se oculta, pero la API acepta la petición de cualquiera
{user.role === 'admin' && <button onClick={borrarUsuario}>Borrar</button>}
```
✅ Mantén el condicional por UX, **y** el endpoint `DELETE /users/:id` debe
verificar sesión y rol en el servidor (ASVS V8). En auditoría, si no ves el
backend, márcalo "por verificar".

### Open redirect
```js
// ❌ /login?next=https://phishing.com  o  ?next=javascript:alert(1)
location.href = new URLSearchParams(location.search).get('next');
```
```js
// ✅ Solo rutas del mismo origen
function destinoSeguro(valor, porDefecto = '/') {
  try {
    const url = new URL(valor, location.origin);
    return url.origin === location.origin ? url.pathname + url.search + url.hash : porDefecto;
  } catch { return porDefecto; }
}
location.assign(destinoSeguro(params.get('next')));
```

### postMessage
```js
// ❌ Acepta órdenes de cualquier ventana y responde a cualquiera
window.addEventListener('message', e => ejecutar(e.data.accion));
popup.postMessage({ token }, '*');
```
```js
// ✅
const ORIGENES = new Set(['https://pagos.ejemplo.com']);
window.addEventListener('message', (e) => {
  if (!ORIGENES.has(e.origin)) return;
  if (typeof e.data !== 'object' || e.data?.tipo !== 'pago-ok') return;
  confirmarPago(e.data.id);
});
popup.postMessage({ tipo: 'inicio' }, 'https://pagos.ejemplo.com');
```

### Reverse tabnabbing
`<a target="_blank">` → añade `rel="noopener noreferrer"`. Los navegadores
modernos aplican `noopener` implícito, pero `noreferrer` evita filtrar la
URL (que puede contener tokens) y protege navegadores antiguos y WebViews.

---

## A02 — Configuración insegura

### CSP estricta (recomendada)
```
Content-Security-Policy:
  default-src 'self';
  script-src 'nonce-{ALEATORIO_POR_RESPUESTA}' 'strict-dynamic';
  style-src 'self';
  img-src 'self' data:;
  connect-src 'self' https://api.ejemplo.com;
  object-src 'none';
  base-uri 'none';
  frame-ancestors 'none';
  form-action 'self';
  upgrade-insecure-requests;
  require-trusted-types-for 'script'
```
- El nonce debe ser aleatorio **por respuesta** (≥128 bits) y generado en el
  servidor. Un nonce fijo no protege nada.
- Despliega primero en `Content-Security-Policy-Report-Only` y revisa
  reportes antes de bloquear.
- `<meta http-equiv="Content-Security-Policy">` sirve para sitios estáticos,
  pero no admite `frame-ancestors`, `report-uri` ni sandbox: prefiere la
  cabecera.
- Sitio estático sin servidor que genere nonces → usa hashes (`'sha256-…'`)
  para los scripts inline mínimos, o mejor, sin scripts inline.

Plantillas por plataforma: `headers-csp.md`.

### Clickjacking
`frame-ancestors 'none'` (CSP) o `X-Frame-Options: DENY`. Si el sitio debe
embeberse, lista los orígenes exactos.

---

## A03 — Fallos de la cadena de suministro

- Fija versiones exactas en CDN (`paquete@3.2.4`), nunca `@latest`.
- Lockfile versionado + `npm ci` (no `npm install`) en CI.
- `npm audit --audit-level=high` (o `pnpm audit`, `yarn npm audit`) como paso
  que rompe el build.
- Revisa paquetes nuevos: antigüedad, mantenedores, scripts `postinstall`,
  nombres parecidos a populares (typosquatting).
- Considera `npm config set ignore-scripts true` en CI y permitir solo los
  necesarios.
- Menos dependencias = menos superficie: no metas una librería para algo que
  son 10 líneas.

---

## A04 — Fallos criptográficos

### Secretos en el bundle
```js
// ❌ Todo esto termina legible en DevTools → Sources
const OPENAI_KEY = 'sk-proj-…';
const key = import.meta.env.VITE_STRIPE_SECRET;
```
✅ La llamada que requiere secreto va a un endpoint propio (`/api/…`) que
lee el secreto del entorno del servidor. Lo único aceptable en el cliente
son claves **diseñadas** para ser públicas (Stripe `pk_…`, claves anon con
RLS bien configurado, Maps restringidas por dominio) — y aun así,
restringidas.

Si encuentras un secreto real: la corrección no es borrarlo del código, es
**revocarlo** (ya está en el historial de git y posiblemente en cachés).

### Aleatoriedad
```js
const id = Math.random().toString(36);   // ❌ predecible
const id = crypto.randomUUID();           // ✅
const bytes = crypto.getRandomValues(new Uint8Array(32)); // ✅
```

### Transporte
Sin `http://` en `fetch`, `action`, `src`. HSTS en el servidor.

### Datos sensibles en el cliente
No guardes PII, datos de tarjeta ni tokens en `localStorage`, IndexedDB o
URLs (quedan en historial, logs y Referer). Para tarjetas, usa los campos
alojados (iframes) del procesador de pagos: así el número nunca toca tu DOM
y reduces alcance PCI DSS.

---

## A05 — Inyección

### XSS DOM
```js
// ❌
el.innerHTML = `<p>Hola ${nombre}</p>`;
// ✅
const p = document.createElement('p');
p.textContent = `Hola ${nombre}`;
el.replaceChildren(p);
```

### Cuando necesitas HTML de verdad (CMS, markdown)
```js
import DOMPurify from 'dompurify'; // versión exacta en package.json
el.innerHTML = DOMPurify.sanitize(html, { USE_PROFILES: { html: true } });
```
Con Trusted Types activo:
```js
const politica = trustedTypes.createPolicy('app', {
  createHTML: (s) => DOMPurify.sanitize(s, { RETURN_TRUSTED_TYPE: false }),
});
el.innerHTML = politica.createHTML(html);
```

### URLs en atributos
```js
// ❌ <a href={perfil.web}> con "javascript:alert(1)"
// ✅
function urlSegura(v) {
  try { const u = new URL(v); return ['https:', 'http:', 'mailto:'].includes(u.protocol) ? u.href : '#'; }
  catch { return '#'; }
}
```

### Ejecución dinámica
`eval`, `new Function`, `setTimeout('código')` → funciones reales o un mapa
de acciones permitidas: `const acciones = { guardar, cancelar }; acciones[nombre]?.()`.

### Prototype pollution
```js
// ❌ fusionar JSON de la URL/servidor en un objeto de config
deepMerge(config, JSON.parse(entrada)); // {"__proto__":{"isAdmin":true}}
// ✅
const PROHIBIDAS = new Set(['__proto__', 'constructor', 'prototype']);
function mergeSeguro(dst, src) {
  for (const [k, v] of Object.entries(src)) {
    if (PROHIBIDAS.has(k)) continue;
    dst[k] = (v && typeof v === 'object' && !Array.isArray(v)) ? mergeSeguro(dst[k] ?? {}, v) : v;
  }
  return dst;
}
```

### CSS injection
No interpoles valores del usuario en `style` o en hojas generadas; usa
`el.style.setProperty('--color', valorValidado)` tras validar contra una
lista o un regex estricto (`/^#[0-9a-f]{6}$/i`).

---

## A06 — Diseño inseguro

Preguntas de diseño que el frontend debe hacerse:
- ¿Qué pasa si el usuario repite la acción (doble clic en "Pagar")? →
  deshabilita el botón mientras procesa y usa idempotency key en el backend.
- ¿Qué ve un usuario no autenticado si fuerza la URL? → estado de "inicia
  sesión", nunca datos parciales.
- ¿Las acciones destructivas tienen confirmación clara y reversible?
- ¿Los flujos de recuperación de cuenta revelan si un correo existe?
  → "Si el correo está registrado, recibirás un enlace".

---

## A07 — Fallos de autenticación (NIST SP 800-63B)

### Tokens
```js
localStorage.setItem('token', jwt); // ❌ cualquier XSS lo exfiltra
```
✅ El backend emite `Set-Cookie: __Host-sid=…; HttpOnly; Secure;
SameSite=Lax; Path=/`. El frontend usa `fetch(url, { credentials:
'include' })` y nunca toca el token. Para SPAs con proveedor OAuth, patrón
BFF (backend-for-frontend).

### Formulario de contraseña recomendado
```html
<label for="pw">Contraseña</label>
<input id="pw" name="password" type="password"
       autocomplete="new-password" minlength="12" maxlength="128"
       aria-describedby="pw-ayuda" required>
<p id="pw-ayuda">Mínimo 12 caracteres. Puedes usar frases y pegar desde tu gestor.</p>
<button type="button" aria-controls="pw" aria-pressed="false">Mostrar</button>
```
NIST 800-63B: longitud mínima (15 si es el único factor; 12 es el mínimo
aceptable con MFA, y la política de este proyecto), sin reglas de
composición obligatorias, sin caducidad periódica, permitir pegar y todos
los caracteres Unicode/espacios, comprobar contra listas de contraseñas
comprometidas **en el servidor**. Un medidor de fortaleza (p. ej. zxcvbn)
ayuda a la UX.

### MFA / OTP
`<input inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}">`.
Prefiere passkeys/WebAuthn cuando el backend lo soporte.

### Mensajes
"Correo o contraseña incorrectos" (genérico). Tras N intentos: "Demasiados
intentos. Espera 1 minuto" — el contador real está en el servidor.

---

## A08 — Integridad de software y datos

### SRI
```html
<script src="https://cdn.jsdelivr.net/npm/paquete@1.2.3/dist/x.min.js"
        integrity="sha384-HASH" crossorigin="anonymous"></script>
```
Genera el hash tú, nunca lo copies de un blog:
```bash
curl -s URL | openssl dgst -sha384 -binary | openssl base64 -A
```

### Datos del servidor
Valida la forma de las respuestas antes de usarlas (p. ej. con zod/valibot)
— una API comprometida o un MITM no debe poder inyectar campos que la UI
interprete como HTML o como permisos.

---

## A09 — Fallos de registro y alertas

- Nada sensible en `console.*` (contraseñas, tokens, tarjeta, CURP/RFC, PII).
- Si hay telemetría de errores (Sentry, etc.), configura scrubbing de campos
  sensibles y no envíes cuerpos de formularios.
- Reporta violaciones de CSP (`report-to`) para detectar intentos de XSS.

---

## A10 — Manejo incorrecto de condiciones excepcionales

```js
// ❌ Si falla, la UI se queda en estado inconsistente o muestra el error crudo
const datos = await (await fetch('/api/x')).json();
pintar(datos);
```
```js
// ✅ Falla cerrado, mensaje humano, sin filtrar detalles
try {
  const r = await fetch('/api/x', { credentials: 'include' });
  if (r.status === 401) return irALogin();
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  pintar(esquema.parse(await r.json()));
} catch (err) {
  mostrarError('No pudimos cargar la información. Reintenta en unos segundos.');
  reportar(err); // sin datos del usuario
}
```
Ante la duda sobre permisos (respuesta inválida, timeout), **no** muestres
la acción privilegiada.

---

## Subida de archivos

Cliente (UX): `accept=".pdf,.png,.jpg"`, verificación de tamaño
(`file.size`) y tipo antes de subir, nombre mostrado con `textContent`,
vista previa de imágenes con `URL.createObjectURL` (y `revokeObjectURL`
después), nunca SVG subido por usuarios renderizado inline (puede contener
scripts).

Servidor (recuérdalo siempre): tipo real por magic bytes, tamaño máximo,
nombre regenerado (sin path traversal `../`), almacenamiento fuera del
webroot, `Content-Disposition: attachment` y `X-Content-Type-Options:
nosniff` al servir, antivirus si aplica.

---

## Tabla de severidad

| Severidad | Criterio | Ejemplos |
|---|---|---|
| Alta | Explotable con datos externos sin condiciones raras, o expone credenciales/sesión | XSS con parámetro de URL, secreto real en bundle, token en localStorage + vector XSS, listener postMessage sin origen |
| Media | Requiere condiciones adicionales o debilita una defensa clave | CSP con unsafe-inline, open redirect, CDN sin SRI, Math.random para tokens, http:// en API |
| Baja | Endurecimiento / buena práctica | target=_blank sin rel, autocomplete ausente, handlers inline, sin lockfile |
