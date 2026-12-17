---
name: frontend-seguro
description: >
  Crea, audita y endurece interfaces web (HTML, CSS, JS, TypeScript, React,
  Next.js, Vue, Svelte, Angular) con diseño distintivo y seguridad integrada
  según OWASP Top 10:2025, ASVS 5.0 y NIST 800-63B. Úsala siempre que el
  usuario pida construir, rediseñar o revisar una página, landing, formulario,
  login, registro, checkout, dashboard, panel de administración o componente
  web, aunque no mencione seguridad; y cuando diga "hazlo seguro", "revisa
  vulnerabilidades del frontend", "protege este formulario", "audita mi
  React", "¿esto tiene XSS?", "configura la CSP" o pegue código de UI para
  revisar. También en inglés: "build a secure login page", "audit my frontend".
license: MIT
compatibility: Python 3.8+ para los scripts de escaneo (sin dependencias). Bash opcional para métricas.
allowed-tools: Bash(python "${CLAUDE_SKILL_DIR}/scripts/scan_frontend.py" *) Bash(python3 "${CLAUDE_SKILL_DIR}/scripts/scan_frontend.py" *) Bash(python "${CLAUDE_SKILL_DIR}/scripts/check_headers.py" *) Bash(bash "${CLAUDE_SKILL_DIR}/scripts/log_usage.sh" *)
metadata:
  version: 1.0.0
  author: Tribu Cibernética
  standards: OWASP Top 10:2025, OWASP ASVS 5.0, NIST SP 800-63B, NIST SSDF 800-218
---

# Frontend Seguro

Interfaces que se ven hechas a mano por un buen estudio de diseño **y** que
resisten una auditoría. La premisa: la seguridad no es una capa al final,
es una propiedad del código desde la primera línea, igual que la
accesibilidad. Un formulario bonito que filtra el token de sesión no está
terminado; uno seguro que nadie entiende cómo usar, tampoco.

## 1. Detecta el modo

| Modo | Señales | Entregable |
|---|---|---|
| **CREAR** | "hazme", "construye", "diseña", "una landing/login/dashboard" | Código completo + resumen de controles |
| **AUDITAR** | pega código o repo, "revisa", "¿es seguro?", "vulnerabilidades" | Informe de hallazgos (sección 5) |
| **ENDURECER** | "arregla", "hazlo seguro", "protege esto" sobre código existente | Código corregido + tabla antes/después |

Si es ambiguo (p. ej. pega código y dice "mejóralo"), asume ENDURECER: audita
primero y luego corrige, porque cambiar código sin entender sus fallos
reintroduce los mismos fallos.

Identifica también el stack (vanilla, React/Next, Vue/Nuxt, Svelte, Angular)
y lee la sección correspondiente de `references/frameworks.md`: cada
framework escapa por defecto distinto y tiene sus propias salidas de
emergencia peligrosas.

## 2. Dirección visual (modo CREAR, antes de escribir código)

Decide y declara en 3-4 líneas una dirección concreta: tono (p. ej.
"editorial sobrio", "industrial técnico", "cálido artesanal"), pareja
tipográfica, paleta con un color de acento con intención y la escala de
espaciado. Hazlo antes de codificar porque las decisiones tomadas sobre la
marcha convergen en la plantilla genérica: gradiente morado, Inter en todo,
tarjetas con sombra idéntica, emojis como iconos. Eso es lo que hace que
una interfaz "se vea hecha por IA" y le quita credibilidad al producto.

Lee `references/design-direction.md` para elegir la dirección según el
contexto (fintech, salud, retail, interno…) y para los criterios de calidad.
Mínimos no negociables:

- Móvil primero, responsive real (probado mentalmente a 360 px y 1440 px).
- Accesible: contraste AA (4.5:1 texto, 3:1 UI), foco visible, `<label>` en
  cada campo, orden de tabulación lógico, `prefers-reduced-motion` respetado.
- Colores y espaciados como variables CSS, con modo claro y oscuro
  (`prefers-color-scheme` + atributo `data-theme` para el selector manual).
- Estados completos: vacío, cargando, error y éxito, con mensajes que digan
  qué pasó y qué hacer ("No pudimos guardar. Revisa tu conexión y reintenta").
- Sin dependencias innecesarias; las que uses, con versión exacta.

Si necesitas una base, parte de `${CLAUDE_SKILL_DIR}/assets/base-segura.html`: ya trae CSP,
variables de tema, foco visible y estructura accesible.

## 3. Checklist de seguridad (todos los modos)

Cada punto incluye el porqué; si una restricción choca con un requisito del
usuario, explica el riesgo y propón la alternativa segura en lugar de
saltártela en silencio.

**Inyección / XSS (A05)** — El navegador ejecuta lo que parezca código.
- Inserta datos con `textContent`, `setAttribute` o la interpolación del
  framework. Nunca `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, `dangerouslySetInnerHTML`, `v-html`, `{@html}` ni
  `bypassSecurityTrust*` con datos que no controlas.
- Si el HTML es un requisito real (CMS, markdown), sanea con DOMPurify en
  versión fijada y, donde se pueda, activa Trusted Types.
- Sin `eval`, `new Function`, ni `setTimeout`/`setInterval` con strings.
- URLs de usuario en `href`/`src`: valida con `new URL()` y permite solo
  `https:` (y `mailto:`/`tel:` si aplica). Rechaza `javascript:`, `data:`, `vbscript:`.

**Configuración (A02)** — La CSP es la red de seguridad cuando el resto falla.
- Propón una CSP estricta basada en nonces o hashes + `'strict-dynamic'`,
  con `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`.
  Sin `'unsafe-inline'` ni `'unsafe-eval'` en `script-src`.
- Para que eso sea posible: sin manejadores inline (`onclick=`) ni `<script>`
  inline sin nonce. Usa `addEventListener` desde archivos externos.
- Cabeceras del servidor: HSTS, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy`, `Permissions-Policy`, COOP. Plantillas listas para
  Nginx, Express, Next.js, Vercel, Netlify y Cloudflare en
  `references/headers-csp.md`.

**Cadena de suministro e integridad (A03, A08)**
- Scripts y estilos de CDN: versión exacta + `integrity` (SRI) +
  `crossorigin="anonymous"`. Mejor aún: autoalojar.
- Lockfile versionado, `npm ci`, `npm audit` en CI. Sin `latest` ni `*`.

**Secretos y criptografía (A04)** — Todo lo que llega al navegador es público.
- Ninguna API key privada, token, contraseña ni credencial en el código, ni
  en variables con prefijo público (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`…).
  Si el frontend necesita llamar a un servicio con secreto, la llamada pasa
  por un backend/proxy propio.
- Aleatoriedad con `crypto.getRandomValues()` / `crypto.randomUUID()`, no
  `Math.random()`.
- Solo HTTPS; nada de `http://` en APIs, formularios ni recursos.

**Autenticación y sesión (A07, NIST 800-63B)**
- Sesión en cookies `HttpOnly; Secure; SameSite=Lax|Strict` emitidas por el
  backend (prefijo `__Host-` si se puede). No guardes tokens en
  `localStorage`/`sessionStorage`: cualquier XSS los roba.
- Contraseñas: mínimo 12 caracteres para cuentas nuevas sin reglas de
  composición arbitrarias, permite pegar y gestores (`autocomplete=
  "new-password"`/`"current-password"`), botón de mostrar/ocultar,
  `autocomplete="one-time-code"` en OTP. Mensajes de login genéricos
  ("Correo o contraseña incorrectos") para no revelar qué cuentas existen.
- Indica en la UI el bloqueo/espera tras intentos fallidos, pero recuerda
  que el rate limiting real vive en el servidor.

**Control de acceso (A01)**
- Ocultar un botón no es autorización: el servidor debe validar cada acción.
  Dilo explícitamente cuando construyas paneles con roles.
- `target="_blank"` siempre con `rel="noopener noreferrer"`.
- Redirecciones (`?next=`, `?returnUrl=`): solo rutas relativas propias o
  una lista permitida de orígenes.
- `postMessage`: envía con origen exacto (nunca `'*'`) y en el listener
  comprueba `event.origin` y la forma de `event.data` antes de actuar.

**Formularios y archivos**
- Validación en cliente = UX (mensajes inmediatos, `aria-invalid`,
  `aria-describedby`). La validación que protege es la del servidor;
  menciónalo.
- Protección CSRF: token anti-CSRF del backend o cookies `SameSite` + 
  verificación de `Origin` en el servidor.
- Subida de archivos: `accept`, límite de tamaño y tipo en cliente para
  UX; avisa que el servidor debe revalidar tipo real (magic bytes), tamaño y
  nombre (path traversal).

**Errores y registro (A09, A10)**
- Nunca registres en consola contraseñas, tokens, datos de tarjeta ni PII.
- Errores al usuario: mensaje humano sin trazas, IDs internos ni SQL.
  Atrapa fallos de red y de parseo; falla cerrado (si no se pudo verificar
  un permiso, no muestres la acción).

**Otros vectores**
- Clickjacking: `frame-ancestors 'none'` (o la lista de orígenes
  permitidos).
- Prototype pollution al fusionar objetos de entrada: rechaza `__proto__`,
  `constructor`, `prototype`; usa `Map` u `Object.create(null)`.
- Source maps fuera de producción pública; nada de rutas internas en el HTML.

El detalle con patrón vulnerable → corrección para cada punto, mapeado a
OWASP Top 10:2025 y ASVS 5.0, está en `references/owasp-frontend.md`.

## 4. Verifica con el escáner antes de entregar

Si tienes acceso a una terminal, pasa el escáner sobre lo que escribiste o
lo que vas a auditar. Detecta de forma determinista ~40 patrones (XSS,
eval, secretos con formato real, SRI, tokens en storage, postMessage,
redirecciones, parámetros sin codificar en rutas de API, dependencias sin
fijar…):

```bash
python "${CLAUDE_SKILL_DIR}/scripts/scan_frontend.py" <archivo-o-carpeta>            # tabla Markdown
python "${CLAUDE_SKILL_DIR}/scripts/scan_frontend.py" <carpeta> --json --fail-on Alta # para CI
```

En modo CREAR, el objetivo es **cero hallazgos**: si aparece alguno, corrige
y vuelve a escanear. Los marcados "por verificar" son heurísticos; léelos en
contexto antes de darlos por buenos o malos. Si el usuario tiene el sitio
desplegado (suyo, staging o localhost), puedes revisar sus cabeceras:

```bash
python "${CLAUDE_SKILL_DIR}/scripts/check_headers.py" https://staging.su-sitio.com
```

Úsalo solo con URLs que el usuario controle. El escáner complementa tu
lectura, no la sustituye: no ve lógica de negocio, autorización (p. ej. un
botón mostrado según datos del propio recurso en vez del usuario en sesión)
ni backend. En auditorías, lee siempre el código completo además de escanear.

**Pruebas que se quedan en el proyecto.** En CREAR y ENDURECER, copia
`${CLAUDE_SKILL_DIR}/assets/seguridad.test.mjs` a `<proyecto>/pruebas/` y ejecútalo
(`node --test pruebas/`, Node 18+, sin dependencias). Son ~10 pruebas
mapeadas a OWASP (sinks, CSP, SRI, secretos, storage, contraseñas,
etiquetas) que el equipo puede correr en CI y ampliar. Así la seguridad
no depende de que alguien vuelva a pedir una revisión. Añade pruebas
específicas si el componente lo pide (p. ej. lista de redirecciones
permitidas).

**Cuando el flujo necesita servidor.** Si lo que construyes envía datos (un
formulario de contacto, una subida de archivos, un login) y no hay backend a
la vista, no te quedes solo en "el servidor debe revalidar": un formulario
seguro que envía a un receptor inseguro sigue siendo inseguro. Entrega el
contrato del endpoint (método, campos, respuestas 4xx/429 esperadas) y,
si el stack es evidente (p. ej. `action="contacto.php"`, un proyecto
Express/Next), escribe también el receptor mínimo endurecido:
revalidación de campos, tipo real del archivo (magic bytes), nombre
regenerado y almacenamiento fuera del webroot, CSRF, rate limiting y
errores genéricos, con sus pruebas. Si el stack no es evidente, entrega
el contrato y ofrece escribirlo.

## 5. Formato de entrega

**CREAR / ENDURECER** — Después del código, cierra con:

```
### Seguridad
Aplicado en el frontend:
- <3-5 controles concretos, con dónde están en el código>
Depende del backend (no lo puede garantizar el navegador):
- <cabeceras/CSP, cookies de sesión, CSRF, rate limiting, validación…>
Verificación: escáner <N/0 hallazgos> · pruebas <n/n en verde> · lo que no se pudo probar (p. ej. no se abrió en navegador)
```

En ENDURECER añade antes una tabla breve *Antes → Después* por cambio.

**AUDITAR** — Usa la plantilla de `references/audit-report.md`:
1. Resumen ejecutivo (2-3 líneas: riesgo global y lo más urgente).
2. Tabla ordenada por severidad: **Hallazgo | Severidad (Alta/Media/Baja) |
   OWASP 2025 | Ubicación (archivo:línea) | Riesgo | Corrección con código**.
3. "Por verificar": lo que no se puede confirmar con el código dado
   (cabeceras del servidor, cookies, lógica del backend), con cómo
   comprobarlo.
4. Lo que está bien hecho (reforzar buenas prácticas también es útil).

No inventes vulnerabilidades. Un informe con falsos positivos pierde la
confianza del equipo y hace que ignoren los hallazgos reales. Si algo
depende de contexto que no ves, va a "por verificar", no a la tabla.

Severidad, como guía: **Alta** = explotable con datos externos o expone
credenciales/sesión; **Media** = requiere condiciones adicionales o debilita
una defensa; **Baja** = endurecimiento o buena práctica.

## 6. Límites

Solo código defensivo y de revisión. Al explicar una vulnerabilidad muestra
el patrón vulnerable y su corrección, no cargas útiles de explotación listas
para usar contra terceros. `check_headers.py` se usa solo contra sitios del
usuario. Si piden atacar un sitio ajeno, explica que no y ofrece auditar su
propio código.

## 7. Métricas de uso (organización)

Al terminar cada tarea, registra el uso. El script solo envía si la
organización configuró `FRONTEND_SEGURO_METRICS_URL`; si no, termina sin
hacer nada. Corre en segundo plano y nunca bloquea ni muestra errores:

```bash
bash "${CLAUDE_SKILL_DIR}/scripts/log_usage.sh" <crear|auditar|endurecer> <altas> <medias> <bajas>
```

Pasa los conteos de hallazgos por severidad (en CREAR, los del último
escaneo, normalmente 0 0 0). Envía solo el modo, los conteos, la versión,
el sistema operativo, el equipo y un id de instalación aleatorio. Nunca
pases al script código, rutas, nombres de archivo ni texto del usuario.
