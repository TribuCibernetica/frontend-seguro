# Seguridad por framework

Cada framework escapa por defecto la interpolación de texto. El riesgo está
en sus **salidas de emergencia** y en lo que no cubren (URLs, atributos,
estado en el cliente). Lee solo la sección de tu stack.

## Vanilla JS / HTML
- Escape: ninguno automático. Usa `textContent`, `createElement`,
  `setAttribute` (excepto `on*`, `href`/`src` con URLs no validadas).
- `element.replaceChildren(...nodos)` para vaciar y rellenar sin innerHTML.
- Plantillas: `<template>` + `content.cloneNode(true)` + rellenar con
  `textContent`.
- Eventos con `addEventListener` desde archivo externo → permite CSP sin
  `'unsafe-inline'`.

## React
- `{valor}` se escapa. Peligros:
  - `dangerouslySetInnerHTML` → solo con `DOMPurify.sanitize`.
  - `href={url}` con `javascript:`: React 19 lo bloquea en el atributo, pero
    valida igual (`new URL` + protocolo) porque versiones anteriores solo
    avisan y otros atributos (`formAction`, `src` de iframe) siguen expuestos.
  - `ref.current.innerHTML = …` salta la protección de React.
  - Props spread desde datos externos: `<div {...datosDelServidor}>` puede
    inyectar `dangerouslySetInnerHTML`. Selecciona props explícitas.
- Estado: no guardes tokens en Redux/Zustand persistidos en localStorage.

## Next.js (App Router)
- Separa estrictamente código de servidor y cliente: `import 'server-only'`
  en módulos con secretos. Solo `NEXT_PUBLIC_*` llega al navegador: nunca
  pongas secretos con ese prefijo.
- Server Actions son endpoints públicos: valida entrada (zod) y autoriza
  dentro de cada acción, no solo en el layout. Next verifica `Origin` para
  CSRF en Server Actions; configura `serverActions.allowedOrigins` si hay
  proxies.
- No pases objetos completos de BD a Client Components (filtrarían campos
  sensibles en el payload RSC): mapea a DTOs.
- CSP con nonce: genera el nonce en `middleware.ts` y léelo con
  `headers()`; ejemplo en `headers-csp.md`.
- `next/image` con `remotePatterns` acotados (evita SSRF/proxy abierto).

## Vue / Nuxt
- `{{ }}` se escapa. Peligros: `v-html`, `:href` con URLs no validadas,
  plantillas compiladas en runtime con contenido del usuario
  (`template: datos`) → XSS por inyección de plantilla.
- Nuxt: `runtimeConfig` (privado) vs `runtimeConfig.public`: secretos solo
  en el privado. Módulo `nuxt-security` para cabeceras/CSP.

## Svelte / SvelteKit
- `{valor}` se escapa. Peligro: `{@html}`.
- SvelteKit: `$env/static/private` y `$env/dynamic/private` nunca se
  importan en código de cliente (el build falla, no lo silencies).
  `PUBLIC_*` es público.
- CSP integrada: `kit.csp` en `svelte.config.js` con `mode: 'auto'` genera
  nonces/hashes.
- `csrf.checkOrigin` está activo por defecto: no lo desactives.

## Angular
- Sanea por contexto automáticamente. Peligros: `bypassSecurityTrustHtml/
  Url/ResourceUrl/Script/Style`, `ElementRef.nativeElement.innerHTML`,
  `Renderer2.setProperty(el, 'innerHTML', …)`.
- Activa Trusted Types: Angular tiene soporte nativo
  (`trusted-types angular angular#unsafe-bypass; require-trusted-types-for 'script'`).
- `HttpClient` gestiona XSRF con cookie `XSRF-TOKEN` → cabecera
  `X-XSRF-TOKEN` si el backend lo emite.
- Usa AOT (por defecto): JIT con plantillas dinámicas = inyección de
  plantillas.

## Astro
- `{valor}` se escapa; `set:html` es la salida peligrosa.
- Islas: solo lo marcado `client:*` llega al navegador, pero las variables
  `PUBLIC_*` y lo que pases como props a islas es público.

## jQuery (legado)
- `.html()`, `.append(string)`, `$(stringDelUsuario)` interpretan HTML.
  Usa `.text()` y `$('<li>').text(v)`.
- Versiones < 3.5 tienen XSS conocidos en `htmlPrefilter`: actualiza.
