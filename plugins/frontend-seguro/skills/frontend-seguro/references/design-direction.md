# Dirección visual — cómo evitar la estética genérica

El objetivo es que la interfaz parezca diseñada para **este** producto y
**esta** audiencia. Lo genérico no es neutral: comunica "plantilla", y en
pantallas de login o pago, "plantilla" se lee como "poco confiable".

## Proceso (5 minutos de pensamiento ahorran 5 iteraciones)
1. **Audiencia y contexto**: ¿quién lo usa, en qué dispositivo, con qué
   prisa? Un cajero en tienda con tablet ≠ un analista con dos monitores.
2. **Un adjetivo dominante** y uno secundario: "preciso y cálido",
   "editorial y sereno", "robusto y directo".
3. **Tipografía** que encarne el adjetivo (ver pares abajo). Máximo 2
   familias. Escala modular (1.2 o 1.25) en `rem`.
4. **Paleta**: neutros con temperatura (no gris puro) + un acento con
   intención + colores semánticos (éxito, aviso, error, info) que pasen AA
   en ambos temas.
5. **Un rasgo memorable**: un detalle que solo tenga este producto
   (tratamiento de números, una rejilla visible, una textura, un
   micro-movimiento al confirmar). Uno, no cinco.
6. **Descarta la primera idea literal.** Esboza mentalmente 2-3
   direcciones y desconfía de la metáfora obvia del dominio (ticket de
   papel para un punto de venta, cuaderno para notas, plano para
   arquitectura): es justo la que cualquier otro modelo elegiría. Quédate
   con la que mejor sirva a la tarea del usuario (rapidez, legibilidad a
   distancia, confianza), aunque sea menos "temática".

Declara la dirección al usuario en 3-4 líneas antes del código.

## Direcciones de partida por contexto

| Contexto | Dirección | Tipografía (Google Fonts o sistema) | Paleta orientativa |
|---|---|---|---|
| Fintech / pagos | Precisa, sobria, confiable | IBM Plex Sans + IBM Plex Mono (cifras) | Tinta azul-pizarra, acento verde esmeralda, fondo hueso |
| Retail / punto de venta | Directa, legible a distancia, táctil | Atkinson Hyperlegible / Public Sans | Neutros cálidos, acento naranja quemado, objetivos táctiles ≥ 44 px |
| Salud | Serena, clara, humana | Source Sans 3 + Source Serif 4 | Verde salvia, azul niebla, mucho aire |
| Herramienta interna / dashboard | Densa, técnica, rápida | Inter Tight o system-ui + JetBrains Mono | Grafito, acento único (ámbar o cian), cifras tabulares |
| Editorial / contenido | Lectura larga, carácter | Fraunces / Newsreader + Instrument Sans | Papel, tinta, un rojo editorial |
| Seguridad / admin | Seria, explícita, sin ambigüedad | Space Grotesk + IBM Plex Mono | Casi negro, acento lima o rojo señal para estados |

Son puntos de partida, no recetas: ajústalos a la marca si existe.

## Señales de "hecho por IA" que debes evitar
- Gradiente morado-azul como fondo o en botones sin razón de marca.
- Inter/Roboto en absolutamente todo, mismo peso, sin escala clara.
- Tarjetas idénticas con `rounded-2xl shadow-lg` en rejilla de 3.
- Emojis como iconos de producto; ilustraciones 3D genéricas.
- Hero con titular centrado + subtítulo gris + dos botones, siempre.
- Textos de relleno ("Lorem", "Bienvenido a nuestra plataforma").
- Glassmorphism y sombras de colores sin función.

## Criterios de calidad (revisa antes de entregar)
- **Jerarquía**: en 3 segundos se entiende qué es la pantalla y cuál es la
  acción principal (una sola acción primaria por vista).
- **Ritmo**: espaciados de una escala (4/8 px), alineación consistente.
- **Cifras**: `font-variant-numeric: tabular-nums` en tablas y montos;
  monedas con `Intl.NumberFormat('es-MX', { style: 'currency', currency: 'MXN' })`.
- **Microcopy en español claro**: verbos concretos en botones ("Guardar
  cambios", no "Enviar"); errores que dicen qué pasó y cómo arreglarlo.
- **Estados**: vacío (con la acción que lo llena), cargando (skeleton si
  > 300 ms), error (reintentar), éxito (confirmación discreta).
- **Accesibilidad**: contraste AA verificado, foco visible de 2-3 px con
  `:focus-visible`, `aria-live="polite"` para mensajes de estado, áreas
  táctiles ≥ 44×44 px, sin información solo por color.
- **Movimiento**: 150-250 ms, `ease-out`, y todo desactivable con
  `@media (prefers-reduced-motion: reduce)`.
- **Temas**: claro y oscuro diseñados (no solo invertidos): en oscuro,
  baja saturación del acento y superficies con elevación por luminosidad.

## Fuentes y seguridad
Las fuentes de Google requieren `font-src https://fonts.gstatic.com` y
`style-src https://fonts.googleapis.com` en la CSP. Autoalojar (`@font-face`
con `woff2` locales) simplifica la CSP, mejora privacidad y rendimiento.
Pila de sistema sin dependencias:
`font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;`
