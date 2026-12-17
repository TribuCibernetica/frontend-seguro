# Plantilla de informe de auditoría frontend

Usa esta estructura en modo AUDITAR. Mantén el lenguaje claro: lo leerán
desarrolladores y también responsables no técnicos.

~~~markdown
# Auditoría de seguridad frontend — <nombre del componente/proyecto>

**Alcance:** <archivos revisados> · **Stack:** <React 19 / vanilla / …> ·
**Referencias:** OWASP Top 10:2025, ASVS 5.0 · **Escáner:** scan_frontend.py (<N> hallazgos automáticos)

## Resumen
<2-3 líneas: riesgo global (Alto/Medio/Bajo), el hallazgo más urgente y qué hacer primero.>

| Alta | Media | Baja | Por verificar |
|---|---|---|---|
| n | n | n | n |

## Hallazgos

| # | Hallazgo | Severidad | OWASP 2025 | Ubicación | Riesgo | Corrección |
|---|---|---|---|---|---|---|
| 1 | Token JWT en localStorage | Alta | A07 | `auth.js:42` | Un XSS lo roba y suplanta la sesión | Cookie HttpOnly desde el backend (ver abajo) |

### 1. <Título del hallazgo>
**Vulnerable** (`archivo:línea`):
```js
<código actual, mínimo necesario>
```
**Corregido:**
```js
<código corregido>
```
**Por qué:** <1-2 líneas>. **Backend:** <si requiere cambio en servidor>.

## Por verificar
Cosas que no se pueden confirmar con el código recibido:
- <p. ej. "Cabecera CSP del servidor" → cómo comprobar: `python scripts/check_headers.py <url>` o DevTools → Network → Headers>
- <p. ej. "El endpoint DELETE /users valida rol" → revisar el handler del backend>

## Lo que está bien
- <buenas prácticas encontradas: refuerzan y dan contexto de madurez>

## Plan sugerido
1. Hoy: <Altas>
2. Esta semana: <Medias>
3. Backlog: <Bajas y endurecimiento>
~~~

## Reglas para el informe
- Orden: severidad descendente; dentro de la misma, confirmados antes que heurísticos.
- Cada hallazgo de la tabla debe tener ubicación concreta. Sin ubicación → "Por verificar".
- No dupliques: agrupa el mismo patrón repetido ("innerHTML con datos en 4 lugares: a.js:10, 22, …").
- Si el escáner dio un falso positivo, no lo incluyas; si lo mencionas, explica por qué se descartó.
- Si no encuentras nada grave, dilo con claridad. Un informe honesto con
  "sin hallazgos altos" vale más que uno inflado.
