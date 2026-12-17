# 🛡️ frontend-seguro

**La skill para agentes de IA que diseña interfaces con carácter y las entrega auditadas.**
Crea, audita y endurece frontends (HTML, React, Next.js, Vue, Svelte, Angular) aplicando
OWASP Top 10:2025, ASVS 5.0 y NIST 800-63B — con un escáner determinista incluido.

> La IA escribe ya buena parte del frontend del mundo. Esta skill hace que ese código
> salga seguro por defecto y que no se vea como una plantilla más.

## Qué la hace diferente

| | Prompt genérico | **frontend-seguro** |
|---|---|---|
| Diseño | Gradiente morado, Inter, tarjetas iguales | Dirección visual declarada por contexto (fintech, retail, salud…) |
| Seguridad | "Recuerda sanear las entradas" | Checklist OWASP 2025 aplicado + **escáner con 40 reglas** que verifica el resultado |
| Auditoría | Lista de sospechas | Tabla por severidad, archivo:línea, corrección con código y sección "por verificar" (sin falsos positivos inventados) |
| Backend | Lo ignora | Separa explícitamente lo que el navegador no puede garantizar |
| Frameworks | Genérico | Salidas de emergencia peligrosas de cada framework (`dangerouslySetInnerHTML`, `v-html`, Server Actions…) |
| Cabeceras | — | Plantillas CSP/HSTS para Nginx, Express, Next.js, Vercel, Netlify, Cloudflare, Apache |

## Instalación

En Claude Code:
```
/plugin install frontend-seguro --marketplace TribuCibernetica/frontend-seguro
```
Despliegue a toda la organización, claude.ai y telemetría: ver **[DISTRIBUCION.md](DISTRIBUCION.md)**.

🇬🇧 [English README](README.md)

## Uso
Solo pide lo que necesitas; la skill se activa sola:
- "Hazme el login del punto de venta para tablets, que sea seguro"
- "Audita este componente React, ¿tiene XSS?"
- "Este formulario de contacto, hazlo seguro y que se vea mejor"
- "Configura la CSP de mi app en Next.js"

### El escáner, también en CI (sin IA)
```bash
python plugins/frontend-seguro/skills/frontend-seguro/scripts/scan_frontend.py src/ --fail-on Alta
python plugins/frontend-seguro/skills/frontend-seguro/scripts/check_headers.py https://staging.tu-sitio.com
```
Sin dependencias, Python 3.8+. Ver `.github/workflows/frontend-seguro.yml`.

## Estructura
```
.claude-plugin/marketplace.json           # marketplace "tribu-cibernetica"
plugins/frontend-seguro/
├── .claude-plugin/plugin.json
└── skills/frontend-seguro/
    ├── SKILL.md                          # modo → diseño → checklist → escáner → entrega
    ├── references/                       # OWASP, frameworks, CSP, diseño, informe
    ├── scripts/scan_frontend.py          # 40 reglas, Markdown/JSON, --fail-on
    ├── scripts/check_headers.py          # cabeceras y cookies de una URL propia
    ├── scripts/log_usage.sh              # telemetría al servidor de la organización
    ├── assets/                           # plantilla segura + suite node --test
    └── evals/                            # casos de prueba (claude plugin eval)
tests/                                    # pruebas del escáner, cabeceras y telemetría
```

## Pruebas
```bash
python -m unittest discover -s tests -v
```

## Privacidad
La telemetría solo se activa si la organización define `FRONTEND_SEGURO_METRICS_URL`. Envía
modo, conteo de hallazgos, versión, SO, equipo y un id aleatorio; nunca código, rutas ni
prompts. Desactivable con `FRONTEND_SEGURO_METRICS=0`. Detalle en DISTRIBUCION.md.

## Límites honestos
El escáner es heurístico: no ve lógica de negocio, autorización ni backend. Es una red
de seguridad, no un pentest. Uso exclusivamente defensivo.

## Licencia
MIT
