# Changelog

## 1.0.0 — 2026-12-17
- Primera versión pública.
- Modos CREAR, AUDITAR y ENDURECER.
- Escáner estático de 40 reglas mapeadas a OWASP Top 10:2025 (Markdown/JSON, `--fail-on`).
- `check_headers.py`: revisión de cabeceras de seguridad y cookies.
- Suite `node --test` incluida como plantilla para los proyectos.
- Referencias: OWASP frontend, frameworks, CSP/cabeceras por plataforma, dirección visual, informe de auditoría.
- Plugin y marketplace de Claude Code (`tribu-cibernetica`).
- Telemetría de organización: opt-in por variable de entorno, solo HTTPS, con cola y reintentos.
- 3 casos de evaluación (`claude plugin eval`).
