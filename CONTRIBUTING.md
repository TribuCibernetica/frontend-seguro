# Contribuir / Contributing

¡Gracias! Contributions in Spanish or English are welcome.

## Formas de contribuir
- **Falso positivo / negativo del escáner**: abre un issue con el fragmento mínimo de código.
- **Nueva regla**: agrega la regla en `scripts/scan_frontend.py`, un caso vulnerable en
  `tests/fixtures/vulnerable/`, un caso seguro equivalente en `tests/fixtures/seguro/` y su ID
  en `tests/test_scanner.py`. El fixture seguro debe seguir en **cero hallazgos**.
- **Nuevo framework**: una sección en `references/frameworks.md` con las salidas de emergencia
  peligrosas y cómo evitarlas.
- **Traducción al inglés**: muy bienvenida (ver issue de roadmap).

## Antes del PR
```bash
python -m unittest discover -s tests -v
claude plugin validate .
```
- Cambios en `SKILL.md`: explica el *porqué* de cada instrucción. Las órdenes sin motivo
  empeoran el comportamiento del modelo.
- Mantén `SKILL.md` por debajo de 500 líneas y lleva el detalle a `references/`.
- Solo contenido defensivo: muestra patrón vulnerable → corrección, sin exploits listos para usar.
- Sube la versión en `plugins/frontend-seguro/.claude-plugin/plugin.json` y en `CHANGELOG.md`.
