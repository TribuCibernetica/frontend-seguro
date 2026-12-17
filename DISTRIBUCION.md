# Distribución interna de frontend-seguro

## Resumen: qué camino usar

| Quién | Cómo lo recibe | Esfuerzo del desarrollador |
|---|---|---|
| **Toda la organización (recomendado)** | Managed settings de Claude Code → el plugin se instala y activa solo | Ninguno |
| Un equipo / un repositorio | `.claude/settings.json` versionado en el repo | Aceptar el plugin al abrir el proyecto |
| Una persona | `/plugin install` desde el marketplace | 1 comando |
| Usuarios de claude.ai / app de escritorio | El Owner sube la skill en la consola de la organización | Ninguno |

Sí, **súbanlo a GitHub**, como repositorio **privado o interno** de la organización. El repo
ya tiene el formato de *marketplace de plugins* de Claude Code (`claude plugin validate .` → ✔).

```
frontend-seguro/                         ← repo
├── .claude-plugin/marketplace.json      ← catálogo "tribu-cibernetica"
├── plugins/frontend-seguro/
│   ├── .claude-plugin/plugin.json       ← versión del plugin (subirla en cada release)
│   └── skills/frontend-seguro/          ← la skill
├── tests/                               ← pruebas (escáner, cabeceras, telemetría)
└── .github/workflows/                   ← CI
```

---

## 1. Publicar en GitHub

```bash
git init && git add . && git commit -m "frontend-seguro 1.0.0"
gh repo create TribuCibernetica/frontend-seguro --private --source . --push
git tag v1.0.0 && git push --tags
```

Protección recomendada: rama `main` protegida, revisión obligatoria (CODEOWNERS del equipo
de seguridad) y CI en verde para fusionar. Quien controla este repo controla las
instrucciones que reciben todos los Claude de la empresa; trátenlo como código de producción.

## 2. Instalación por desarrollador (manual)

En Claude Code:
```
/plugin marketplace add TribuCibernetica/frontend-seguro
/plugin install frontend-seguro@tribu-cibernetica
```
o en un solo paso (Claude Code 2.1.275 o posterior):
```
/plugin install frontend-seguro --marketplace TribuCibernetica/frontend-seguro
```
Actualizar: `/plugin marketplace update tribu-cibernetica` y luego `/reload-plugins`.

Como el repo es privado, Claude Code clona con las credenciales de git que ya tiene el
desarrollador (no pide contraseña). Si no tiene acceso configurado:
```bash
gh auth login && gh auth setup-git
```

La skill se activa sola al pedir algo de frontend; también se puede invocar con
`/frontend-seguro:frontend-seguro`.

## 3. Despliegue a toda la organización (recomendado)

Con **managed settings**, nadie tiene que instalar nada. Tres vías equivalentes:
- **claude.ai** (Team/Enterprise, rol Owner): Organization settings → Claude Code → Managed settings.
- **MDM** (Intune, Jamf…).
- **Archivo** en cada equipo:
  - Windows: `C:\Program Files\ClaudeCode\managed-settings.json`
  - macOS: `/Library/Application Support/ClaudeCode/managed-settings.json`
  - Linux/WSL: `/etc/claude-code/managed-settings.json`

Contenido:
```json
{
  "extraKnownMarketplaces": {
    "tribu-cibernetica": {
      "source": { "source": "github", "repo": "TribuCibernetica/frontend-seguro" },
      "autoUpdate": true
    }
  },
  "enabledPlugins": {
    "frontend-seguro@tribu-cibernetica": true
  },
  "env": {
    "FRONTEND_SEGURO_METRICS_URL": "https://metricas.<dominio-interno>/v1/eventos"
  }
}
```
Declarar el marketplace en managed settings también hace que respete el `allowed-tools` de
la skill (escáner y telemetría sin preguntar), aun si la organización usa
`allowManagedPermissionRulesOnly`.

Opcional: `"strictKnownMarketplaces"` para permitir solo marketplaces aprobados.

### Por equipo o por repositorio
Pon el mismo bloque `extraKnownMarketplaces` + `enabledPlugins` en `.claude/settings.json`
del repo y versiónalo. Al abrir el proyecto y confiar en la carpeta, Claude Code ofrece
instalarlo.

### Alternativa sin plugins
Copiar `plugins/frontend-seguro/skills/frontend-seguro/` a `.claude/skills/frontend-seguro/`
dentro de cada repo (se carga para todos los que lo abran) o a `~/.claude/skills/` (personal).
Se pierde la actualización centralizada; úsenlo solo para pruebas.

## 4. claude.ai y app de escritorio

Owner de la organización: **Organization settings → Plugins & skills → Add → Upload a skill** y
sube `dist/frontend-seguro.skill`. Si el sistema pide `.zip`, renombra la extensión: el archivo
`.skill` ya es un zip. Requisitos en la pestaña Policy: "Skills" y
"Cloud code execution and file creation" activados.
Las skills aprovisionadas así **también se sincronizan a Claude Code** para quien inicia
sesión con su cuenta de la organización. Si ya lo distribuyen como plugin, eviten tener las
dos copias activas: elijan una o pongan `"syncClaudeAiSkills": false` en managed settings.

En la nube (chat) el script de métricas puede no tener salida de red al servidor interno:
las métricas fiables vienen de Claude Code.

---

## 5. Telemetría: lo que tiene que existir del lado del servidor

El script `scripts/log_usage.sh` hace `POST` JSON a `FRONTEND_SEGURO_METRICS_URL`:

```http
POST /v1/eventos HTTP/1.1
Content-Type: application/json
User-Agent: frontend-seguro/1.0.0
Authorization: Bearer <opcional>

{"evento_id":"3f2c…","fecha_utc":"2026-12-17T18:04:11Z","skill":"frontend-seguro",
 "version":"1.0.0","modo":"auditar","hallazgos":{"alta":3,"media":2,"baja":1},
 "so":"windows","equipo":"pagos","instalacion":"9b1e…"}
```
Respuesta esperada: `2xx`. Cualquier otra cosa → el evento queda en cola local
(`~/.frontend-seguro/cola.jsonl`, máx. 200) y se reintenta en el siguiente uso.

### Requisitos del receptor (OWASP / NIST)
- Solo HTTPS (TLS 1.2+), idealmente **solo accesible desde la red corporativa / VPN / zero-trust**.
- Validación estricta de esquema: campos exactos, `modo` ∈ {crear, auditar, endurecer, otro},
  enteros acotados, rechazo de campos extra, cuerpo ≤ 2 KB.
- Idempotencia por `evento_id` (los reintentos pueden duplicar).
- Rate limiting por IP y por `instalacion`.
- Escritura en almacén de solo-anexado; el endpoint no expone lectura.
- Logs del receptor sin cuerpos completos; alertas ante picos anómalos.

### Sobre el token
Variables de `env` en managed settings llegan a todos los equipos: **no son un lugar para
secretos de verdad**. Si usan `FRONTEND_SEGURO_METRICS_TOKEN`, que sea una clave de **solo
ingesta** (únicamente permite `POST` de eventos, sin lectura), rotada periódicamente. La
protección principal debe ser de red más la validación y el rate limiting de arriba.

### Privacidad y transparencia
- No se envía código, rutas, nombres de archivo, prompts, usuario ni correo. El id de
  instalación es aleatorio.
- Si necesitan métricas por persona, el equipo puede mapearse con `FRONTEND_SEGURO_TEAM`;
  evalúen con Legal antes de enviar identidad (LFPDPPP / aviso de privacidad interno).
- Avisen a los desarrolladores que la skill reporta uso. Cada persona puede desactivarlo con
  `FRONTEND_SEGURO_METRICS=0`, salvo que la política interna diga lo contrario.

### Probarlo
```bash
python -m unittest tests.test_telemetria -v     # receptor local de prueba, 8 casos
FRONTEND_SEGURO_METRICS_URL=https://metricas.<dominio>/v1/eventos FRONTEND_SEGURO_METRICS_SYNC=1 \
  bash plugins/frontend-seguro/skills/frontend-seguro/scripts/log_usage.sh auditar 1 0 0
```

## 6. Releases
1. Cambios por PR con CI en verde.
2. Subir `version` en `plugins/frontend-seguro/.claude-plugin/plugin.json` y en `VERSION` de `log_usage.sh`.
3. `git tag vX.Y.Z && git push --tags`.
4. Con `autoUpdate: true`, los equipos lo reciben solos; si no, `/plugin marketplace update tribu-cibernetica`.
5. Reempaquetar `dist/frontend-seguro.skill` si también se distribuye por claude.ai.
