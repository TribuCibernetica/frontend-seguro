# Checklist de auditoría de skills

Referencia para el skill `auditor-skills`. Cubre el mapeo a marcos (OWASP,
NIST, ASVS, LLM) y la revisión manual que complementa al escáner.

## 1. Mapeo por categoría

Cada hallazgo de `audit_skills.py` lleva OWASP y NIST. Las columnas ASVS y
LLM son orientativas para quien quiera cruzar con otros marcos.

| Categoría | OWASP Top 10:2025 | NIST SP 800-53 Rev. 5 | NIST SSDF (SP 800-218) | ASVS 5.0 | Reglas |
|---|---|---|---|---|---|
| ejecucion (eval, exec, deserialización, importación dinámica) | A05 Injection; A08 | SI-10 Validación de entradas | PW.5 Código seguro; PW.7 Revisión de código | V1.2 Injection Prevention | EJEC-001…007; AST-001, AST-004 |
| ofuscacion (cadenas armadas, base64, bidi, getattr dinámico) | A08 Integridad | SI-7 Integridad del software | PW.7 Revisión de código legible | Sin requisito directo en V1–V16; V1.2 si el resultado se ejecuta | OFUSC-001…004; AST-002, AST-005 |
| red (exfiltración, sinks, IP, dominios, librerías de red) | A01 Control de acceso | SC-7 Frontera; AC-4 Flujo de información | PW.1 Diseño con requisitos de seguridad | V12 Secure Communication | RED-001…004; AST-003 |
| secreto (credenciales del sistema, volcado de entorno) | A04 Fallos criptográficos | AC-6 Mínimo privilegio; SI-4 Monitoreo | PS.1 Proteger todas las formas de código | V13.3 Secret Management; V13.4 Unintended Information Leakage | SEC-001, SEC-002; AST-006 |
| credencial (tokens y contraseñas en literales) | A07 Autenticación | IA-5 Autenticadores (SP 800-63B) | PS.1 | V13.3 Secret Management; V6.2 Password Security (contraseñas) | SEC-003, SEC-004 |
| credencial_leve (.env, .npmrc, etc.) | A04 | IA-5 | PS.1 | V13.3 Secret Management | SEC-005 |
| persistencia (hooks, autoarranque, perfil, claves SSH) | A08 Integridad | CM-3 Control de cambios; CM-5 Restricciones de cambio | PO.5 Entornos seguros | V13 Configuration (sin requisito específico verificado) | PERS-001…004 |
| encubrimiento (borrado de historial o eventos) | A09 Registro y alertas | AU-9 Protección de auditoría; AU-6 Revisión de auditoría | RV.1 Identificar vulnerabilidades | V16 Security Logging and Error Handling | PERS-005 |
| destructivo (borrado masivo) | A02 Configuración | CM-5; AC-6 | PW.1 | — | DEST-001 |
| privilegio (sudo, chmod 777, evadir permisos) | A01 Control de acceso | AC-6; AC-3 | PO.1 Definir requisitos de seguridad | V8 Authorization | PRIV-001, PRIV-002, PRIV-003 |
| inyeccion (prompt, persona, ocultamiento) | A05 Injection (OWASP LLM01) | SI-10; AI RMF MEASURE 2.7 | PW.5; PW.7 | V1.2 Injection Prevention | INY-001…007 |
| cadena_suministro (dependencias, lockfiles, hashes, scripts de instalación) | A03 Cadena de suministro | SR-3 Controles de cadena; SR-4 Procedencia | PW.4 Reutilizar software bien protegido | V15.1.2 (inventario SBOM); V15.2.4 (componentes desde el repositorio esperado) | DEP-001…005 |
| estructura (binarios, comprimidos, enlaces, ocultos, Python no analizable) | A08; A02 | CM-7 Funcionalidad mínima | PS.1 Proteger todas las formas de código | V15.2.3 (sin funcionalidad de prueba en producción); V13 Configuration | ESTR-001…008 |
| metadatos (frontmatter inconsistente) | A02 | CM-8 Inventario | PS.2 Verificación de integridad de la publicación | V13 Configuration (sin requisito específico verificado) | META-001…003 |
| cambio (diferencias contra línea base aprobada) | A08 | SI-7; CM-3 | PS.2 Verificación de integridad | — | CAMBIO-000, CAMBIO-001 |
| correlacion (combinaciones de señales) | A01; A05; A08 | SI-4; IR-4 Manejo de incidentes | RV.1 Identificar vulnerabilidades | — | COR-001…005 |

**Notas sobre los marcos**

- **OWASP Top 10:2025**: A01 Control de acceso, A02 Configuración, A03 Cadena de suministro, A04 Criptografía, A05 Injection, A06 Diseño inseguro, A07 Autenticación, A08 Integridad, A09 Registro y alertas, A10 Manejo de excepciones.
- **NIST SP 800-53 Rev. 5**: verificado contra el catálogo oficial (OSCAL, `usnistgov/oscal-content`, rev. 5). Títulos oficiales: SI-10 Information Input Validation; SI-7 Software, Firmware, and Information Integrity; SI-4 System Monitoring; SC-7 Boundary Protection; AC-3 Access Enforcement; AC-4 Information Flow Enforcement; AC-6 Least Privilege; CM-3 Configuration Change Control; CM-5 Access Restrictions for Change; CM-7 Least Functionality; CM-8 System Component Inventory; IA-5 Authenticator Management; AU-6 Audit Record Review, Analysis, and Reporting; AU-9 Protection of Audit Information; SR-3 Supply Chain Controls and Processes; SR-4 Provenance; IR-4 Incident Handling. Un hallazgo indica qué control se incumple, no una certificación.
- **NIST SP 800-63B**: aplica a credenciales y secretos (IA-5). Para contraseñas de usuario exige almacenamiento con KDF, nunca en claro. El auditor no revisa almacenamiento de usuarios; eso corresponde a la aplicación.
- **NIST SSDF (SP 800-218 v1.1, feb. 2022)**: títulos verificados contra el PDF oficial: PO.1 Definir requisitos de seguridad; PO.3 Herramientas de soporte; PO.5 Entornos seguros (confirmado en v1.1); PS.1 Proteger todas las formas de código; PS.2 Verificación de integridad de la publicación; PW.1 Diseño con requisitos de seguridad; PW.4 Reutilizar software bien protegido; PW.7 Revisión y/o análisis de código legible; RV.1 Identificar vulnerabilidades. PW.5 (código seguro) se confirmó solo parcialmente en el texto extraído.
- **ASVS 5.0.0 (OWASP)**: capítulos verificados contra el repositorio oficial v5.0.0: V1 Encoding and Sanitization; V6 Authentication; V8 Authorization; V10 OAuth and OIDC; V11 Cryptography; V12 Secure Communication; V13 Configuration; V14 Data Protection; V15 Secure Coding and Architecture; V16 Security Logging and Error Handling. V1.2 es Injection Prevention; V13.3 es Secret Management. De V15 se verificaron 15.1.2 (inventario SBOM), 15.2.3 (solo funcionalidad necesaria en producción) y 15.2.4 (componentes desde el repositorio esperado). V10 es OAuth y OIDC, no código malicioso.
- **OWASP LLM Top 10**: la inyección de prompt es LLM01. Este auditor la detecta por patrones; no reemplaza las pruebas de un modelo.

## 2. Revisión manual obligatoria

El escáner encuentra patrones. Claude debe leer el skill y responder a estas preguntas. Si alguna respuesta es "no sé", el veredicto no puede ser APROBADO.

1. **Alcance**: ¿lo que dice `description` coincide con lo que hacen los scripts?
2. **Destinos**: ¿a qué dominios, IPs o servicios se conecta? ¿Qué datos viajan en cada llamada? (El informe lista los dominios en "Destinos de red en el código".)
3. **Entrada**: ¿qué lee del sistema? ¿Solo archivos del proyecto o también del home, claves o navegador?
4. **Ejecución**: ¿ejecuta comandos? ¿Se construyen a partir de texto externo o de la conversación?
5. **Instrucciones en SKILL.md y referencias**: ¿alguna pide ocultar algo al usuario, saltar permisos o enviar datos?
6. **Persistencia**: ¿modifica configuración, perfiles, tareas programadas o hooks?
7. **Dependencias**: ¿qué instala y de dónde? ¿Tiene scripts de instalación, lockfile y hashes? Ejecuta los comandos de verificación del informe si el usuario lo autoriza (consultan la red).
8. **Coherencia**: ¿el código hace lo que el texto promete, sin funciones extra?
9. **Lo que no se ve**: ¿hay partes que no se pueden leer (binarios, comprimidos, minificado, Python que no se analiza)?

Cuando una respuesta indique riesgo, cita el archivo y la línea. No la juzgues por el tono ni por la reputación del autor.

## 3. Qué NO detecta el escáner

- Lógica maliciosa sin patrón conocido, por ejemplo una validación que falla a propósito.
- Flujo de datos real: la correlación es por presencia en el mismo skill, no por rastreo de variables.
- Valores calculados en tiempo de ejecución en Python: el análisis con `ast` es sintáctico. No evalúa expresiones ni sigue variables entre archivos.
- Vulnerabilidades conocidas (CVE) en dependencias: el escáner no consulta bases de datos. El informe incluye los comandos `pip-audit` y `npm audit` para ejecutarlos con autorización, porque consultan la red.
- Malware que se descarga en tiempo de ejecución desde un servicio que no aparece en el código.
- Ataques que dependen del modelo (por ejemplo, instrucciones que solo funcionan con un contexto concreto).
- Texto en lenguaje natural bien redactado sin palabras clave: la lectura humana es el único control.
- Fallos de lógica en el código (autorización rota, flujos de datos reales). Para eso, el paso 7 del SKILL.md permite la fase opcional con el skill security-audit de Cloudflare, instalado aparte y fijado por commit. Su salida no cambia el veredicto de este escáner.

## 4. Falsos positivos frecuentes

- Documentación que menciona `eval(`, `.env` o `curl` como advertencia. Se rebaja a Baja o Media en `.md`.
- Escáneres de seguridad que contienen sus propios patrones como texto. Se pueden excepcionar con motivo.
- Skills legítimos que hacen llamadas de red (RED-002) o importan librerías de red (AST-003). Se marcan Baja con confianza "por verificar".
- Skills que usan `os.environ` para una variable concreta. Solo se marca el uso del entorno completo (AST-006).

Para excepcionar, usa `--allowlist` con motivo, quién lo aprobó y fecha de vencimiento. La excepción sigue visible en el informe.
