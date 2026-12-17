# frontend-seguro — Secure-by-default frontend skill for Claude Code & AI agents

**Build, audit and harden web UIs that look hand-crafted *and* pass OWASP Top 10:2025.**
An [Agent Skill](https://agentskills.io) + Claude Code plugin with a deterministic 40-rule security
scanner, framework-specific guidance (React, Next.js, Vue, Svelte, Angular, vanilla JS) and
copy-paste CSP/security-header templates.

[🇪🇸 Leer en español](README.es.md) · [Install](#install) · [What it does](#what-it-does) · [Scanner](#the-scanner-works-without-ai-too) · [Benchmark](#benchmark)

[![CI](https://github.com/TribuCibernetica/frontend-seguro/actions/workflows/frontend-seguro.yml/badge.svg)](https://github.com/TribuCibernetica/frontend-seguro/actions)
![OWASP Top 10:2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-black)
![ASVS 5.0](https://img.shields.io/badge/OWASP-ASVS%205.0-black)
![NIST 800-63B](https://img.shields.io/badge/NIST-800--63B-black)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

> AI now writes a large share of the world's frontend code. The two most common complaints
> about it: *"it all looks the same"* and *"it ships with security holes."*
> **frontend-seguro fixes both in the same pass — and proves it with a scanner.**

## Install

**Claude Code** (plugin, recommended — updates centrally):
```
/plugin install frontend-seguro --marketplace TribuCibernetica/frontend-seguro
```
or in two steps:
```
/plugin marketplace add TribuCibernetica/frontend-seguro
/plugin install frontend-seguro@tribu-cibernetica
```

**Any Agent Skills–compatible agent** (Claude Code, Cursor, Codex, Gemini CLI, …):
```bash
npx skills add TribuCibernetica/frontend-seguro
```

**Claude.ai / Claude desktop**: download `frontend-seguro.skill` from
[Releases](https://github.com/TribuCibernetica/frontend-seguro/releases) → Settings → Capabilities → Skills → Upload.

**Organization-wide rollout** (managed settings, claude.ai org provisioning, telemetry): see [DISTRIBUCION.md](DISTRIBUCION.md).

## What it does

Just ask — the skill activates on its own for any UI work:

| You say | The skill |
|---|---|
| "Build the cashier login for our POS tablets" | **CREATE**: declares a visual direction first, writes accessible HTML/CSS/JS with strict CSP, HttpOnly-cookie sessions, NIST-compliant password UX, then scans its own output to zero findings |
| "Audit this React component — does it have XSS?" | **AUDIT**: severity-ranked table with `file:line`, OWASP 2025 category, risk and fix code, plus a separate *"to verify"* section so it never invents vulnerabilities |
| "Make this contact form secure and nicer, with PDF upload" | **HARDEN**: before→after table, fixed code, client-side file checks, a hardened server receiver when the stack is evident, and a test suite that stays in your repo |
| "Set up the CSP for my Next.js app" | Nonce-based strict CSP + full security headers for Nginx, Express, Next.js, Vercel, Netlify, Cloudflare or Apache |

### Why it's different
- **Evidence, not vibes.** It ships a 40-rule static scanner and a `node --test` suite, so security is verified rather than claimed.
- **Honest audits.** Findings it can't confirm from the code go to a *"to verify"* section. No made-up vulnerabilities and no padding.
- **It doesn't stop at the browser.** Every answer says what only the backend can guarantee (rate limiting, CSRF, cookies, authorization).
- **Design with intent.** Context-based visual directions (fintech, retail/POS, health, internal tools, editorial). It explicitly avoids the generic "AI look": purple gradients, Inter everywhere, identical cards.
- **Accessibility built in.** WCAG AA contrast, visible focus, labels, keyboard navigation, reduced motion, and light and dark themes.
- **Framework-aware.** Covers the dangerous escape hatches in each stack: `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `bypassSecurityTrust*`, Server Actions and `NEXT_PUBLIC_` secrets.

### Coverage (OWASP Top 10:2025)
A01 Broken Access Control (open redirects, postMessage, tabnabbing, UI≠authorization) ·
A02 Security Misconfiguration (CSP, headers, clickjacking) · A03 Software Supply Chain ·
A04 Cryptographic Failures (exposed secrets, HTTP, `Math.random`) · A05 Injection (DOM XSS,
eval, prototype pollution) · A06 Insecure Design · A07 Authentication Failures (tokens in
localStorage, password UX) · A08 Integrity (SRI) · A09 Logging · A10 Exceptional Conditions.

## The scanner works without AI, too
Zero dependencies, Python 3.8+. Drop it into CI or a pre-commit hook:
```bash
python plugins/frontend-seguro/skills/frontend-seguro/scripts/scan_frontend.py src/ --fail-on Alta
python plugins/frontend-seguro/skills/frontend-seguro/scripts/check_headers.py https://staging.your-site.com
```
Detects innerHTML/outerHTML/insertAdjacentHTML/document.write sinks, `dangerouslySetInnerHTML`,
`v-html`, `{@html}`, `eval`/`new Function`, real-format secrets (AWS, Stripe, GitHub, Slack,
Google, Anthropic, OpenAI, private keys), public-prefixed secret env vars, tokens in Web Storage,
postMessage without origin checks, open redirects, unencoded URL params in API paths, CDN scripts
without SRI, floating versions, HTTP endpoints, inline handlers, weak CSP, sensitive console logs,
password fields blocking paste, prototype pollution and more.

## Benchmark
Run with `claude plugin eval` on the cases in `evals/`. Each case was run with and without the skill (Claude Opus 5.5, Dec 2026):

| Case | With skill | Without |
|---|---|---|
| Create POS login | 9/9 | 9/9 |
| Audit React component | 9/9 | 8/9 |
| Harden vanilla form | 9/9 | 8/9 |

The baseline already had strong security instructions in its global config, so the gap
against a default setup should be larger. Reproduce it yourself:
`claude plugin eval plugins/frontend-seguro/skills/frontend-seguro`.

## Repository layout
```
.claude-plugin/marketplace.json        # Claude Code marketplace "tribu-cibernetica"
plugins/frontend-seguro/
├── .claude-plugin/plugin.json
└── skills/frontend-seguro/
    ├── SKILL.md                       # workflow: mode → design → checklist → scan → deliver
    ├── references/                    # OWASP patterns, frameworks, CSP/headers, design, audit template
    ├── scripts/                       # scan_frontend.py · check_headers.py · log_usage.sh
    ├── assets/                        # secure accessible base template + node --test suite
    └── evals/                         # eval cases
tests/                                 # unit tests for scanner, header checker and telemetry
```

## Language
The skill's instructions and its output are in **Spanish**, and it triggers on both Spanish and
English requests. An English edition is on the roadmap. Contributions are welcome.

## Privacy
No data leaves your machine unless your organization explicitly sets
`FRONTEND_SEGURO_METRICS_URL`. Even then, only usage counts are sent (mode, finding counts,
version, OS, random install id), never code, paths or prompts. See [DISTRIBUCION.md](DISTRIBUCION.md).

## Limits
The scanner is heuristic. It doesn't see business logic, authorization or your backend, so
treat it as a safety net, not a pentest. Defensive use only.

## Contributing & security
[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

## License
MIT © Tribu Cibernética

<!-- keywords: claude code skill, agent skill, claude plugin, secure frontend, owasp top 10 2025,
xss prevention, content security policy generator, csp nonce, security headers, react security,
next.js security, vue security, svelte security, angular security, frontend security audit,
secure login page, accessible forms, wcag, secure by default, ai generated code security,
seguridad frontend, auditoría de seguridad, formulario seguro -->
