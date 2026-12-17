# Security policy

## Reporting a vulnerability
If you find a security issue **in this skill itself**, please use
[GitHub private vulnerability reporting](https://github.com/TribuCibernetica/frontend-seguro/security/advisories/new)
instead of a public issue. Examples: the scanner executing analyzed code, telemetry leaking data,
the skill recommending an insecure pattern, or a guidance error that would produce vulnerable code.

We aim to acknowledge reports within 3 business days and to publish a fix or mitigation within 30 days.

## Scope
- In scope: everything in this repository (SKILL.md and references, scripts, templates, CI).
- Out of scope: vulnerabilities in code that users generate. Those are welcome as *false negative*
  issues so the scanner and checklist can improve.

## Design guarantees
- `scan_frontend.py` only reads files. It never executes them and makes no network requests.
- `check_headers.py` makes one GET to the URL you give it, without credentials.
- `log_usage.sh` sends nothing unless `FRONTEND_SEGURO_METRICS_URL` is set. Only HTTPS is allowed,
  and the payload is a fixed set of allow-listed fields.
