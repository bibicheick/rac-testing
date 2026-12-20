# RAC-TesTing — Scanner Engine Architecture

_Authorized security assessment. Defensive, remediation-first. Not an attack tool._

## Design principles

1. **Authorized-use only.** Every scan requires the operator to attest they own
   or are permitted to test the target. Non-invasive modules (like Security
   Headers) run on an attestation; invasive modules (injection, auth, RBAC) will
   additionally require **target ownership verification** (DNS TXT record or a
   `/.well-known/rac-testing-verify.txt` token) before they are allowed to run.
2. **Assessment, not exploitation.** The engine finds weaknesses and, above all,
   produces **developer-grade, code-level remediation**. It does not perform
   destructive attacks, denial of service, or mass/untargeted exploitation.
3. **Claude is the reasoning engine.** Deterministic probes gather evidence;
   Claude turns that evidence into exact, stack-specific fixes — not a CVE list.
4. **Secrets never touch the browser.** The Claude API key lives only in a server
   environment variable; all model calls go through the backend.

## How a scan runs

```
Browser (scan UI)                Backend (/api, serverless)            Claude API
  │  target + stack + attest  ─────▶                                      │
  │                            1. validate + SSRF guard                   │
  │                            2. deterministic probe (evidence)          │
  │                            3. grade findings (score 0–100)            │
  │                            4. build remediation prompt  ───────────▶  │
  │                                                          code fixes ◀─┘
  │  ◀───── findings + score + remediation (JSON) ──────────             
  render score · findings · AI remediation (markdown)
```

- **Frontend:** static pages on Vercel (same repo as the marketing site).
  `scan/` is the scanner UI. The landing page is untouched.
- **Backend:** Vercel serverless functions under `api/`. Each module is one
  endpoint (e.g. `api/scan-headers.js`). No key in front-end code.
- **Reasoning:** `claude-opus-5-5` via the Messages API. The deterministic layer
  decides *what* is wrong; Claude decides *how to fix it* for the declared stack.

## The 11 modules

Each module is a deterministic evidence collector + a Claude remediation prompt.
They split into two execution classes:

| Class | Modules | Needs |
|---|---|---|
| **Non-invasive** (observe only) | Security Headers ✅, Encryption/TLS, JWT (decode supplied token), Compliance Audit | attestation |
| **Invasive** (probes behavior) | Authentication, SQL Injection, XSS/CSRF, RBAC, API Security, Session Management, FERPA/Data Privacy | attestation **+ ownership verification** + rate limiting, safe non-destructive payloads only |

> **All modules implemented** (Dec 2026). Live-probe modules: Security Headers
> (`api/scan-headers.js`), Encryption/TLS (`api/scan-tls.js`). Decode module: JWT
> (`api/scan-jwt.js`). Static analysis: Source Code (`api/scan-code.js`).
> Evidence-based assessments (`api/scan-assess.js`): Authentication, RBAC,
> API Security, Session Management, FERPA/Data Privacy, SQL Injection, XSS/CSRF,
> and Compliance Audit. The invasive modules are authorized, evidence-based
> assessments of the operator's own system — they do not fire attack payloads or
> probe third-party targets; the operator supplies config/code/description and
> Claude returns code-level remediation. All surfaced as tabs on `/scan`.

## Scan surfaces

A target can be a website, an app/server, or source code. The engine meets each
where it lives:

| Surface | Where it runs | Endpoint / entry |
|---|---|---|
| **Hosted URL scan** | Browser → Vercel function probes the remote target | `scan/` (URL tab) → `api/scan-headers.js` |
| **Source code audit** | Browser/CLI → Claude static analysis, nothing executed | `scan/` (Code tab) → `api/scan-code.js` |
| **Local / internal scan** | Downloadable CLI probes `localhost`/internal **on the operator's machine**, uploads only findings | `cli/rac-scan.mjs` → `api/remediate.js` |
| **Kumatanga profile** | CLI on the operator's laptop, same LAN as the on-prem server; report written locally, findings uploaded only with `--remediate` | `cli/rac-scan.mjs kumatanga` → `cli/kumatanga/` (optional `api/remediate.js`, module `kumatanga`) |

The CLI exists because the hosted scanner deliberately **blocks** localhost and
private ranges (SSRF guard). Local probing happens on the operator's box; the
Claude API key never leaves the server — the CLI uploads findings, not secrets.
`api/remediate.js` is the decoupled remediation endpoint any client-side scanner
can call.

## Kumatanga profile (Dec 2026)

A product-specific profile for Kumatanga (SENTRi's sovereign E2EE chat and mail
server, on-premise). It runs only from the operator's machine on the server's own
network (option 1 chosen by the owner: nothing exposed to the internet), refuses
public targets unless `--allow-public`, paces every request, and is
non-destructive. It can log in as a dedicated test device from a `kt-admin`
enrolment code (Ed25519 challenge signature) to test authorization, and with an
admin token it checks RBAC, the admin journal chain, the two-person rule and
device revocation. See `cli/README.md`.

## Decisions settled

1. **Execution model:** all modules run on Vercel serverless for now (owner,
   Dec 2026). A dedicated worker will be added only when a module needs >60s.
2. **Config:** set `ANTHROPIC_API_KEY` in Vercel project env (server-side only).

## Open decisions (need the owner)

1. **Target verification mechanism** for invasive modules (DNS TXT vs well-known
   file) — to be chosen before building module 01 (Authentication).
