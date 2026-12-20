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

> First module shipped: **08 — Security Headers** (`api/scan-headers.js` + `scan/`).
> It performs a single GET, reads response headers, grades HSTS, CSP, X-Frame,
> MIME-sniffing, Referrer-Policy, Permissions-Policy, COOP, version disclosure,
> and cookie flags, then generates code-level fixes for the operator's stack.

## Open decisions (need the owner)

1. **Execution model / hosting for invasive modules.** Vercel serverless caps
   at ~60s and is stateless — fine for headers/TLS, tight for multi-step auth or
   API fuzzing. Those may need a longer-running worker (Railway/Render) and a job
   queue. Non-invasive modules stay on Vercel.
2. **Config:** set `ANTHROPIC_API_KEY` in Vercel project env (server-side only).
3. **Target verification mechanism** for invasive modules (DNS TXT vs well-known
   file) — to be chosen before building module 01.
