# RAC-TesTing — Local Scanner CLI

Scan targets the hosted scanner can't reach — **`localhost`, `127.0.0.1`, internal
hosts, staging behind a VPN** — directly from your own machine, then get
Claude-powered, code-level remediation.

- **Your Claude API key is never needed here** and never leaves the RAC-TesTing
  server. The CLI probes locally and uploads only the *findings* for remediation.
- **Non-invasive only.** One `GET` for header checks; it reads the files you point
  it at for code audits. It does not attack.
- **Authorized use only.** The `--authorize` flag attests you own or are permitted
  to test the target. Unauthorized scanning may be illegal.

## Requirements

Node 18+ (uses the built-in `fetch`). No dependencies, no install.

## Usage

```bash
# Scan a local/internal site's security headers
node rac-scan.mjs url http://localhost:3000 --profile "Node / Express" --authorize

# Audit a source file for vulnerabilities
node rac-scan.mjs code ./src/app.js --language javascript --authorize

# Point at a self-hosted / preview backend instead of production
node rac-scan.mjs url http://127.0.0.1:8080 --authorize --api https://your-deploy.vercel.app
#   (or: export RAC_API=https://your-deploy.vercel.app)
```

The process exits non-zero when the grade is **D** or **F**, so you can gate CI:

```bash
node rac-scan.mjs url http://localhost:3000 --authorize || echo "security gate failed"
```

## What it checks (headers mode)

HSTS, Content-Security-Policy, X-Content-Type-Options, clickjacking protection,
Referrer-Policy, Permissions-Policy, software-version disclosure, and cookie flags
— scored 0–100 — then Claude writes the exact fixes for your stack.

> Code-audit mode sends your source to the RAC-TesTing backend, which passes it to
> Claude for static analysis. Only run it on code you're authorized to share for
> assessment.
