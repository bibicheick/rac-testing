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

---

# Kumatanga profile — pen-test an on-prem Kumatanga server from your own network

`rac-scan kumatanga` runs **on your laptop**, on the same network as the
Kumatanga server, so nothing is exposed to the internet. Reports are written
locally (`rapport.html`, `.md`, `.json`). Nothing leaves your network unless you
add `--remediate` (then only the findings, never tokens, keys or codes).

It refuses targets that are not on a private network (add `--allow-public` only for
a public host you are authorized to test). Probes are paced (150 ms) and
non-destructive: no message is sent, no key consumed, no data changed — except
`--revoke-code` + `--admin-token`, which revokes that one throwaway device.

## Modules

| Module | What it checks |
|---|---|
| `tls` | TLS 1.0/1.1 refused, TLS 1.3 offered, no CBC / static-RSA / 3DES suites, certificate chain, name, expiry, key |
| `web` | HTTP→HTTPS, HSTS, nosniff, CSP and framing on `/admin/`, no-store, source maps, secrets in the console bundle, CORS, path traversal, leftover files, error leaks |
| `ports` | Internal services (PostgreSQL, kt-core 8180, SeaweedFS/MinIO, JMAP 8899…) not reachable through the firewall; open ports listed |
| `authn` | ~54 API routes refuse no / random / malformed tokens |
| `devices` | Test-device login, challenge replay, forged signature, other org id, altered certificate chain, revocation (live token → 401, new login → 403) |
| `authz` | Device token on admin and office-server (peer) APIs, group membership leak (`--group-id`), calls, malformed envelopes, mail delegation (forged certificate, admin-only proposals, per-user listing), admin token on device queues, admin journal hash chain, two-person rule on archive export |
| `admin` | Unknown login → plain 401, SQL injection, forged invitation, unsigned break-glass |
| `rate` | A burst on `/v1/auth/challenge` and on admin sign-in must hit 429 |
| `client` (`kumatanga-client`) | On this PC: desktop database at rest and its permissions, local key in Windows Credential Manager, enrolment codes left in Downloads/Desktop/Documents, JMAP bridge not reachable from the network |

Every report also carries the findings of the Kumatanga source review (fixed or open).

## Run it on Windows (laptop on the same network as the VM)

1. **Install Node.js 18 or newer** (once): `winget install OpenJS.NodeJS.LTS`, then open a new PowerShell.
2. **Get the scanner**:
   ```powershell
   cd $HOME
   git clone https://github.com/bibicheick/rac-testing.git
   cd rac-testing\cli
   git checkout claude/project-thread-lwikuo   # until it is merged
   ```
3. **Copy the organisation CA** from the VM (your SSH user instead of `bibi`):
   ```powershell
   scp bibi@192.168.1.19:/etc/kumatanga/tls/ac-privee.pem .
   ```
4. **Quick scan** (no credentials: TLS, web, ports, authentication, admin sign-in, rate limits):
   ```powershell
   node rac-scan.mjs kumatanga https://kumatanga.sentri.test --ip 192.168.1.19 --ca ac-privee.pem --authorize
   ```
   `--ip` lets you skip editing the hosts file; the certificate is still checked for `kumatanga.sentri.test`.
5. **Full scan** with two test users and a throwaway device. On the VM:
   ```bash
   KA=/opt/kumatanga/courant/bin/kt-admin
   $KA --dir ~/kt-org add-user --name "Test Scanner A"        # prints user id A
   $KA --dir ~/kt-org add-user --name "Test Scanner B"        # prints user id B
   $KA --dir ~/kt-org add-device --user <A> --class desktop --out scanner-a.json
   $KA --dir ~/kt-org add-device --user <B> --class desktop --out scanner-b.json
   $KA --dir ~/kt-org add-device --user <B> --class desktop --out jetable.json
   sudo grep KT_ADMIN_TOKEN /etc/kumatanga/kt-core.env       # server admin token
   ```
   Copy the three `.json` files to the laptop (`scp`), then:
   ```powershell
   $env:RAC_KT_ADMIN_TOKEN = "<the KT_ADMIN_TOKEN value>"
   node rac-scan.mjs kumatanga https://kumatanga.sentri.test --ip 192.168.1.19 --ca ac-privee.pem `
     --device-code scanner-a.json --device-code-b scanner-b.json --revoke-code jetable.json --authorize
   Remove-Item Env:RAC_KT_ADMIN_TOKEN
   ```
   To test the group-membership leak, add `--group-id <id>` with the id of a group user A is not in.
6. **Check the desktop app's key storage** on each Windows PC that runs Kumatanga:
   ```powershell
   node rac-scan.mjs kumatanga-client --authorize
   ```
7. Open the report: `start .\rac-kumatanga-*\rapport.html`.
8. **Clean up**: delete the `.json` codes from the laptop and the VM (they are device keys), and revoke the
   scanner devices in the console (Appareils) when you are done.

The exit code is 1 when a CRITICAL or HIGH check fails, so the scan can gate a release.
Run one module again after a fix with `--only rate` (or `--only tls,web`).
