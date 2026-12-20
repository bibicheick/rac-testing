// RAC-TesTing — shared scanner engine library (server-side, CommonJS).
// Used by the serverless functions. The CLI carries its own standalone copy of
// the header analysis so it stays dependency-free on the operator's machine.

'use strict';

const ANTHROPIC_API = 'https://api.anthropic.com/v1/messages';
const MODEL = 'claude-opus-5-5';

const SEVERITY_WEIGHT = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 };

// ── Security-header analysis ─────────────────────────────────────────────────
function analyzeHeaders(headers, finalUrl) {
  const get = (name) => headers[name.toLowerCase()];
  const isHttps = finalUrl.startsWith('https://');
  const findings = [];
  const add = (f) => findings.push(f);

  const hsts = get('strict-transport-security');
  if (!isHttps) {
    add({ id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security', status: 'FAIL', severity: 'HIGH', value: null,
      detail: 'Target is served over HTTP (or redirected to HTTP); HSTS cannot protect the connection and traffic is interceptable.' });
  } else if (!hsts) {
    add({ id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security', status: 'FAIL', severity: 'HIGH', value: null,
      detail: 'Missing. Browsers will allow the first request over HTTP, exposing users to SSL-stripping and downgrade attacks.' });
  } else {
    const maxAge = (hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1];
    const weak = !maxAge || Number(maxAge) < 15552000;
    const noSub = !/includeSubDomains/i.test(hsts);
    add(weak || noSub
      ? { id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security', status: 'WARN', severity: 'LOW', value: hsts,
          detail: `Present but weak: ${weak ? 'max-age is below 180 days. ' : ''}${noSub ? 'includeSubDomains is not set. ' : ''}Consider max-age=31536000; includeSubDomains; preload.` }
      : { id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security', status: 'PASS', severity: 'INFO', value: hsts, detail: 'Strong HSTS policy present.' });
  }

  const csp = get('content-security-policy');
  if (!csp) {
    add({ id: 'csp', title: 'Content Security Policy', header: 'Content-Security-Policy', status: 'FAIL', severity: 'HIGH', value: null,
      detail: 'Missing. CSP is the primary defense-in-depth control against XSS and data-injection. No policy means any injected script executes freely.' });
  } else {
    const unsafe = /unsafe-inline|unsafe-eval/i.test(csp);
    const wildcard = /default-src[^;]*\*/i.test(csp);
    add(unsafe || wildcard
      ? { id: 'csp', title: 'Content Security Policy', header: 'Content-Security-Policy', status: 'WARN', severity: 'MEDIUM', value: csp,
          detail: `Present but weakened by ${unsafe ? "'unsafe-inline'/'unsafe-eval'" : ''}${unsafe && wildcard ? ' and ' : ''}${wildcard ? 'a wildcard default-src' : ''}. These largely negate CSP's XSS protection.` }
      : { id: 'csp', title: 'Content Security Policy', header: 'Content-Security-Policy', status: 'PASS', severity: 'INFO', value: csp, detail: 'CSP present without obvious wildcards or unsafe directives.' });
  }

  const xcto = get('x-content-type-options');
  add(xcto && /nosniff/i.test(xcto)
    ? { id: 'xcto', title: 'MIME Sniffing Protection', header: 'X-Content-Type-Options', status: 'PASS', severity: 'INFO', value: xcto, detail: 'nosniff is set.' }
    : { id: 'xcto', title: 'MIME Sniffing Protection', header: 'X-Content-Type-Options', status: 'FAIL', severity: 'MEDIUM', value: xcto || null,
        detail: 'Missing "nosniff". Browsers may MIME-sniff responses and execute non-script content as script.' });

  const xfo = get('x-frame-options');
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  add(xfo || frameAncestors
    ? { id: 'xfo', title: 'Clickjacking Protection', header: 'X-Frame-Options', status: 'PASS', severity: 'INFO', value: xfo || 'via CSP frame-ancestors', detail: 'Framing is restricted.' }
    : { id: 'xfo', title: 'Clickjacking Protection', header: 'X-Frame-Options', status: 'FAIL', severity: 'MEDIUM', value: null,
        detail: 'No X-Frame-Options and no CSP frame-ancestors. The page can be framed by any origin, enabling clickjacking.' });

  const ref = get('referrer-policy');
  add(ref
    ? { id: 'referrer', title: 'Referrer Policy', header: 'Referrer-Policy', status: 'PASS', severity: 'INFO', value: ref, detail: 'Referrer policy is set.' }
    : { id: 'referrer', title: 'Referrer Policy', header: 'Referrer-Policy', status: 'FAIL', severity: 'LOW', value: null,
        detail: 'Missing. Full URLs (which may carry tokens or PII) can leak to third-party destinations via the Referer header.' });

  const pp = get('permissions-policy') || get('feature-policy');
  add(pp
    ? { id: 'permissions', title: 'Permissions Policy', header: 'Permissions-Policy', status: 'PASS', severity: 'INFO', value: pp, detail: 'Browser feature access is constrained.' }
    : { id: 'permissions', title: 'Permissions Policy', header: 'Permissions-Policy', status: 'FAIL', severity: 'LOW', value: null,
        detail: 'Missing. Powerful browser features (camera, microphone, geolocation, etc.) are not explicitly restricted.' });

  const coop = get('cross-origin-opener-policy');
  add(coop
    ? { id: 'coop', title: 'Cross-Origin-Opener-Policy', header: 'Cross-Origin-Opener-Policy', status: 'PASS', severity: 'INFO', value: coop, detail: 'COOP is set.' }
    : { id: 'coop', title: 'Cross-Origin-Opener-Policy', header: 'Cross-Origin-Opener-Policy', status: 'FAIL', severity: 'LOW', value: null,
        detail: 'Missing. Without COOP the page shares a browsing-context group with cross-origin openers, widening side-channel exposure.' });

  const server = get('server');
  const powered = get('x-powered-by');
  const discloses = (s) => s && /\d/.test(s);
  add(discloses(server) || discloses(powered)
    ? { id: 'disclosure', title: 'Software Version Disclosure', header: 'Server / X-Powered-By', status: 'WARN', severity: 'LOW', value: [server, powered].filter(Boolean).join(' · '),
        detail: 'Response advertises software and version, helping an attacker target known CVEs for that exact build.' }
    : { id: 'disclosure', title: 'Software Version Disclosure', header: 'Server / X-Powered-By', status: 'PASS', severity: 'INFO', value: [server, powered].filter(Boolean).join(' · ') || '(not disclosed)', detail: 'No obvious version disclosure.' });

  const setCookie = headers['set-cookie'];
  if (setCookie) {
    const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
    const insecure = cookies.filter((c) => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c));
    add(insecure.length
      ? { id: 'cookies', title: 'Cookie Security Flags', header: 'Set-Cookie', status: 'FAIL', severity: 'MEDIUM', value: `${insecure.length} of ${cookies.length} cookie(s) missing flags`,
          detail: 'One or more Set-Cookie headers are missing Secure, HttpOnly, or SameSite. Session cookies without these are exposed to theft via XSS or transport interception.' }
      : { id: 'cookies', title: 'Cookie Security Flags', header: 'Set-Cookie', status: 'PASS', severity: 'INFO', value: `${cookies.length} cookie(s)`, detail: 'All cookies carry Secure, HttpOnly, and SameSite.' });
  }

  return finalizeScore(findings);
}

function finalizeScore(findings) {
  let score = 100;
  for (const f of findings) if (f.status === 'FAIL' || f.status === 'WARN') score -= SEVERITY_WEIGHT[f.severity] || 0;
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
  return { findings, score, grade };
}

// ── SSRF guard (server only; the CLI scans local targets itself) ─────────────
function validateTarget(raw) {
  let url;
  try { url = new URL(raw); } catch { return { error: 'Enter a valid URL, e.g. https://app.example.com' }; }
  if (!/^https?:$/.test(url.protocol)) return { error: 'Only http and https targets are supported.' };
  const host = url.hostname.toLowerCase();
  const blocked =
    host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan') ||
    host === '0.0.0.0' || host === '::1' || host === '[::1]' ||
    /^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host === '169.254.169.254' || !host.includes('.');
  if (blocked) return { error: 'That target resolves to a private, local, or internal address. Use the downloadable CLI to scan localhost and internal hosts safely.' };
  return { url };
}

// ── Claude ───────────────────────────────────────────────────────────────────
async function callClaude({ apiKey, system, prompt, maxTokens = 4000, effort = 'medium' }) {
  const res = await fetch(ANTHROPIC_API, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({ model: MODEL, max_tokens: maxTokens, output_config: { effort }, system, messages: [{ role: 'user', content: prompt }] }),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    const err = new Error(`Claude API error ${res.status}`);
    err.status = res.status; err.detail = body.slice(0, 500);
    throw err;
  }
  const data = await res.json();
  if (data.stop_reason === 'refusal') return { refusal: true, text: '' };
  const text = (data.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('\n').trim();
  return { refusal: false, text };
}

function headersRemediationPrompt({ finalUrl, profile, findings, score, grade }) {
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  const findingsText = actionable.map((f, i) =>
    `${i + 1}. [${f.severity}] ${f.title} (header: ${f.header})\n   Observed: ${f.value || 'missing'}\n   Issue: ${f.detail}`).join('\n');
  const system =
    'You are the remediation engine for RAC-TesTing, a developer-first security assessment platform. ' +
    'You produce exact, copy-pasteable, code-level fixes — never generic advice and never a CVE list. ' +
    "Assume an authorized assessment of the operator's own target. Output GitHub-flavored Markdown only.";
  const prompt =
`Target: ${finalUrl}
Stack profile declared by the operator: ${profile || 'Generic / unknown'}
Security-header score: ${score}/100 (grade ${grade})

The deterministic scan produced these actionable findings (security RESPONSE HEADERS only):

${findingsText}

Write the remediation report. Requirements:
- Start with a one-paragraph "## Summary" (2-3 sentences, what to fix first and why).
- Then "## Fixes", one "### " subsection per finding, in severity order (CRITICAL > HIGH > MEDIUM > LOW).
- In each fix: one line on impact, then the EXACT configuration to add in a fenced code block for the declared stack "${profile || 'Generic'}". If generic/unknown, give the raw header plus nginx and the likely app-framework config.
- Where CSP is missing, provide a concrete, reasonably strict starter policy and note it must be tuned to the app's real asset origins.
- End with "## Verification": the exact curl command(s) to confirm each header.
- Be precise and concise. No preamble, no marketing, no restating the findings list.`;
  return { system, prompt, actionable };
}

// Kumatanga profile (cli/kumatanga): findings from a LAN scan of an on-prem
// Kumatanga server. Only findings arrive here — never tokens or keys.
function kumatangaRemediationPrompt({ finalUrl, profile, findings, score, grade }) {
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  const clip = (s, n) => String(s || '').slice(0, n);
  const findingsText = actionable.slice(0, 40).map((f, i) =>
    `${i + 1}. [${f.severity}] (${clip(f.module, 20)}) ${clip(f.title, 120)}\n   Observed: ${clip(f.detail, 500)}${f.fix ? `\n   Scanner hint: ${clip(f.fix, 400)}` : ''}`).join('\n');
  const system =
    'You are the remediation engine for RAC-TesTing, a developer-first security assessment platform. ' +
    'The target is Kumatanga, an on-premise end-to-end encrypted chat and mail server (Rust/Axum kt-core behind nginx on Ubuntu 24.04, ' +
    'PostgreSQL, SeaweedFS, nftables firewall, React admin console at /admin/, Tauri desktop and Android clients). ' +
    "Assume an authorized assessment of the operator's own test server. Never suggest weakening end-to-end encryption or escrow controls. " +
    'Output GitHub-flavored Markdown only.';
  const prompt =
`Target: ${finalUrl}
Stack: ${profile || 'Kumatanga on-prem'}
Score: ${score}/100 (grade ${grade})

Findings from the local scanner:

${findingsText}

Write the remediation report:
- "## Summary": 2-3 sentences, what to fix first and why.
- "## Fixes": one "### " per finding in severity order, one line on impact, then the exact change (nginx config, nftables rule, kt-core Rust code, or installer command) in a fenced block.
- "## Verification": the exact command to re-check each fix (curl --cacert, openssl s_client, or "node rac-scan.mjs kumatanga … --only <module>").
- Be precise and concise.`;
  return { system, prompt, actionable };
}


// ── JWT (decode & analyze only — never verifies signatures or cracks secrets) ─
function jwtAnalyze(raw) {
  const token = String(raw || '').trim().replace(/^Bearer\s+/i, '');
  const parts = token.split('.');
  if (parts.length < 2) return { error: 'That does not look like a JWT (expected header.payload[.signature]).' };
  let header, payload;
  try { header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); } catch { return { error: 'Could not decode the JWT header.' }; }
  try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch { return { error: 'Could not decode the JWT payload.' }; }

  const findings = []; const add = (f) => findings.push(f);
  const alg = (header.alg || '').toString();
  if (/^none$/i.test(alg)) add({ title: 'Algorithm "none"', status: 'FAIL', severity: 'CRITICAL', value: alg, detail: 'The token is unsigned (alg=none); anyone can forge valid tokens. The verifier must reject alg=none and pin an expected algorithm.' });
  else if (/^HS/i.test(alg)) add({ title: 'Symmetric signing (HS*)', status: 'WARN', severity: 'MEDIUM', value: alg, detail: 'HMAC shares one secret between signer and verifier; a leaked secret lets anyone forge tokens, and it enables RS256→HS256 algorithm-confusion if the verifier accepts multiple algs. Prefer asymmetric RS256/ES256.' });
  else if (/^(RS|ES|PS)/i.test(alg)) add({ title: 'Asymmetric signing', status: 'PASS', severity: 'INFO', value: alg, detail: 'Asymmetric signing algorithm in use.' });
  else add({ title: 'Unknown algorithm', status: 'WARN', severity: 'MEDIUM', value: alg || '(missing)', detail: 'Unrecognized or missing alg; the verifier must pin an explicit expected algorithm.' });

  const now = Math.floor(Date.now() / 1000);
  if (payload.exp == null) add({ title: 'No expiry (exp)', status: 'FAIL', severity: 'HIGH', value: null, detail: 'No exp claim: the token never expires, so a stolen token is valid forever. Add a short exp.' });
  else {
    const ttl = payload.exp - (payload.iat || now);
    if (payload.exp < now) add({ title: 'Token expiry', status: 'PASS', severity: 'INFO', value: new Date(payload.exp * 1000).toISOString(), detail: 'exp is set (this sample is already expired, which is fine for analysis).' });
    else if (ttl > 86400) add({ title: 'Long-lived token', status: 'WARN', severity: 'MEDIUM', value: `~${Math.round(ttl / 3600)}h`, detail: 'Lifetime exceeds 24h; long-lived access tokens widen the theft window. Use short-lived access tokens plus refresh tokens.' });
    else add({ title: 'Token expiry', status: 'PASS', severity: 'INFO', value: new Date(payload.exp * 1000).toISOString(), detail: 'Reasonable expiry set.' });
  }
  if (payload.iat == null) add({ title: 'No issued-at (iat)', status: 'WARN', severity: 'LOW', value: null, detail: 'No iat claim; harder to reason about token age and revocation windows.' });

  const keys = Object.keys(payload);
  const sensitive = keys.filter((k) => /pass|secret|ssn|social|credit|card|cvv|dob|birth|phone|addr|token|api[-_]?key/i.test(k));
  if (sensitive.length) add({ title: 'Sensitive data in payload', status: 'FAIL', severity: 'MEDIUM', value: sensitive.join(', '), detail: 'JWT payloads are base64, NOT encrypted — readable by anyone holding the token. Remove sensitive claims; keep only non-sensitive identifiers.' });

  const graded = finalizeScore(findings);
  return { ...graded, header: { alg, typ: header.typ || null, kid: header.kid || null }, payloadClaims: keys, signaturePresent: parts.length === 3 && !!parts[2] };
}

function jwtRemediationPrompt({ profile, findings, score, grade, header }) {
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  const text = actionable.map((f, i) => `${i + 1}. [${f.severity}] ${f.title}: ${f.detail}`).join('\n');
  const system = 'You are the JWT remediation engine for RAC-TesTing. Give exact, copy-pasteable, code-level fixes for the operator\'s stack. No CVE lists, no generic advice. Output GitHub-flavored Markdown.';
  const prompt =
`Stack: ${profile || 'Generic / unknown'}
JWT header alg: ${header.alg || '(missing)'} (score ${score}/100, grade ${grade})

Actionable findings from decoding the token (signature NOT verified):
${text || '(none — configuration looks sound)'}

Write a remediation report: "## Summary" (2-3 sentences), then "## Fixes" with one "### " per finding in severity order — each with impact and the exact code for ${profile || 'the likely stack'} (e.g. verifier config that pins the algorithm and rejects alg=none, RS256/ES256 migration, short exp + refresh tokens, secret rotation, removing sensitive claims). End with "## Verification" (how to confirm). Concise, no preamble.`;
  return { system, prompt, actionable };
}

// ── TLS (non-invasive single handshake) ──────────────────────────────────────
function tlsProbe(host, port = 443, timeoutMs = 10000) {
  const tls = require('node:tls');
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; try { socket.destroy(); } catch {} resolve(v); } };
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] }, () => {
      const cert = socket.getPeerCertificate(true) || {};
      finish({ ok: true, protocol: socket.getProtocol(), cipher: socket.getCipher() || {}, authorized: socket.authorized, authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        cert: { subject: cert.subject || null, issuer: cert.issuer || null, valid_from: cert.valid_from || null, valid_to: cert.valid_to || null, subjectaltname: cert.subjectaltname || null } });
    });
    socket.setTimeout(timeoutMs, () => finish({ ok: false, error: 'TLS handshake timed out.' }));
    socket.on('error', (e) => finish({ ok: false, error: e.message }));
  });
}

function tlsAnalyze(info, host) {
  const findings = []; const add = (f) => findings.push(f);
  const proto = info.protocol || '';
  if (/TLSv1(\.1)?$/.test(proto) || proto === 'TLSv1' || proto === 'TLSv1.1' || /SSL/.test(proto))
    add({ title: 'TLS protocol version', status: 'FAIL', severity: 'HIGH', value: proto, detail: `${proto} is deprecated and vulnerable. Disable everything below TLS 1.2.` });
  else if (proto === 'TLSv1.2') add({ title: 'TLS protocol version', status: 'WARN', severity: 'LOW', value: proto, detail: 'TLS 1.2 is acceptable; enable TLS 1.3 as well for better security and performance.' });
  else if (proto === 'TLSv1.3') add({ title: 'TLS protocol version', status: 'PASS', severity: 'INFO', value: proto, detail: 'Negotiated TLS 1.3.' });
  else add({ title: 'TLS protocol version', status: 'WARN', severity: 'LOW', value: proto || '(unknown)', detail: 'Could not determine the negotiated protocol.' });

  const cipherName = (info.cipher && (info.cipher.name || info.cipher.standardName)) || '';
  if (/RC4|3DES|DES|NULL|EXPORT|MD5|_CBC_/i.test(cipherName)) add({ title: 'Cipher suite', status: 'FAIL', severity: 'HIGH', value: cipherName, detail: 'Weak/legacy cipher negotiated. Restrict to modern AEAD suites (AES-GCM, CHACHA20-POLY1305).' });
  else if (cipherName) add({ title: 'Cipher suite', status: 'PASS', severity: 'INFO', value: cipherName, detail: 'Modern cipher negotiated.' });

  const vt = info.cert && info.cert.valid_to ? new Date(info.cert.valid_to) : null;
  if (vt && !isNaN(vt)) {
    const days = Math.round((vt - Date.now()) / 86400000);
    if (days < 0) add({ title: 'Certificate validity', status: 'FAIL', severity: 'HIGH', value: info.cert.valid_to, detail: 'The certificate has expired; browsers will block the site.' });
    else if (days < 21) add({ title: 'Certificate validity', status: 'WARN', severity: 'MEDIUM', value: `${days} days left (${info.cert.valid_to})`, detail: 'Certificate expires soon. Automate renewal (e.g. ACME/Let\'s Encrypt) so it never lapses.' });
    else add({ title: 'Certificate validity', status: 'PASS', severity: 'INFO', value: `${days} days left`, detail: 'Certificate is valid.' });
  }
  if (info.authorized === false && info.authorizationError) add({ title: 'Certificate trust', status: 'WARN', severity: 'MEDIUM', value: info.authorizationError, detail: `Certificate did not validate against public trust (${info.authorizationError}). Fine for internal CAs; for public sites, serve a chain trusted by browsers.` });

  return finalizeScore(findings);
}

function tlsRemediationPrompt({ host, profile, info, findings, score, grade }) {
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  const text = actionable.map((f, i) => `${i + 1}. [${f.severity}] ${f.title}: observed ${f.value || 'n/a'} — ${f.detail}`).join('\n');
  const system = 'You are the TLS/encryption remediation engine for RAC-TesTing. Give exact server/config-level fixes for the operator\'s stack. No CVE lists. Output GitHub-flavored Markdown.';
  const prompt =
`Host: ${host}
Stack/server profile: ${profile || 'Generic / unknown'}
Negotiated: protocol ${info.protocol || '?'}, cipher ${(info.cipher && info.cipher.name) || '?'} (score ${score}/100, grade ${grade})

Actionable findings:
${text || '(none — configuration looks sound; still suggest hardening + HSTS)'}

Write "## Summary", then "## Fixes" (one "### " per finding, severity order, with the exact config for ${profile || 'nginx and the likely server'} to enforce TLS 1.2+/1.3, modern AEAD cipher suites, OCSP stapling, and automated cert renewal), then "## Verification" (exact openssl/curl/testssl commands). Concise, no preamble.`;
  return { system, prompt, actionable };
}

// ── Generic evidence-based assessment (compliance + invasive modules) ─────────
const ASSESS_MODULES = {
  compliance:  { label: 'Compliance Audit', focus: 'map the described system to the selected compliance framework, identify which controls are met vs. gaps, and give concrete, technical remediation per gap' },
  authentication: { label: 'Authentication', focus: 'authentication security: password policy, credential storage (hashing), brute-force/lockout, MFA, session issuance, account recovery flows' },
  rbac: { label: 'RBAC / Authorization', focus: 'authorization and access control: role/permission model, privilege escalation paths, horizontal access (IDOR/BOLA), default-deny enforcement' },
  api: { label: 'API Security', focus: 'the OWASP API Top 10: BOLA/BFLA, mass assignment, excessive data exposure, rate limiting, input validation, auth on every endpoint' },
  session: { label: 'Session Management', focus: 'session security: token/cookie attributes, fixation, idle/absolute timeout, invalidation on logout, concurrent-session control' },
  ferpa: { label: 'FERPA / Data Privacy', focus: 'student/user PII handling: data minimization, access controls, consent, retention/deletion, encryption at rest, audit logging (FERPA/COPPA where relevant)' },
  sqli: { label: 'SQL Injection', focus: 'SQL injection exposure in the supplied code/queries: raw or string-concatenated queries, ORM misuse, missing parameterization, second-order injection, and least-privilege database accounts' },
  xss: { label: 'XSS / CSRF', focus: 'cross-site scripting and CSRF in the supplied code: unsafe sinks (innerHTML, dangerouslySetInnerHTML, document.write), output encoding/escaping, template auto-escaping, CSP, CSRF tokens and SameSite cookies' },
};

function assessPrompt({ module, framework, evidence, context }) {
  const m = ASSESS_MODULES[module];
  const system =
    `You are the ${m.label} assessment engine for RAC-TesTing, a developer-first, authorized security-assessment platform. ` +
    'You assess the operator\'s OWN system from the evidence they provide (configuration, code, or description) and produce developer-grade, code-level remediation — not generic checklists, not attack instructions. ' +
    'If evidence is thin, state what you assumed and what to provide for a deeper assessment. ' +
    'Output GitHub-flavored Markdown. The VERY FIRST line must be exactly: SCORE: <0-100>/100 (<A|B|C|D|F>) and nothing else on that line.';
  const prompt =
`Assessment focus: ${m.focus}.
${module === 'compliance' && framework ? `Compliance framework: ${framework}.\n` : ''}${context ? `Operator context: ${context}\n` : ''}
Evidence supplied by the operator (config / code / description of their own system):
"""
${evidence}
"""
After the SCORE line, structure: "## Summary" (2-3 sentences, biggest risk first), "## Findings" (one "### [SEVERITY] <title>" per issue, severity order; each with why it matters and a "Fix:" containing exact config/code), and "## Next steps" (what evidence to add for a deeper pass). Find real issues; don't invent. No preamble, no marketing.`;
  return { system, prompt };
}

module.exports = {
  kumatangaRemediationPrompt,
  MODEL, SEVERITY_WEIGHT, analyzeHeaders, finalizeScore, validateTarget, callClaude, headersRemediationPrompt,
  jwtAnalyze, jwtRemediationPrompt, tlsProbe, tlsAnalyze, tlsRemediationPrompt, ASSESS_MODULES, assessPrompt,
};
