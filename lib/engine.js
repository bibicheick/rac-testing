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

module.exports = { MODEL, SEVERITY_WEIGHT, analyzeHeaders, finalizeScore, validateTarget, callClaude, headersRemediationPrompt, kumatangaRemediationPrompt };
