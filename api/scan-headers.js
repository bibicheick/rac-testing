// RAC-TesTing — Scanner Engine
// Module 08: Security Headers
//
// Authorized-assessment only. This endpoint performs a single, non-invasive
// HTTP GET against a target the operator has attested they own or are
// permitted to test, reads the HTTP RESPONSE HEADERS, grades them against a
// deterministic rule set, and then uses Claude as the reasoning engine to
// produce developer-grade, code-level remediation tailored to the stack.
//
// It never sends payloads, never probes parameters, never attacks. It is the
// equivalent of a browser visiting the page once. More invasive modules
// (injection, auth, RBAC) will require stronger target verification than the
// attestation used here.
//
// SECURITY: The Claude API key lives only in the ANTHROPIC_API_KEY server
// environment variable and is never exposed to the browser.

'use strict';

const ANTHROPIC_API = 'https://api.anthropic.com/v1/messages';
const MODEL = 'claude-opus-5-5';

// Vercel function configuration — give Claude room to reason.
module.exports.config = { maxDuration: 60 };

// ── Deterministic header rule set ────────────────────────────────────────────
// weight is subtracted from a 100 starting score when the check fails.
const SEVERITY_WEIGHT = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 };

function analyzeHeaders(headers, finalUrl) {
  const get = (name) => headers[name.toLowerCase()];
  const isHttps = finalUrl.startsWith('https://');
  const findings = [];

  const add = (f) => findings.push(f);

  // 1. HSTS
  const hsts = get('strict-transport-security');
  if (!isHttps) {
    add({ id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security',
      status: 'FAIL', severity: 'HIGH', value: null,
      detail: 'Target is served over HTTP (or redirected to HTTP); HSTS cannot protect the connection and traffic is interceptable.' });
  } else if (!hsts) {
    add({ id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security',
      status: 'FAIL', severity: 'HIGH', value: null,
      detail: 'Missing. Browsers will allow the first request over HTTP, exposing users to SSL-stripping and downgrade attacks.' });
  } else {
    const maxAge = (hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1];
    const weak = !maxAge || Number(maxAge) < 15552000; // < 180 days
    const noSub = !/includeSubDomains/i.test(hsts);
    if (weak || noSub) {
      add({ id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security',
        status: 'WARN', severity: 'LOW', value: hsts,
        detail: `Present but weak: ${weak ? 'max-age is below 180 days. ' : ''}${noSub ? 'includeSubDomains is not set. ' : ''}Consider max-age=31536000; includeSubDomains; preload.` });
    } else {
      add({ id: 'hsts', title: 'HTTP Strict Transport Security', header: 'Strict-Transport-Security',
        status: 'PASS', severity: 'INFO', value: hsts, detail: 'Strong HSTS policy present.' });
    }
  }

  // 2. Content-Security-Policy
  const csp = get('content-security-policy');
  if (!csp) {
    add({ id: 'csp', title: 'Content Security Policy', header: 'Content-Security-Policy',
      status: 'FAIL', severity: 'HIGH', value: null,
      detail: 'Missing. CSP is the primary defense-in-depth control against XSS and data-injection. No policy means any injected script executes freely.' });
  } else {
    const unsafe = /unsafe-inline|unsafe-eval/i.test(csp);
    const wildcard = /default-src[^;]*\*/i.test(csp);
    if (unsafe || wildcard) {
      add({ id: 'csp', title: 'Content Security Policy', header: 'Content-Security-Policy',
        status: 'WARN', severity: 'MEDIUM', value: csp,
        detail: `Present but weakened by ${unsafe ? "'unsafe-inline'/'unsafe-eval'" : ''}${unsafe && wildcard ? ' and ' : ''}${wildcard ? 'a wildcard default-src' : ''}. These largely negate CSP's XSS protection.` });
    } else {
      add({ id: 'csp', title: 'Content Security Policy', header: 'Content-Security-Policy',
        status: 'PASS', severity: 'INFO', value: csp, detail: 'CSP present without obvious wildcards or unsafe directives.' });
    }
  }

  // 3. X-Content-Type-Options
  const xcto = get('x-content-type-options');
  add(xcto && /nosniff/i.test(xcto)
    ? { id: 'xcto', title: 'MIME Sniffing Protection', header: 'X-Content-Type-Options', status: 'PASS', severity: 'INFO', value: xcto, detail: 'nosniff is set.' }
    : { id: 'xcto', title: 'MIME Sniffing Protection', header: 'X-Content-Type-Options', status: 'FAIL', severity: 'MEDIUM', value: xcto || null,
        detail: 'Missing "nosniff". Browsers may MIME-sniff responses and execute non-script content as script.' });

  // 4. Clickjacking — X-Frame-Options or CSP frame-ancestors
  const xfo = get('x-frame-options');
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  add(xfo || frameAncestors
    ? { id: 'xfo', title: 'Clickjacking Protection', header: 'X-Frame-Options', status: 'PASS', severity: 'INFO', value: xfo || 'via CSP frame-ancestors', detail: 'Framing is restricted.' }
    : { id: 'xfo', title: 'Clickjacking Protection', header: 'X-Frame-Options', status: 'FAIL', severity: 'MEDIUM', value: null,
        detail: 'No X-Frame-Options and no CSP frame-ancestors. The page can be framed by any origin, enabling clickjacking.' });

  // 5. Referrer-Policy
  const ref = get('referrer-policy');
  add(ref
    ? { id: 'referrer', title: 'Referrer Policy', header: 'Referrer-Policy', status: 'PASS', severity: 'INFO', value: ref, detail: 'Referrer policy is set.' }
    : { id: 'referrer', title: 'Referrer Policy', header: 'Referrer-Policy', status: 'FAIL', severity: 'LOW', value: null,
        detail: 'Missing. Full URLs (which may carry tokens or PII) can leak to third-party destinations via the Referer header.' });

  // 6. Permissions-Policy
  const pp = get('permissions-policy') || get('feature-policy');
  add(pp
    ? { id: 'permissions', title: 'Permissions Policy', header: 'Permissions-Policy', status: 'PASS', severity: 'INFO', value: pp, detail: 'Browser feature access is constrained.' }
    : { id: 'permissions', title: 'Permissions Policy', header: 'Permissions-Policy', status: 'FAIL', severity: 'LOW', value: null,
        detail: 'Missing. Powerful browser features (camera, microphone, geolocation, etc.) are not explicitly restricted.' });

  // 7. Cross-Origin-Opener-Policy
  const coop = get('cross-origin-opener-policy');
  add(coop
    ? { id: 'coop', title: 'Cross-Origin-Opener-Policy', header: 'Cross-Origin-Opener-Policy', status: 'PASS', severity: 'INFO', value: coop, detail: 'COOP is set.' }
    : { id: 'coop', title: 'Cross-Origin-Opener-Policy', header: 'Cross-Origin-Opener-Policy', status: 'FAIL', severity: 'LOW', value: null,
        detail: 'Missing. Without COOP the page shares a browsing-context group with cross-origin openers, widening side-channel exposure.' });

  // 8. Server / version disclosure
  const server = get('server');
  const powered = get('x-powered-by');
  const discloses = (s) => s && /\d/.test(s);
  if (discloses(server) || discloses(powered)) {
    add({ id: 'disclosure', title: 'Software Version Disclosure', header: 'Server / X-Powered-By', status: 'WARN', severity: 'LOW',
      value: [server, powered].filter(Boolean).join(' · '),
      detail: 'Response advertises software and version, helping an attacker target known CVEs for that exact build.' });
  } else {
    add({ id: 'disclosure', title: 'Software Version Disclosure', header: 'Server / X-Powered-By', status: 'PASS', severity: 'INFO',
      value: [server, powered].filter(Boolean).join(' · ') || '(not disclosed)', detail: 'No obvious version disclosure.' });
  }

  // 9. Cookie flags
  const setCookie = headers['set-cookie'];
  if (setCookie) {
    const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
    const insecure = cookies.filter((c) => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c));
    if (insecure.length) {
      add({ id: 'cookies', title: 'Cookie Security Flags', header: 'Set-Cookie', status: 'FAIL', severity: 'MEDIUM',
        value: `${insecure.length} of ${cookies.length} cookie(s) missing flags`,
        detail: 'One or more Set-Cookie headers are missing Secure, HttpOnly, or SameSite. Session cookies without these are exposed to theft via XSS or transport interception.' });
    } else {
      add({ id: 'cookies', title: 'Cookie Security Flags', header: 'Set-Cookie', status: 'PASS', severity: 'INFO',
        value: `${cookies.length} cookie(s)`, detail: 'All cookies carry Secure, HttpOnly, and SameSite.' });
    }
  }

  // Score
  let score = 100;
  for (const f of findings) {
    if (f.status === 'FAIL' || f.status === 'WARN') score -= SEVERITY_WEIGHT[f.severity] || 0;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';

  return { findings, score, grade };
}

// ── SSRF guard ───────────────────────────────────────────────────────────────
function validateTarget(raw) {
  let url;
  try { url = new URL(raw); } catch { return { error: 'Enter a valid URL, e.g. https://app.example.com' }; }
  if (!/^https?:$/.test(url.protocol)) return { error: 'Only http and https targets are supported.' };
  const host = url.hostname.toLowerCase();
  const blocked =
    host === 'localhost' || host.endsWith('.localhost') ||
    host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan') ||
    host === '0.0.0.0' || host === '::1' || host === '[::1]' ||
    /^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host === '169.254.169.254' || // cloud metadata
    !host.includes('.'); // single-label / intranet names
  if (blocked) return { error: 'That target resolves to a private, local, or internal address and cannot be scanned.' };
  return { url };
}

// ── Claude remediation ───────────────────────────────────────────────────────
async function generateRemediation({ finalUrl, profile, findings, score, grade, apiKey }) {
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  if (!actionable.length) {
    return '## No remediation required\n\nAll evaluated security-header controls passed. Keep the policies under version control and re-scan after any infrastructure change.';
  }

  const findingsText = actionable.map((f, i) =>
    `${i + 1}. [${f.severity}] ${f.title} (header: ${f.header})\n   Observed: ${f.value || 'missing'}\n   Issue: ${f.detail}`
  ).join('\n');

  const system =
    'You are the remediation engine for RAC-TesTing, a developer-first security assessment platform. ' +
    'You produce exact, copy-pasteable, code-level fixes — never generic advice and never a CVE list. ' +
    'Assume an authorized assessment of the operator\'s own target. Output GitHub-flavored Markdown only.';

  const prompt =
`Target: ${finalUrl}
Stack profile declared by the operator: ${profile || 'Generic / unknown'}
Security-header score: ${score}/100 (grade ${grade})

The deterministic scan produced these actionable findings (security RESPONSE HEADERS only):

${findingsText}

Write the remediation report. Requirements:
- Start with a one-paragraph "## Summary" (2-3 sentences, plain language, what to fix first and why).
- Then "## Fixes", with one "### " subsection per finding above, in severity order (CRITICAL > HIGH > MEDIUM > LOW).
- In each fix: one line on impact, then the EXACT configuration to add, in a fenced code block, for the declared stack "${profile || 'Generic'}". If the stack is generic/unknown, give the raw header plus the two most likely server configs (nginx and the app framework).
- Where a Content-Security-Policy is missing, provide a concrete, reasonably strict starter policy (not just "add a CSP") and note it must be tuned to the app's real asset origins.
- End with "## Verification": the exact curl command(s) to confirm each header is now present.
- Be precise and concise. No preamble, no marketing, no restating the findings list.`;

  const res = await fetch(ANTHROPIC_API, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: MODEL,
      max_tokens: 4000,
      output_config: { effort: 'medium' },
      system,
      messages: [{ role: 'user', content: prompt }],
    }),
  });

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    const err = new Error(`Claude API error ${res.status}`);
    err.detail = body.slice(0, 500);
    err.status = res.status;
    throw err;
  }

  const data = await res.json();
  if (data.stop_reason === 'refusal') {
    return '## Remediation unavailable\n\nThe reasoning engine declined to generate remediation for this request. Re-run the scan, and if it persists, contact support.';
  }
  const text = (data.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('\n').trim();
  return text || '## Remediation unavailable\n\nThe reasoning engine returned no content. Please re-run the scan.';
}

// ── Handler ──────────────────────────────────────────────────────────────────
module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');

  if (req.method !== 'POST') {
    res.statusCode = 405;
    return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' }));
  }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    res.statusCode = 503;
    return res.end(JSON.stringify({ error: 'Scanner backend is not configured yet: the ANTHROPIC_API_KEY environment variable is not set.' }));
  }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};

  const { target, authorized, profile } = body;

  if (authorized !== true) {
    res.statusCode = 403;
    return res.end(JSON.stringify({ error: 'You must confirm you own or are authorized to test this target before scanning.' }));
  }

  const { url, error } = validateTarget(String(target || ''));
  if (error) {
    res.statusCode = 400;
    return res.end(JSON.stringify({ error }));
  }

  // Fetch target headers (single, non-invasive GET).
  let finalUrl, headers, httpStatus;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const resp = await fetch(url.toString(), {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'user-agent': 'RAC-TesTing-Scanner/1.0 (+security-headers; authorized assessment)' },
    });
    clearTimeout(timer);
    finalUrl = resp.url || url.toString();
    httpStatus = resp.status;
    headers = {};
    resp.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    // getSetCookie() preserves multiple Set-Cookie headers where supported.
    if (typeof resp.headers.getSetCookie === 'function') {
      const sc = resp.headers.getSetCookie();
      if (sc && sc.length) headers['set-cookie'] = sc;
    }
  } catch (e) {
    res.statusCode = 502;
    return res.end(JSON.stringify({ error: `Could not reach the target: ${e.name === 'AbortError' ? 'the request timed out.' : e.message}` }));
  }

  const { findings, score, grade } = analyzeHeaders(headers, finalUrl);

  let remediation, engineError = null;
  try {
    remediation = await generateRemediation({ finalUrl, profile, findings, score, grade, apiKey });
  } catch (e) {
    engineError = e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.';
    remediation = `## Remediation engine unavailable\n\n${engineError} The deterministic findings above are complete; re-run the scan to retry AI remediation.`;
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({
    module: 'security-headers',
    target: url.toString(),
    finalUrl,
    httpStatus,
    profile: profile || 'Generic / unknown',
    scannedAt: new Date().toISOString(),
    score,
    grade,
    findings,
    remediation,
    engine: engineError ? null : MODEL,
  }));
};
