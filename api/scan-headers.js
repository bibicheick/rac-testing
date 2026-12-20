// RAC-TesTing — Scanner Engine · Module 08: Security Headers (hosted/remote)
//
// Authorized-assessment only. Performs a single, non-invasive HTTP GET against a
// target the operator has attested they own or are permitted to test, reads the
// response headers, grades them deterministically, and uses Claude to produce
// developer-grade, code-level remediation. Never sends payloads, never attacks.
// The Claude API key lives only in ANTHROPIC_API_KEY and never reaches the browser.
//
// To scan localhost / internal hosts, use the downloadable CLI (see /cli).

'use strict';

const { analyzeHeaders, validateTarget, callClaude, headersRemediationPrompt, MODEL } = require('../lib/engine');

module.exports.config = { maxDuration: 60 };

module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');

  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' })); }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) { res.statusCode = 503; return res.end(JSON.stringify({ error: 'Scanner backend is not configured yet: the ANTHROPIC_API_KEY environment variable is not set.' })); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};
  const { target, authorized, profile } = body;

  if (authorized !== true) { res.statusCode = 403; return res.end(JSON.stringify({ error: 'You must confirm you own or are authorized to test this target before scanning.' })); }

  const { url, error } = validateTarget(String(target || ''));
  if (error) { res.statusCode = 400; return res.end(JSON.stringify({ error })); }

  let finalUrl, headers, httpStatus;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const resp = await fetch(url.toString(), {
      method: 'GET', redirect: 'follow', signal: controller.signal,
      headers: { 'user-agent': 'RAC-TesTing-Scanner/1.0 (+security-headers; authorized assessment)' },
    });
    clearTimeout(timer);
    finalUrl = resp.url || url.toString();
    httpStatus = resp.status;
    headers = {};
    resp.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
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
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  if (!actionable.length) {
    remediation = '## No remediation required\n\nAll evaluated security-header controls passed. Keep the policies under version control and re-scan after any infrastructure change.';
  } else {
    try {
      const { system, prompt } = headersRemediationPrompt({ finalUrl, profile, findings, score, grade });
      const out = await callClaude({ apiKey, system, prompt });
      remediation = out.refusal
        ? '## Remediation unavailable\n\nThe reasoning engine declined to generate remediation for this request.'
        : (out.text || '## Remediation unavailable\n\nThe reasoning engine returned no content. Please re-run the scan.');
    } catch (e) {
      engineError = e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.';
      remediation = `## Remediation engine unavailable\n\n${engineError} The deterministic findings above are complete; re-run the scan to retry AI remediation.`;
    }
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({
    module: 'security-headers', target: url.toString(), finalUrl, httpStatus,
    profile: profile || 'Generic / unknown', scannedAt: new Date().toISOString(),
    score, grade, findings, remediation, engine: engineError ? null : MODEL,
  }));
};
