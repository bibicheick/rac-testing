// RAC-TesTing — Scanner Engine · Module 10: Encryption / TLS.
// Performs a single, non-invasive TLS handshake to the target, reads the
// negotiated protocol, cipher and certificate, grades them, and uses Claude for
// server-config remediation. No attack, no enumeration flooding.
// Use the CLI for localhost / internal hosts (the SSRF guard blocks them here).

'use strict';

const { validateTarget, tlsProbe, tlsAnalyze, tlsRemediationPrompt, callClaude, MODEL } = require('../lib/engine');

module.exports.config = { maxDuration: 60 };

module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');
  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' })); }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) { res.statusCode = 503; return res.end(JSON.stringify({ error: 'Scanner backend is not configured yet: ANTHROPIC_API_KEY is not set.' })); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};
  const { target, profile, authorized } = body;
  if (authorized !== true) { res.statusCode = 403; return res.end(JSON.stringify({ error: 'You must confirm you own or are authorized to test this target before scanning.' })); }

  // Accept a bare host or a URL; validate through the SSRF guard.
  const raw = String(target || '').trim();
  const { url, error } = validateTarget(/^https?:\/\//.test(raw) ? raw : `https://${raw}`);
  if (error) { res.statusCode = 400; return res.end(JSON.stringify({ error })); }
  const host = url.hostname;
  const port = url.port ? Number(url.port) : 443;

  const info = await tlsProbe(host, port);
  if (!info.ok) { res.statusCode = 502; return res.end(JSON.stringify({ error: `TLS handshake failed: ${info.error}` })); }

  const { findings, score, grade } = tlsAnalyze(info, host);
  let remediation, engine = MODEL;
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  if (!actionable.length) {
    remediation = '## No remediation required\n\nTLS configuration looks strong. Keep auto-renewal on and re-scan after any server/load-balancer change.';
  } else {
    try {
      const { system, prompt } = tlsRemediationPrompt({ host, profile, info, findings, score, grade });
      const out = await callClaude({ apiKey, system, prompt });
      remediation = out.refusal ? '## Remediation unavailable\n\nThe reasoning engine declined this request.' : (out.text || '## Remediation unavailable\n\nNo content returned.');
      if (out.refusal) engine = null;
    } catch (e) { engine = null; remediation = `## Remediation engine unavailable\n\n${e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.'} The findings above are complete; re-run to retry.`; }
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({ module: 'tls', host, port, scannedAt: new Date().toISOString(), profile: profile || 'Generic / unknown',
    protocol: info.protocol, cipher: (info.cipher && info.cipher.name) || null,
    certValidTo: (info.cert && info.cert.valid_to) || null, certIssuer: (info.cert && info.cert.issuer && (info.cert.issuer.O || info.cert.issuer.CN)) || null,
    score, grade, findings, remediation, engine }));
};
