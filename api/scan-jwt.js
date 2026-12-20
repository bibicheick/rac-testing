// RAC-TesTing — Scanner Engine · Module 02: JWT Security.
// Decodes a JWT the operator supplies (base64 only — never verifies the
// signature, never attempts to crack the secret), grades the header/claims, and
// uses Claude for code-level remediation. The token is not logged or stored.

'use strict';

const { jwtAnalyze, jwtRemediationPrompt, callClaude, MODEL } = require('../lib/engine');

module.exports.config = { maxDuration: 60 };

module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');
  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' })); }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) { res.statusCode = 503; return res.end(JSON.stringify({ error: 'Scanner backend is not configured yet: ANTHROPIC_API_KEY is not set.' })); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};
  const { token, profile, authorized } = body;
  if (authorized !== true) { res.statusCode = 403; return res.end(JSON.stringify({ error: 'You must confirm this token is yours or that you are authorized to assess it.' })); }

  const result = jwtAnalyze(token);
  if (result.error) { res.statusCode = 400; return res.end(JSON.stringify({ error: result.error })); }

  const { findings, score, grade, header, payloadClaims, signaturePresent } = result;
  let remediation, engine = MODEL;
  const actionable = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  if (!actionable.length) {
    remediation = '## No remediation required\n\nThe token\'s header and claims look sound. Ensure the verifier still pins the expected algorithm and validates exp/iss/aud server-side.';
  } else {
    try {
      const { system, prompt } = jwtRemediationPrompt({ profile, findings, score, grade, header });
      const out = await callClaude({ apiKey, system, prompt });
      remediation = out.refusal ? '## Remediation unavailable\n\nThe reasoning engine declined this request.' : (out.text || '## Remediation unavailable\n\nNo content returned.');
      if (out.refusal) engine = null;
    } catch (e) { engine = null; remediation = `## Remediation engine unavailable\n\n${e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.'} The findings above are complete; re-run to retry.`; }
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({ module: 'jwt', scannedAt: new Date().toISOString(), profile: profile || 'Generic / unknown',
    score, grade, header, payloadClaims, signaturePresent, findings, remediation, engine }));
};
