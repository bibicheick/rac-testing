// RAC-TesTing — Scanner Engine · remediation endpoint.
//
// Decoupled remediation: a client-side scanner (the downloadable CLI, which can
// reach localhost and internal hosts) does the probing locally and uploads only
// its FINDINGS here. The Claude API key stays server-side; the operator's machine
// never holds it. This endpoint performs no network probing of its own.

'use strict';

const { finalizeScore, callClaude, headersRemediationPrompt, kumatangaRemediationPrompt, MODEL } = require('../lib/engine');

module.exports.config = { maxDuration: 60 };

const SUPPORTED = { 'security-headers': headersRemediationPrompt, kumatanga: kumatangaRemediationPrompt };

module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');

  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' })); }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) { res.statusCode = 503; return res.end(JSON.stringify({ error: 'Remediation backend is not configured: ANTHROPIC_API_KEY is not set.' })); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};
  const { module: moduleName, findings, profile, target, authorized } = body;

  if (authorized !== true) { res.statusCode = 403; return res.end(JSON.stringify({ error: 'The scan must carry an authorization attestation.' })); }
  if (!SUPPORTED[moduleName]) { res.statusCode = 400; return res.end(JSON.stringify({ error: `Unsupported module: ${moduleName}. Supported: ${Object.keys(SUPPORTED).join(', ')}.` })); }
  if (!Array.isArray(findings) || !findings.length) { res.statusCode = 400; return res.end(JSON.stringify({ error: 'No findings supplied.' })); }

  // Recompute score server-side; don't trust client-supplied numbers.
  const graded = finalizeScore(findings.map((f) => ({ status: f.status, severity: f.severity, ...f })));
  const promptBuilder = SUPPORTED[moduleName];
  const { system, prompt, actionable } = promptBuilder({ finalUrl: target || '(local target)', profile, findings: graded.findings, score: graded.score, grade: graded.grade });

  if (!actionable.length) {
    res.statusCode = 200;
    return res.end(JSON.stringify({ module: moduleName, target: target || null, score: graded.score, grade: graded.grade,
      remediation: '## No remediation required\n\nAll evaluated controls passed.', engine: MODEL }));
  }

  let remediation, engine = MODEL;
  try {
    const out = await callClaude({ apiKey, system, prompt });
    remediation = out.refusal ? '## Remediation unavailable\n\nThe reasoning engine declined this request.' : (out.text || '## Remediation unavailable\n\nNo content returned.');
    if (out.refusal) engine = null;
  } catch (e) {
    engine = null;
    remediation = `## Remediation engine unavailable\n\n${e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.'} Your local findings are complete; retry to generate AI fixes.`;
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({ module: moduleName, target: target || null, score: graded.score, grade: graded.grade, remediation, engine }));
};
