// RAC-TesTing — Scanner Engine · evidence-based assessment modules.
// Powers Compliance Audit and the authorization/behavioral modules
// (Authentication, RBAC, API Security, Session Management, FERPA/Data Privacy).
//
// These are DEFENSIVE, authorized assessments: the operator supplies evidence
// about their OWN system (configuration, code, or a description) and Claude
// identifies real weaknesses with code-level remediation. It does NOT fire attack
// payloads, fuzz, or probe third-party targets — nothing is executed or sent
// anywhere but the model. The API key stays server-side.

'use strict';

const { ASSESS_MODULES, assessPrompt, callClaude, MODEL } = require('../lib/engine');

module.exports.config = { maxDuration: 60 };

const MAX_EVIDENCE = 60000;

module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');
  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' })); }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) { res.statusCode = 503; return res.end(JSON.stringify({ error: 'Scanner backend is not configured yet: ANTHROPIC_API_KEY is not set.' })); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};
  let { module: moduleName, framework, evidence, context, authorized } = body;

  if (authorized !== true) { res.statusCode = 403; return res.end(JSON.stringify({ error: 'You must confirm this is your own system or that you are authorized to assess it.' })); }
  if (!ASSESS_MODULES[moduleName]) { res.statusCode = 400; return res.end(JSON.stringify({ error: `Unknown module: ${moduleName}. Supported: ${Object.keys(ASSESS_MODULES).join(', ')}.` })); }
  evidence = String(evidence || '');
  if (!evidence.trim()) { res.statusCode = 400; return res.end(JSON.stringify({ error: 'Provide some evidence (configuration, code, or a description of your system) to assess.' })); }
  let truncated = false;
  if (evidence.length > MAX_EVIDENCE) { evidence = evidence.slice(0, MAX_EVIDENCE); truncated = true; }

  const { system, prompt } = assessPrompt({ module: moduleName, framework, evidence, context });
  let report, score = null, grade = null, engine = MODEL;
  try {
    const out = await callClaude({ apiKey, system, prompt, maxTokens: 6000, effort: 'medium' });
    if (out.refusal) { res.statusCode = 200; return res.end(JSON.stringify({ module: moduleName, engine: null, report: '## Assessment unavailable\n\nThe reasoning engine declined this request. Ensure the submission is your own authorized system.' })); }
    report = out.text || '';
    const m = report.match(/^\s*SCORE:\s*(\d{1,3})\s*\/\s*100\s*\(([A-F])\)\s*/i);
    if (m) { score = Math.max(0, Math.min(100, Number(m[1]))); grade = m[2].toUpperCase(); report = report.slice(m[0].length).trim(); }
    if (!report) report = '## Assessment unavailable\n\nThe reasoning engine returned no content. Please re-run.';
  } catch (e) {
    engine = null;
    report = `## Assessment engine unavailable\n\n${e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.'} Please re-run.`;
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({ module: moduleName, label: ASSESS_MODULES[moduleName].label, framework: framework || null, scannedAt: new Date().toISOString(), score, grade, report, truncated, engine }));
};
