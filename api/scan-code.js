// RAC-TesTing — Scanner Engine · Source Code Scan.
//
// Authorized-assessment only. The operator submits their OWN source code; Claude
// audits it for real, high-signal security vulnerabilities and returns exact,
// code-level fixes — not a generic checklist. Static reasoning only: nothing is
// executed, nothing is sent anywhere but the model. The API key stays server-side.

'use strict';

const { callClaude, MODEL } = require('../lib/engine');

module.exports.config = { maxDuration: 60 };

const MAX_CODE = 60000; // chars

module.exports = async function handler(req, res) {
  res.setHeader('content-type', 'application/json');

  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ error: 'Method not allowed. Use POST.' })); }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) { res.statusCode = 503; return res.end(JSON.stringify({ error: 'Scanner backend is not configured yet: ANTHROPIC_API_KEY is not set.' })); }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};
  let { code, language, context, authorized, filename } = body;

  if (authorized !== true) { res.statusCode = 403; return res.end(JSON.stringify({ error: 'You must confirm this is your own code or that you are authorized to assess it.' })); }
  code = String(code || '');
  if (!code.trim()) { res.statusCode = 400; return res.end(JSON.stringify({ error: 'No code supplied.' })); }
  let truncated = false;
  if (code.length > MAX_CODE) { code = code.slice(0, MAX_CODE); truncated = true; }

  const system =
    'You are the source-code security auditor for RAC-TesTing, a developer-first security assessment platform. ' +
    'You find REAL, high-signal vulnerabilities in the operator\'s own code — injection (SQL/command/template), XSS, broken authn/authz, insecure deserialization, SSRF, path traversal, hardcoded secrets/credentials, weak crypto, unsafe redirects, missing input validation, race conditions, and sensitive-data exposure. ' +
    'You do NOT pad the report with speculative or low-value style nits. For every finding you give the exact, corrected code. ' +
    'Output GitHub-flavored Markdown. The VERY FIRST line must be exactly: SCORE: <0-100>/100 (<A|B|C|D|F>) — reflecting overall security posture — and nothing else on that line.';

  const prompt =
`Language/stack: ${language || 'auto-detect'}
${filename ? `Filename: ${filename}\n` : ''}${context ? `Context from the operator: ${context}\n` : ''}
Audit the following source code for security vulnerabilities.

\`\`\`
${code}
\`\`\`
${truncated ? '\n(Note: input was truncated to the first 60,000 characters.)\n' : ''}
After the required SCORE line, structure the report as:
- "## Summary" — 2-3 sentences: the most serious issue and overall posture.
- "## Findings" — one "### [SEVERITY] <title>" per real issue, in severity order (CRITICAL > HIGH > MEDIUM > LOW). For each: the vulnerable snippet (quote the relevant lines in a code block), one line on why it's exploitable, then a "Fix:" with the corrected code in a fenced block in the same language.
- "## Hardening" — a short bullet list of defense-in-depth improvements.
If you find no real vulnerabilities, say so plainly in the Summary and give a high score; do not invent issues.
No preamble, no marketing.`;

  let report, score = null, grade = null, engine = MODEL;
  try {
    const out = await callClaude({ apiKey, system, prompt, maxTokens: 6000, effort: 'medium' });
    if (out.refusal) { res.statusCode = 200; return res.end(JSON.stringify({ module: 'source-code', engine: null, report: '## Audit unavailable\n\nThe reasoning engine declined this request. If this is your own code, re-run; otherwise ensure the submission is authorized.' })); }
    report = out.text || '';
    const m = report.match(/^\s*SCORE:\s*(\d{1,3})\s*\/\s*100\s*\(([A-F])\)\s*/i);
    if (m) { score = Math.max(0, Math.min(100, Number(m[1]))); grade = m[2].toUpperCase(); report = report.slice(m[0].length).trim(); }
    if (!report) report = '## Audit unavailable\n\nThe reasoning engine returned no content. Please re-run.';
  } catch (e) {
    engine = null;
    report = `## Audit engine unavailable\n\n${e.status ? `Reasoning engine error (${e.status}).` : 'Reasoning engine unavailable.'} Please re-run the scan.`;
  }

  res.statusCode = 200;
  return res.end(JSON.stringify({ module: 'source-code', language: language || 'auto', filename: filename || null, scannedAt: new Date().toISOString(), score, grade, report, truncated, engine }));
};
