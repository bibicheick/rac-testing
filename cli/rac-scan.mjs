#!/usr/bin/env node
// RAC-TesTing — local scanner CLI (standalone, zero dependencies, Node 18+).
//
// Scans targets the hosted scanner can't reach — localhost, 127.0.0.1, internal
// hosts, staging behind a VPN — directly from YOUR machine, then uploads ONLY the
// findings to RAC-TesTing for Claude-powered, code-level remediation.
//
// Your Claude API key is never needed here and never leaves the server. This tool
// performs non-invasive checks only (a single GET for headers; reads files you
// point it at for code). It does not attack. Run it only against systems you own
// or are authorized to test — the --authorize flag attests to that.
//
// Usage:
//   node rac-scan.mjs url  http://localhost:3000 [--profile "Node / Express"] --authorize
//   node rac-scan.mjs code ./src/app.js          [--language javascript]      --authorize
//   node rac-scan.mjs kumatanga https://kumatanga.sentri.test --ca ac-privee.pem --authorize
//   node rac-scan.mjs kumatanga-client --authorize
//   Options: --api https://rac-testing.com   (or env RAC_API)
//
// Exit code is non-zero if the scan grade is D or F (handy for CI gates).

import { readFile } from 'node:fs/promises';

const SEVERITY_WEIGHT = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 };
const C = { reset: '\x1b[0m', cyan: '\x1b[36m', magenta: '\x1b[35m', gold: '\x1b[33m', green: '\x1b[32m', gray: '\x1b[90m', bold: '\x1b[1m' };
const sevColor = { CRITICAL: C.magenta, HIGH: '\x1b[31m', MEDIUM: C.gold, LOW: C.cyan, INFO: C.green };

function parseArgs(argv) {
  const a = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t === '--authorize') a.authorize = true;
    else if (['--insecure', '--allow-public', '--remediate', '--help'].includes(t)) a[t.slice(2)] = true;
    else if (t === '-h') a.help = true;
    else if (t.startsWith('--')) { a[t.slice(2)] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true; }
    else a._.push(t);
  }
  return a;
}

function finalizeScore(findings) {
  let score = 100;
  for (const f of findings) if (f.status === 'FAIL' || f.status === 'WARN') score -= SEVERITY_WEIGHT[f.severity] || 0;
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
  return { score, grade };
}

function analyzeHeaders(headers, finalUrl) {
  const get = (n) => headers[n.toLowerCase()];
  const https = finalUrl.startsWith('https://');
  const F = [];
  const csp = get('content-security-policy');

  const hsts = get('strict-transport-security');
  if (!https) F.push({ title: 'HSTS', header: 'Strict-Transport-Security', status: 'FAIL', severity: 'HIGH', value: null, detail: 'Target not served over HTTPS; HSTS cannot protect it.' });
  else if (!hsts) F.push({ title: 'HSTS', header: 'Strict-Transport-Security', status: 'FAIL', severity: 'HIGH', value: null, detail: 'Missing; vulnerable to SSL-stripping/downgrade.' });
  else { const ma = (hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1]; const weak = !ma || Number(ma) < 15552000 || !/includeSubDomains/i.test(hsts);
    F.push(weak ? { title: 'HSTS', header: 'Strict-Transport-Security', status: 'WARN', severity: 'LOW', value: hsts, detail: 'Present but weak (low max-age or no includeSubDomains).' } : { title: 'HSTS', header: 'Strict-Transport-Security', status: 'PASS', severity: 'INFO', value: hsts, detail: 'Strong policy.' }); }

  if (!csp) F.push({ title: 'Content-Security-Policy', header: 'Content-Security-Policy', status: 'FAIL', severity: 'HIGH', value: null, detail: 'Missing; primary XSS defense-in-depth absent.' });
  else { const bad = /unsafe-inline|unsafe-eval/i.test(csp) || /default-src[^;]*\*/i.test(csp);
    F.push(bad ? { title: 'Content-Security-Policy', header: 'Content-Security-Policy', status: 'WARN', severity: 'MEDIUM', value: csp, detail: "Weakened by 'unsafe-*' or wildcard default-src." } : { title: 'Content-Security-Policy', header: 'Content-Security-Policy', status: 'PASS', severity: 'INFO', value: csp, detail: 'Present.' }); }

  const xcto = get('x-content-type-options');
  F.push(xcto && /nosniff/i.test(xcto) ? { title: 'X-Content-Type-Options', header: 'X-Content-Type-Options', status: 'PASS', severity: 'INFO', value: xcto, detail: 'nosniff set.' } : { title: 'X-Content-Type-Options', header: 'X-Content-Type-Options', status: 'FAIL', severity: 'MEDIUM', value: xcto || null, detail: 'Missing nosniff; MIME sniffing possible.' });

  const xfo = get('x-frame-options');
  F.push(xfo || (csp && /frame-ancestors/i.test(csp)) ? { title: 'Clickjacking', header: 'X-Frame-Options', status: 'PASS', severity: 'INFO', value: xfo || 'CSP frame-ancestors', detail: 'Framing restricted.' } : { title: 'Clickjacking', header: 'X-Frame-Options', status: 'FAIL', severity: 'MEDIUM', value: null, detail: 'No framing protection; clickjacking possible.' });

  const ref = get('referrer-policy');
  F.push(ref ? { title: 'Referrer-Policy', header: 'Referrer-Policy', status: 'PASS', severity: 'INFO', value: ref, detail: 'Set.' } : { title: 'Referrer-Policy', header: 'Referrer-Policy', status: 'FAIL', severity: 'LOW', value: null, detail: 'Missing; URLs may leak via Referer.' });

  const pp = get('permissions-policy') || get('feature-policy');
  F.push(pp ? { title: 'Permissions-Policy', header: 'Permissions-Policy', status: 'PASS', severity: 'INFO', value: pp, detail: 'Set.' } : { title: 'Permissions-Policy', header: 'Permissions-Policy', status: 'FAIL', severity: 'LOW', value: null, detail: 'Missing; browser features not restricted.' });

  const server = get('server'), powered = get('x-powered-by');
  const disc = (s) => s && /\d/.test(s);
  if (disc(server) || disc(powered)) F.push({ title: 'Version Disclosure', header: 'Server / X-Powered-By', status: 'WARN', severity: 'LOW', value: [server, powered].filter(Boolean).join(' · '), detail: 'Advertises software version; aids CVE targeting.' });

  const sc = headers['set-cookie'];
  if (sc) { const cookies = Array.isArray(sc) ? sc : [sc]; const insecure = cookies.filter((c) => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c));
    if (insecure.length) F.push({ title: 'Cookie Flags', header: 'Set-Cookie', status: 'FAIL', severity: 'MEDIUM', value: `${insecure.length}/${cookies.length} missing flags`, detail: 'Cookies missing Secure/HttpOnly/SameSite.' }); }

  return F;
}

const attestation = `
This tool runs non-invasive checks against the target you specify and uploads the
findings to RAC-TesTing for remediation. Run it ONLY against systems you own or are
explicitly authorized to test. Unauthorized scanning may be illegal.
Re-run with --authorize to confirm you are permitted to test this target.`;

async function scanUrl(args) {
  const target = args._[1];
  if (!target) { console.error('Usage: rac-scan url <target-url> [--profile ...] --authorize'); process.exit(2); }
  let url; try { url = new URL(target); } catch { console.error('Invalid URL.'); process.exit(2); }
  if (!/^https?:$/.test(url.protocol)) { console.error('Only http/https targets are supported.'); process.exit(2); }

  console.log(`${C.cyan}▶ RAC-TesTing${C.reset} local scan · ${C.bold}${url.toString()}${C.reset}`);
  let resp;
  try {
    const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 12000);
    resp = await fetch(url.toString(), { redirect: 'follow', signal: ctl.signal, headers: { 'user-agent': 'RAC-TesTing-CLI/1.0 (authorized assessment)' } });
    clearTimeout(t);
  } catch (e) { console.error(`${C.magenta}Could not reach target:${C.reset} ${e.name === 'AbortError' ? 'timed out' : e.message}`); process.exit(1); }

  const headers = {}; resp.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  if (typeof resp.headers.getSetCookie === 'function') { const s = resp.headers.getSetCookie(); if (s && s.length) headers['set-cookie'] = s; }

  const findings = analyzeHeaders(headers, resp.url || url.toString());
  const { score, grade } = finalizeScore(findings);

  for (const f of findings) {
    const col = sevColor[f.severity] || C.gray;
    const st = f.status === 'PASS' ? C.green : f.status === 'WARN' ? C.gold : C.magenta;
    console.log(`  ${col}${f.severity.padEnd(8)}${C.reset} ${st}${f.status.padEnd(4)}${C.reset} ${f.title}${C.gray}${f.detail ? ' — ' + f.detail : ''}${C.reset}`);
  }
  console.log(`\n  ${C.bold}Score: ${score}/100 (${grade})${C.reset}`);

  const api = (args.api || process.env.RAC_API || 'https://rac-testing.com').replace(/\/$/, '');
  console.log(`${C.gray}Requesting code-level remediation from ${api} …${C.reset}`);
  try {
    const r = await fetch(`${api}/api/remediate`, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ module: 'security-headers', target: url.toString(), profile: args.profile || 'Generic / unknown', authorized: true, findings }) });
    const data = await r.json();
    if (!r.ok) { console.error(`${C.magenta}Remediation error:${C.reset} ${data.error || r.status}`); }
    else { console.log(`\n${C.cyan}── REMEDIATION ${data.engine ? '(' + data.engine + ')' : ''} ──${C.reset}\n`); console.log(data.remediation || '(none)'); }
  } catch (e) { console.error(`${C.magenta}Remediation request failed:${C.reset} ${e.message}`); }

  process.exit(grade === 'D' || grade === 'F' ? 1 : 0);
}

async function scanCode(args) {
  const path = args._[1];
  if (!path) { console.error('Usage: rac-scan code <path> [--language ...] --authorize'); process.exit(2); }
  let code; try { code = await readFile(path, 'utf8'); } catch (e) { console.error(`Cannot read ${path}: ${e.message}`); process.exit(2); }

  const api = (args.api || process.env.RAC_API || 'https://rac-testing.com').replace(/\/$/, '');
  console.log(`${C.cyan}▶ RAC-TesTing${C.reset} code scan · ${C.bold}${path}${C.reset}\n${C.gray}Auditing with Claude via ${api} …${C.reset}`);
  try {
    const r = await fetch(`${api}/api/scan-code`, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code, language: args.language, filename: path, authorized: true }) });
    const data = await r.json();
    if (!r.ok) { console.error(`${C.magenta}Scan error:${C.reset} ${data.error || r.status}`); process.exit(1); }
    if (data.score != null) console.log(`\n  ${C.bold}Score: ${data.score}/100 (${data.grade})${C.reset}`);
    console.log(`\n${C.cyan}── AUDIT ${data.engine ? '(' + data.engine + ')' : ''} ──${C.reset}\n`);
    console.log(data.report || '(none)');
    process.exit(data.grade === 'D' || data.grade === 'F' ? 1 : 0);
  } catch (e) { console.error(`${C.magenta}Request failed:${C.reset} ${e.message}`); process.exit(1); }
}

const args = parseArgs(process.argv.slice(2));
const cmd = args._[0];
const KUMATANGA = cmd === 'kumatanga' || cmd === 'kumatanga-client';
if (KUMATANGA && (args.help || args.h)) { const { HELP } = await import('./kumatanga/index.mjs'); console.log(HELP); process.exit(0); }
if (!cmd || !['url', 'code', 'kumatanga', 'kumatanga-client'].includes(cmd)) {
  console.log('RAC-TesTing local scanner\n\n  rac-scan url  <target-url> [--profile "..."] --authorize\n  rac-scan code <path>       [--language ...]  --authorize\n  rac-scan kumatanga <https://server> --ca <ca.pem> --authorize [...]   (rac-scan kumatanga --help)\n  rac-scan kumatanga-client --authorize                                (key storage on this PC)\n\n  --api <base-url>   override API (default https://rac-testing.com, or env RAC_API)');
  process.exit(cmd ? 2 : 0);
}
if (!args.authorize) { console.error(attestation); process.exit(2); }
if (KUMATANGA) {
  const { runKumatanga } = await import('./kumatanga/index.mjs');
  await runKumatanga(args, { clientOnly: cmd === 'kumatanga-client' });
} else {
  (cmd === 'url' ? scanUrl : scanCode)(args);
}
