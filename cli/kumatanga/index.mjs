// RAC-TesTing · Kumatanga profile — runs the modules against ONE Kumatanga server
// on the operator's own network and writes the report locally.
//
// Nothing leaves the local network unless --remediate is given; even then only the
// findings (no tokens, no keys, no enrolment codes) are sent.

import { readFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { Target, isPrivateAddress } from './net.mjs';
import { loadCode, login } from './device.mjs';
import { tlsModule, webModule, portsModule, authRequiredModule, deviceModule, authzModule, adminLoginModule, rateModule } from './checks.mjs';
import { clientModule } from './client.mjs';
import { REVIEW } from './review.mjs';

const SEVERITY_WEIGHT = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 };
const C = { reset: '\x1b[0m', cyan: '\x1b[36m', magenta: '\x1b[35m', red: '\x1b[31m', gold: '\x1b[33m', green: '\x1b[32m', gray: '\x1b[90m', bold: '\x1b[1m' };
const sevColor = { CRITICAL: C.magenta, HIGH: C.red, MEDIUM: C.gold, LOW: C.cyan, INFO: C.gray };
const stColor = { PASS: C.green, FAIL: C.red, WARN: C.gold, INFO: C.gray, SKIP: C.gray };

export const MODULES = ['tls', 'web', 'ports', 'authn', 'devices', 'authz', 'admin', 'rate', 'client'];

export const HELP = `
RAC-TesTing — Kumatanga profile (authorized, non-destructive, runs on YOUR network)

  node rac-scan.mjs kumatanga <https://server> --authorize [options]
  node rac-scan.mjs kumatanga-client --authorize [--data-dir <dir>]

Target
  --ca <file>            organisation CA (PEM), e.g. ac-privee.pem from /etc/kumatanga/tls/
  --ip <address>         dial this address but check the certificate for the URL's name
  --insecure             skip certificate checks (reported as a finding)
  --allow-public         allow a target that is not on a private network (off by default)

Credentials for deeper tests (all read locally, never uploaded or printed)
  --device-code <file>   enrolment code of a device of a DEDICATED TEST USER (A)
  --device-code-b <file> enrolment code of a second test user (B), for cross-user checks
  --revoke-code <file>   a THROWAWAY device; with --admin-token the scanner revokes it
  --admin-token <tok>    an admin session (kts_…) or the server token; or env RAC_KT_ADMIN_TOKEN
  --group-id <b64url>    id of a group test user A is NOT in (membership leak test)

Run control
  --only <m1,m2>         modules: ${MODULES.join(', ')}
  --skip <m1,m2>         modules to leave out (e.g. rate, ports)
  --pace <ms>            delay between requests (default 150)
  --burst <n>            requests in each rate-limit burst (default 30, max 60)
  --out <dir>            report folder (default ./rac-kumatanga-<date>)
  --remediate            send the findings (only) to RAC_API for Claude fixes
`;

function pick(args) {
  const want = new Set(args.only ? String(args.only).split(',') : MODULES.filter((m) => m !== 'client'));
  if (args.skip) for (const m of String(args.skip).split(',')) want.delete(m.trim());
  return want;
}

export function score(findings) {
  let s = 100;
  for (const f of findings) if (f.status === 'FAIL' || f.status === 'WARN') s -= SEVERITY_WEIGHT[f.severity] || 0;
  s = Math.max(0, s);
  return { score: s, grade: s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 55 ? 'D' : 'F' };
}

function print(f) {
  const st = f.status.padEnd(4);
  const sev = f.status === 'PASS' || f.status === 'SKIP' ? '' : `${sevColor[f.severity] || ''}${f.severity}${C.reset} `;
  const [first, ...rest] = f.detail.split('\n');
  console.log(`  ${stColor[f.status] || ''}${st}${C.reset} ${C.gray}[${f.module}]${C.reset} ${sev}${f.title}${C.gray} — ${first}${C.reset}`);
  for (const line of rest.slice(0, 8)) console.log(`         ${C.gray}${line}${C.reset}`);
}

const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

function markdown(meta, findings, sc) {
  const issues = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  issues.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const L = [];
  L.push(`# RAC-TesTing — Kumatanga assessment`, '', `- Target: ${meta.target}${meta.ip ? ` (dialled ${meta.ip})` : ''}`, `- Date: ${meta.date}`, `- Modules: ${meta.modules.join(', ')}`, `- Requests sent: ${meta.requests}`, `- **Score: ${sc.score}/100 (${sc.grade})** — ${issues.length} issue(s), ${findings.filter((f) => f.status === 'PASS').length} checks passed`, '');
  L.push('## Issues', '');
  if (!issues.length) L.push('None.', '');
  for (const f of issues) {
    L.push(`### [${f.severity}] ${f.title} (${f.module})`, '', f.detail, '');
    if (f.fix) L.push('Fix:', '', '```', f.fix, '```', '');
  }
  L.push('## All checks', '', '| Status | Module | Check | Detail |', '|---|---|---|---|');
  for (const f of findings) L.push(`| ${f.status} | ${f.module} | ${f.title} | ${f.detail.replace(/\n/g, ' ').replace(/\|/g, '\\|').slice(0, 240)} |`);
  L.push('', '## Source review (Kumatanga code)', '');
  for (const r of REVIEW) L.push(`- **${r.id} [${r.severity}] ${r.status}** — ${r.title}. ${r.detail}${r.fix ? ` *Fix:* ${r.fix}` : ''}`);
  L.push('', '_Authorized assessment of the operator\'s own test server. Non-destructive probes only._');
  return L.join('\n');
}

function html(meta, findings, sc, md) {
  const rows = findings.map((f) => `<tr class="${f.status}"><td>${f.status}</td><td>${esc(f.severity)}</td><td>${esc(f.module)}</td><td>${esc(f.title)}</td><td><pre>${esc(f.detail)}</pre>${f.fix ? `<pre class="fix">${esc(f.fix)}</pre>` : ''}</td></tr>`).join('\n');
  const rev = REVIEW.map((r) => `<tr class="${r.status === 'FIXED' ? 'PASS' : r.status === 'OPEN' ? 'WARN' : 'INFO'}"><td>${r.status}</td><td>${r.severity}</td><td>${r.id}</td><td>${esc(r.title)}</td><td><pre>${esc(r.detail)}</pre>${r.fix ? `<pre class="fix">${esc(r.fix)}</pre>` : ''}</td></tr>`).join('\n');
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>RAC-TesTing — Kumatanga ${esc(meta.date)}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font:14px/1.5 system-ui,sans-serif;background:#05080f;color:#e8f4ff;margin:0;padding:32px}h1{color:#00ffe1;margin:0 0 6px}h2{color:#ffd060;margin-top:36px}
.meta{color:#7d9bb8}.grade{font-size:44px;font-weight:800;color:${sc.score >= 80 ? '#00ff88' : sc.score >= 55 ? '#ffd060' : '#ff2d78'}}
table{border-collapse:collapse;width:100%}td{border-bottom:1px solid #0d2035;padding:6px 8px;vertical-align:top}pre{white-space:pre-wrap;margin:0;font:12px/1.4 ui-monospace,monospace}
pre.fix{color:#00ffe1;margin-top:4px}tr.FAIL td:first-child{color:#ff2d78;font-weight:700}tr.WARN td:first-child{color:#ffd060;font-weight:700}tr.PASS td:first-child{color:#00ff88}tr.INFO td:first-child,tr.SKIP td:first-child{color:#7d9bb8}</style></head>
<body><h1>RAC-TesTing — Kumatanga</h1><div class="meta">${esc(meta.target)}${meta.ip ? ` via ${esc(meta.ip)}` : ''} · ${esc(meta.date)} · ${meta.requests} requests · modules ${esc(meta.modules.join(', '))}</div>
<div class="grade">${sc.score}/100 · ${sc.grade}</div>
<h2>Live checks</h2><table>${rows}</table><h2>Source review</h2><table>${rev}</table>
<p class="meta">Authorized assessment of the operator's own test server. Non-destructive probes only.</p></body></html>`;
}

async function remediate(args, meta, findings) {
  const api = (args.api || process.env.RAC_API || 'https://rac-testing.com').replace(/\/$/, '');
  const slim = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN').map(({ module, title, status, severity, detail, fix }) => ({ module, title, status, severity, detail, fix }));
  if (!slim.length) return null;
  console.log(`${C.gray}Sending ${slim.length} findings (no credentials) to ${api}/api/remediate …${C.reset}`);
  try {
    const r = await fetch(`${api}/api/remediate`, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ module: 'kumatanga', target: meta.target, profile: 'Kumatanga (Rust/Axum kt-core behind nginx, Ubuntu 24.04 on-prem)', authorized: true, findings: slim }) });
    const data = await r.json();
    return r.ok ? data.remediation : `Remediation error: ${data.error || r.status}`;
  } catch (e) { return `Remediation request failed: ${e.message}`; }
}

export async function runKumatanga(args, { clientOnly = false } = {}) {
  const want = clientOnly ? new Set(['client']) : pick(args);
  const findings = [];
  const meta = { target: clientOnly ? '(this computer)' : null, ip: args.ip || null, date: new Date().toISOString(), modules: [...want], requests: 0 };

  let t = null;
  if (!clientOnly) {
    const target = args._[1];
    let url;
    try { url = new URL(target); } catch { console.error('Usage: rac-scan kumatanga https://<server> --authorize  (see --help)'); process.exit(2); }
    if (url.protocol !== 'https:') { console.error('Kumatanga is served over HTTPS: give an https:// URL.'); process.exit(2); }
    const ca = args.ca ? await readFile(args.ca) : undefined;
    t = new Target({ url, ip: args.ip, ca, insecure: !!args.insecure, pace: Number(args.pace ?? 150) });
    let addr;
    try { addr = await t.address(); } catch (e) { console.error(`Cannot resolve ${url.hostname}: ${e.message}. Use --ip.`); process.exit(2); }
    if (!isPrivateAddress(addr) && !args['allow-public']) {
      console.error(`${C.red}Refused:${C.reset} ${url.hostname} → ${addr} is not a private/LAN address.\nThis profile is for your own on-prem test server. If you are authorized to test a public host, add --allow-public.`);
      process.exit(2);
    }
    meta.target = url.origin;
    meta.ip = addr;
    console.log(`${C.cyan}▶ RAC-TesTing · Kumatanga${C.reset} ${C.bold}${url.origin}${C.reset} → ${addr}  ${C.gray}(${[...want].join(', ')})${C.reset}\n`);
  } else {
    console.log(`${C.cyan}▶ RAC-TesTing · Kumatanga client storage${C.reset} on this computer\n`);
  }

  const adminToken = args['admin-token'] || process.env.RAC_KT_ADMIN_TOKEN || null;
  const codeA = args['device-code'] ? await loadCode(args['device-code']) : null;
  const codeB = args['device-code-b'] ? await loadCode(args['device-code-b']) : null;
  const codeRevoke = args['revoke-code'] ? await loadCode(args['revoke-code']) : null;
  const burst = Math.min(60, Math.max(5, Number(args.burst ?? 30)));

  const step = async (name, fn) => {
    if (!want.has(name)) return;
    console.log(`${C.bold}${name}${C.reset}`);
    try {
      const res = await fn();
      for (const f of res) { findings.push(f); print(f); }
    } catch (e) {
      const f = { module: name, id: `${name}-error`, title: `${name} module`, status: 'WARN', severity: 'LOW', detail: `Module stopped: ${e.message}` };
      findings.push(f); print(f);
    }
    console.log('');
  };

  let tokenA = null;
  let tokenB = null;
  if (t) {
    await step('tls', () => tlsModule(t));
    await step('web', () => webModule(t));
    await step('ports', () => portsModule(t));
    await step('authn', () => authRequiredModule(t));
    if (want.has('devices')) {
      await step('devices', async () => {
        const r = await deviceModule(t, { codeA, codeRevoke, adminToken });
        tokenA = r.tokenA;
        return r.out;
      });
    } else if (want.has('authz') && codeA) {
      tokenA = (await login(t, codeA)).token;
    }
    if (want.has('authz') && codeB) tokenB = (await login(t, codeB)).token;
    await step('authz', () => authzModule(t, { tokenA, codeA, tokenB, codeB, adminToken, groupId: args['group-id'] }));
    await step('admin', () => adminLoginModule(t));
    await step('rate', () => rateModule(t, { burst }));
    meta.requests = t.count;
  }
  await step('client', () => clientModule({ dataDir: args['data-dir'], searchDirs: args['search'] ? String(args.search).split(',') : [] }));

  const sc = score(findings);
  const issues = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN').length;
  console.log(`${C.bold}Score: ${sc.score}/100 (${sc.grade})${C.reset} — ${issues} issue(s), ${findings.filter((f) => f.status === 'PASS').length} passed, ${meta.requests} requests.`);

  const dir = args.out || `rac-kumatanga-${meta.date.slice(0, 19).replace(/[:T]/g, '-')}`;
  await mkdir(dir, { recursive: true });
  const md = markdown(meta, findings, sc);
  let fixes = null;
  if (args.remediate) fixes = await remediate(args, meta, findings);
  await writeFile(path.join(dir, 'rapport.json'), JSON.stringify({ meta, score: sc, findings, review: REVIEW }, null, 2));
  await writeFile(path.join(dir, 'rapport.md'), md + (fixes ? `\n\n## AI remediation\n\n${fixes}\n` : ''));
  await writeFile(path.join(dir, 'rapport.html'), html(meta, findings, sc, md));
  console.log(`Report: ${path.resolve(dir)}${path.sep}rapport.html (also .md, .json)`);
  if (fixes) console.log(`\n${C.cyan}── REMEDIATION ──${C.reset}\n\n${fixes}`);
  process.exit(findings.some((f) => f.status === 'FAIL' && (f.severity === 'CRITICAL' || f.severity === 'HIGH')) ? 1 : 0);
}
