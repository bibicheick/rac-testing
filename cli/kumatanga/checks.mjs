// RAC-TesTing · Kumatanga profile — server-side modules.
//
// Each module returns findings { module, id, title, status, severity, detail,
// evidence?, fix? }. status: PASS | FAIL | WARN | INFO | SKIP.
// All probes are non-destructive: no message is sent, no key is consumed, no data
// is changed — except the opt-in revocation test, which revokes the one test
// device it is given (and says so).

import crypto from 'node:crypto';
import { login, replay, b64u } from './device.mjs';

const F = (module, id, title, status, severity, detail, extra = {}) =>
  ({ module, id, title, status, severity: status === 'PASS' || status === 'SKIP' ? 'INFO' : severity, detail, ...extra });

const rand = (n) => crypto.randomBytes(n);
const hex = (b) => Buffer.from(b).toString('hex');

// ───────────────────────────────────────────────────────────── 1. TLS
export async function tlsModule(t) {
  const M = 'tls';
  const out = [];
  const base = await t.handshake();
  if (!base.ok) {
    out.push(F(M, 'tls-reach', 'TLS handshake', 'FAIL', 'CRITICAL', `No TLS handshake with ${t.name}:${t.port}: ${base.error}. ` +
      (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|altnames/i.test(base.error)
        ? 'The certificate did not verify: pass the organisation CA with --ca (e.g. ac-privee.pem from /etc/kumatanga/tls/).' : '')));
    return out;
  }
  out.push(F(M, 'tls-trust', 'Certificate chain and name', 'PASS', 'INFO',
    t.insecure ? 'Verification was disabled with --insecure: chain and name NOT checked.' : `Chain verifies against the given CA and names ${t.name}.`,
    t.insecure ? { status: 'WARN', severity: 'MEDIUM' } : {}));

  // Protocol versions.
  const legacy = { ciphers: 'DEFAULT:@SECLEVEL=0' };
  for (const v of ['TLSv1', 'TLSv1.1']) {
    const r = await t.handshake({ minVersion: v, maxVersion: v, ...legacy });
    out.push(r.ok
      ? F(M, `tls-${v}`, `${v} refused`, 'FAIL', 'HIGH', `${v} is accepted. It is deprecated (RFC 8996).`, { fix: 'nginx: ssl_protocols TLSv1.2 TLSv1.3;' })
      : F(M, `tls-${v}`, `${v} refused`, 'PASS', 'INFO', `${v} handshake refused (${r.error}).`));
  }
  const v13 = await t.handshake({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' });
  out.push(v13.ok
    ? F(M, 'tls-13', 'TLS 1.3 offered', 'PASS', 'INFO', `TLS 1.3 with ${v13.cipher?.name}.`)
    : F(M, 'tls-13', 'TLS 1.3 offered', 'FAIL', 'MEDIUM', 'TLS 1.3 is not offered; the threat model (B2) expects TLS 1.3.'));
  const v12 = await t.handshake({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' });
  if (v12.ok) {
    out.push(F(M, 'tls-12', 'TLS 1.2 (compatibility)', 'INFO', 'INFO', `TLS 1.2 accepted with ${v12.cipher?.name} (needed by older Android).`));
    // Weak TLS 1.2 suites: static RSA key exchange (no forward secrecy) and CBC.
    const weak = [
      ['tls-rsa-kx', 'No static-RSA key exchange', 'AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256', 'HIGH',
        'Suites without ECDHE give no forward secrecy: a stolen server key decrypts recorded traffic (T1, "harvest now").'],
      ['tls-cbc', 'No CBC suites', 'ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES256-SHA384', 'MEDIUM',
        'CBC-mode suites are accepted (Lucky13-class padding oracles); only AEAD suites are needed.'],
      ['tls-3des', 'No 3DES / RC4 / NULL', '3DES:RC4:NULL:eNULL:aNULL:@SECLEVEL=0', 'HIGH', 'Obsolete or unauthenticated suites are accepted.'],
    ];
    for (const [id, title, ciphers, sev, why] of weak) {
      const r = await t.handshake({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers });
      out.push(r.ok
        ? F(M, id, title, 'FAIL', sev, `${why} Negotiated: ${r.cipher?.name}.`, {
          fix: 'nginx: ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;' })
        : F(M, id, title, 'PASS', 'INFO', 'Refused.'));
    }
  } else {
    out.push(F(M, 'tls-12', 'TLS 1.2 (compatibility)', 'INFO', 'INFO', 'TLS 1.2 refused: TLS 1.3 only. Check that Android 8–9 devices still connect.'));
  }

  // Certificate.
  const c = base.cert || {};
  if (c.valid_to) {
    const days = Math.floor((new Date(c.valid_to) - Date.now()) / 86400000);
    out.push(days < 0
      ? F(M, 'cert-expiry', 'Certificate validity', 'FAIL', 'CRITICAL', `Expired ${-days} days ago.`)
      : days < 30
        ? F(M, 'cert-expiry', 'Certificate validity', 'WARN', 'MEDIUM', `Expires in ${days} days (${c.valid_to}).`, { fix: 'Renew it: replace /etc/kumatanga/tls/certificat.pem and cle.pem, then systemctl reload nginx.' })
        : F(M, 'cert-expiry', 'Certificate validity', 'PASS', 'INFO', `Valid for ${days} more days.`));
  }
  const bits = c.bits || (c.pubkey ? c.pubkey.length * 8 : null);
  const keyDesc = c.asn1Curve || c.nistCurve ? `EC ${c.asn1Curve || c.nistCurve}` : bits ? `RSA ${bits}` : 'unknown';
  const weakKey = !c.asn1Curve && !c.nistCurve && bits && bits < 2048;
  out.push(F(M, 'cert-key', 'Certificate key', weakKey ? 'FAIL' : 'PASS', 'HIGH', `Key: ${keyDesc}.`));
  if (base.ephemeral && base.ephemeral.type) {
    out.push(F(M, 'tls-kx', 'Key exchange group', 'INFO', 'INFO', `${base.ephemeral.type} ${base.ephemeral.name || ''} ${base.ephemeral.size || ''} bits.`.trim()));
  }
  return out;
}

// ───────────────────────────────────────────────────────────── 2. Web surface
function headerFindings(M, where, h, { html }) {
  const out = [];
  const g = (n) => h[n];
  const hsts = g('strict-transport-security');
  if (!hsts) out.push(F(M, `hsts:${where}`, `HSTS on ${where}`, 'FAIL', 'HIGH', 'Strict-Transport-Security missing.', { fix: 'nginx (server block): add_header Strict-Transport-Security "max-age=31536000" always;' }));
  else {
    const ma = Number((hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1] || 0);
    out.push(ma < 15552000
      ? F(M, `hsts:${where}`, `HSTS on ${where}`, 'WARN', 'LOW', `max-age ${ma} is under 180 days.`)
      : F(M, `hsts:${where}`, `HSTS on ${where}`, 'PASS', 'INFO', hsts + (/includesubdomains/i.test(hsts) ? '' : ' (no includeSubDomains: fine for a single on-prem host name).')));
  }
  const xcto = g('x-content-type-options');
  out.push(/nosniff/i.test(xcto || '') ? F(M, `xcto:${where}`, `nosniff on ${where}`, 'PASS', 'INFO', 'nosniff set.')
    : F(M, `xcto:${where}`, `nosniff on ${where}`, 'FAIL', 'LOW', 'X-Content-Type-Options: nosniff missing.', { fix: 'nginx: add_header X-Content-Type-Options "nosniff" always;' }));
  if (/,/.test(xcto || '') || /,/.test(g('x-frame-options') || '')) {
    out.push(F(M, `dup:${where}`, `Duplicated headers on ${where}`, 'WARN', 'LOW', 'A security header is sent twice (app and proxy); browsers may ignore the merged value.', { fix: 'nginx: proxy_hide_header the app copy, then add_header once.' }));
  }
  if (html) {
    const csp = g('content-security-policy');
    if (!csp) out.push(F(M, `csp:${where}`, `CSP on ${where}`, 'FAIL', 'HIGH', 'No Content-Security-Policy on an HTML page.'));
    else {
      const weak = /unsafe-inline|unsafe-eval/i.test(csp.replace(/style-src[^;]*/i, '')) || /(default|script)-src[^;]*\*/i.test(csp);
      out.push(weak ? F(M, `csp:${where}`, `CSP on ${where}`, 'FAIL', 'MEDIUM', `Weak CSP: ${csp}`)
        : F(M, `csp:${where}`, `CSP on ${where}`, 'PASS', 'INFO', csp));
    }
    const framing = g('x-frame-options') || (/frame-ancestors/i.test(g('content-security-policy') || '') ? 'CSP frame-ancestors' : null);
    out.push(framing ? F(M, `frame:${where}`, `Clickjacking on ${where}`, 'PASS', 'INFO', framing)
      : F(M, `frame:${where}`, `Clickjacking on ${where}`, 'FAIL', 'MEDIUM', 'The page can be framed.'));
    const cache = g('cache-control') || '';
    out.push(/no-store/i.test(cache) ? F(M, `cache:${where}`, `No caching of ${where}`, 'PASS', 'INFO', cache)
      : F(M, `cache:${where}`, `No caching of ${where}`, 'WARN', 'LOW', `Cache-Control: ${cache || '(none)'}; the admin page should be no-store.`));
  }
  if (!g('referrer-policy')) out.push(F(M, `ref:${where}`, `Referrer-Policy on ${where}`, 'WARN', 'LOW', 'Referrer-Policy missing.', { fix: 'nginx: add_header Referrer-Policy "no-referrer" always;' }));
  const server = [g('server'), g('x-powered-by')].filter(Boolean).join(' · ');
  if (/\d/.test(server)) out.push(F(M, `ver:${where}`, `Version disclosure on ${where}`, 'WARN', 'LOW', `Server: ${server}`, { fix: 'nginx: server_tokens off;' }));
  const cookies = [].concat(g('set-cookie') || []);
  for (const ck of cookies) {
    if (!/;\s*secure/i.test(ck) || !/;\s*httponly/i.test(ck) || !/;\s*samesite/i.test(ck)) {
      out.push(F(M, `cookie:${where}`, `Cookie flags on ${where}`, 'FAIL', 'MEDIUM', `Cookie without Secure/HttpOnly/SameSite: ${ck.split(';')[0].split('=')[0]}`));
    }
  }
  return out;
}

export async function webModule(t) {
  const M = 'web';
  const out = [];
  // HTTP → HTTPS.
  const p = await t.plain('/health');
  if (p.status === 0) out.push(F(M, 'http-80', 'Port 80', 'INFO', 'INFO', `Port 80 not reachable (${p.error}).`));
  else if ([301, 302, 307, 308].includes(p.status) && /^https:/i.test(p.headers.location || '')) out.push(F(M, 'http-80', 'HTTP redirects to HTTPS', 'PASS', 'INFO', `${p.status} → ${p.headers.location}`));
  else out.push(F(M, 'http-80', 'HTTP redirects to HTTPS', 'FAIL', 'HIGH', `Port 80 answered ${p.status} without redirecting to HTTPS.`));

  const health = await t.request('GET', '/health');
  if (health.status !== 200) out.push(F(M, 'health', 'kt-core reachable', 'FAIL', 'CRITICAL', `GET /health → ${health.status || health.error}. Is this a Kumatanga server?`));
  else out.push(...headerFindings(M, 'API', health.headers, { html: false }));

  const admin = await t.request('GET', '/admin/', { headers: { accept: 'text/html' } });
  if (admin.status === 200 && /html/i.test(admin.headers['content-type'] || '')) {
    out.push(...headerFindings(M, '/admin/', admin.headers, { html: true }));
    // Source maps and secrets in the shipped console.
    const scripts = [...admin.body.toString('utf8').matchAll(/src="(\/admin\/[^"]+\.js)"/g)].map((m) => m[1]).slice(0, 4);
    for (const s of scripts) {
      const js = await t.request('GET', s, { headers: { accept: '*/*' } });
      const text = js.body.toString('utf8');
      const map = await t.request('GET', `${s}.map`, { headers: { accept: '*/*' } });
      const isMap = map.status === 200 && /"mappings"/.test(map.body.toString('utf8', 0, 4096));
      out.push(isMap ? F(M, 'srcmap', 'No source maps in production', 'WARN', 'LOW', `${s}.map is served (full console source).`)
        : F(M, 'srcmap', 'No source maps in production', 'PASS', 'INFO', `${s}.map not served.`));
      if (/KT_ADMIN_TOKEN\s*[=:]\s*['"`]?[A-Za-z0-9_-]{16,}|kt[sib]_[A-Za-z0-9_-]{24,}|BEGIN [A-Z ]*PRIVATE KEY/.test(text)) {
        out.push(F(M, 'js-secret', 'No secrets in console bundle', 'FAIL', 'CRITICAL', `${s} contains what looks like a secret.`));
      }
    }
  } else if (admin.status === 404) {
    out.push(F(M, 'admin-ui', 'Admin console', 'INFO', 'INFO', '/admin/ not served (KT_ADMIN_UI_DIR unset).'));
  } else {
    out.push(F(M, 'admin-ui', 'Admin console', 'WARN', 'LOW', `/admin/ answered ${admin.status}.`));
  }

  // CORS: the API must not grant other origins.
  const cors = await t.request('GET', '/v1/escrow-certs', { headers: { origin: 'https://evil.example' } });
  const acao = cors.headers['access-control-allow-origin'];
  out.push(acao && (acao === '*' || /evil\.example/.test(acao))
    ? F(M, 'cors', 'No cross-origin access', 'FAIL', acao === '*' ? 'MEDIUM' : 'HIGH', `Access-Control-Allow-Origin: ${acao}${cors.headers['access-control-allow-credentials'] ? ' with credentials' : ''}.`)
    : F(M, 'cors', 'No cross-origin access', 'PASS', 'INFO', 'Foreign Origin is not granted.'));

  // Path traversal and leftovers.
  const probes = [
    ['/admin/..%2f..%2f..%2fetc%2fpasswd', /root:.*:0:0:/],
    ['/admin/%2e%2e/%2e%2e/%2e%2e/etc/passwd', /root:.*:0:0:/],
    ['/admin/assets/..%2f..%2f..%2f..%2fetc%2fkumatanga%2fkt-core.env', /KT_(ADMIN_TOKEN|DS_SIGNING_SEED)/],
    ['/.env', /KT_|DATABASE_URL/],
    ['/.git/config', /\[core\]/],
    ['/kt-core.env', /KT_/],
    ['/metrics', /^# (HELP|TYPE)/m],
    ['/nginx_status', /Active connections/],
    ['/server-status', /Apache/],
  ];
  let leaks = 0;
  for (const [path, re] of probes) {
    const r = await t.request('GET', path, { headers: { accept: '*/*' } });
    if (r.status === 200 && re.test(r.body.toString('utf8'))) {
      leaks++;
      out.push(F(M, `leak:${path}`, 'No file disclosure', 'FAIL', 'CRITICAL', `${path} returned sensitive content.`));
    }
  }
  if (!leaks) out.push(F(M, 'leak', 'No file disclosure / traversal', 'PASS', 'INFO', `${probes.length} traversal and leftover-file probes returned nothing sensitive.`));

  // Error pages must not leak internals.
  const bad = await t.request('POST', '/v1/auth/login', { body: '{"chain":', headers: { 'content-type': 'application/json' } });
  const txt = bad.body.toString('utf8');
  out.push(/panicked|backtrace|sqlx|postgres|at src\/|\.rs:\d+/i.test(txt)
    ? F(M, 'errors', 'Errors do not leak internals', 'FAIL', 'MEDIUM', `Malformed JSON → ${bad.status}: ${txt.slice(0, 160)}`)
    : F(M, 'errors', 'Errors do not leak internals', 'PASS', 'INFO', `Malformed JSON → ${bad.status} without stack or SQL detail.`));
  return out;
}

// ───────────────────────────────────────────────────────────── 3. Network exposure
export async function portsModule(t) {
  const M = 'ports';
  const addr = await t.address();
  if (/^127\.|^::1$/.test(addr)) {
    return [F(M, 'ports', 'Network exposure', 'SKIP', 'INFO', 'Target is this machine (loopback): run the scan from another computer on the network to see what the firewall lets through.')];
  }
  const expected = { 22: 'SSH (restrict with --ssh-depuis)', 80: 'HTTP redirect', 443: 'HTTPS + ICE-TCP' };
  const internal = {
    5432: 'PostgreSQL', 8180: 'kt-core (behind nginx)', 8443: 'nginx TLS backend', 7881: 'ICE-TCP backend',
    8333: 'SeaweedFS S3', 9333: 'SeaweedFS master', 8080: 'SeaweedFS volume', 8888: 'SeaweedFS filer', 9000: 'MinIO', 9001: 'MinIO console',
    8899: 'JMAP bridge (must stay on loopback)', 6379: 'Redis', 2375: 'Docker API', 3000: 'dev server', 5000: 'dev server',
  };
  const mail = { 25: 'SMTP (only with courriel activé)', 587: 'Submission', 465: 'SMTPS', 993: 'IMAPS', 143: 'IMAP' };
  const out = [];
  const open = [];
  for (const [port, what] of Object.entries({ ...expected, ...internal, ...mail })) {
    const s = await t.tcpOpen(Number(port));
    if (s === 'open') open.push(port);
    if (internal[port]) {
      out.push(s === 'open'
        ? F(M, `port-${port}`, `${what} not reachable`, 'FAIL', port === '5432' || port === '2375' ? 'CRITICAL' : 'HIGH', `TCP ${port} (${what}) is reachable from this machine. It must listen on 127.0.0.1 or be dropped by the firewall.`, { fix: 'kumatanga pare-feu (nftables default drop), and bind the service to 127.0.0.1.' })
        : null);
    } else if (mail[port] && s === 'open') {
      out.push(F(M, `port-${port}`, `${what}`, 'INFO', 'INFO', `TCP ${port} open: expected only if the mail gateway is enabled.`));
    }
  }
  const unexpectedClosed = Object.keys(internal).every((p) => !open.includes(p));
  if (unexpectedClosed) out.push(F(M, 'ports-internal', 'Internal services not reachable', 'PASS', 'INFO', `${Object.keys(internal).length} internal ports closed or filtered.`));
  out.push(F(M, 'ports-open', 'Open TCP ports', 'INFO', 'INFO', `Open: ${open.join(', ') || 'none'}.` + (open.includes('22') ? ' SSH is open: limit it to the admin network (installer option --ssh-depuis).' : '')));
  return out.filter(Boolean);
}

// ───────────────────────────────────────────────────────────── 4. Authentication required everywhere
const DEVICE_ROUTES = [
  ['GET', '/v1/users?q=a'], ['GET', '/v1/users/00000000000000000000000000000000'], ['GET', '/v1/users/00000000000000000000000000000000/devices'],
  ['PUT', '/v1/me/name'], ['GET', '/v1/devices/00000000000000000000000000000000'], ['GET', '/v1/ds-key'], ['GET', '/v1/keys/count'],
  ['PUT', '/v1/keys/signed-prekey'], ['POST', '/v1/keys/one-time-prekeys'], ['GET', '/v1/devices/00000000000000000000000000000000/bundle'],
  ['POST', '/v1/mls/key-packages'], ['GET', '/v1/devices/00000000000000000000000000000000/key-package'],
  ['GET', '/v1/messages'], ['POST', '/v1/messages'], ['POST', '/v1/messages/ack'], ['POST', '/v1/messages/relay'],
  ['POST', '/v1/calls'], ['GET', `/v1/calls/active?conversation_id=${'0'.repeat(64)}`], ['POST', '/v1/calls/00000000000000000000000000000000/join'],
  ['POST', '/v1/groups/commit'], ['POST', '/v1/groups/proposal'], ['POST', '/v1/groups/message'], ['GET', '/v1/groups/AAAA/group-info'],
  ['GET', '/v1/escrow-certs'], ['GET', '/v1/mail/config'], ['GET', '/v1/mail/lookup?address=a@b.c'],
  ['GET', '/v1/files/00000000000000000000000000000000'], ['PUT', '/v1/files/00000000000000000000000000000000'],
  ['GET', '/v1/mail/delegations'], ['GET', '/v1/mail/groups'],
  ['POST', '/v1/peer/directory'], ['GET', '/v1/peer/pull'], ['POST', '/v1/peer/push'], ['GET', '/v1/peer/files/00000000000000000000000000000000'],
];
const ADMIN_ROUTES = [
  ['GET', '/v1/admin/overview'], ['GET', '/v1/admin/users'], ['GET', '/v1/admin/escrow-certs'], ['PUT', '/v1/admin/escrow-certs'],
  ['POST', '/v1/admin/devices/00000000000000000000000000000000/revoke'], ['GET', '/v1/admin/calls'], ['GET', '/v1/admin/archive?user=00'],
  ['PUT', '/v1/admin/mail/addresses'], ['PUT', '/v1/admin/mail/gateway'], ['GET', '/v1/admin/me'], ['GET', '/v1/admin/admins'],
  ['POST', '/v1/admin/invitations'], ['GET', '/v1/admin/requests'], ['GET', '/v1/admin/audit'], ['GET', '/v1/admin/audit/verify'],
  ['POST', '/v1/admin/admins/x/unlock'], ['POST', '/v1/admin/admins/x/reset'], ['POST', '/v1/admin/admins/x/disable'],
  ['GET', '/v1/admin/mail/delegations'], ['GET', '/v1/admin/mail/groups'],
];

async function sweep(t, routes, token) {
  const leaks = [];
  for (const [m, p] of routes) {
    const r = await t.request(m, p, { token, body: m === 'GET' ? undefined : {} });
    // 404/405: route absent on this version. 401/403: refused. Anything else = served.
    if (![401, 403, 404, 405].includes(r.status)) leaks.push(`${m} ${p} → ${r.status || r.error}`);
  }
  return leaks;
}

export async function authRequiredModule(t) {
  const M = 'authn';
  const out = [];
  const forged = b64u(rand(32));
  for (const [label, token] of [['no token', undefined], ['random token', forged], ['malformed token', 'Bearer.. "\'<x>']]) {
    const dev = await sweep(t, DEVICE_ROUTES, token);
    const adm = await sweep(t, ADMIN_ROUTES, token);
    const leaks = [...dev, ...adm];
    out.push(leaks.length
      ? F(M, `unauth:${label}`, `Every API route refuses ${label}`, 'FAIL', 'CRITICAL', `Served without valid credentials: ${leaks.join('; ')}`)
      : F(M, `unauth:${label}`, `Every API route refuses ${label}`, 'PASS', 'INFO', `${DEVICE_ROUTES.length + ADMIN_ROUTES.length} routes refused.`));
  }
  return out;
}

// ───────────────────────────────────────────────────────────── 5. Device enrolment, login, revocation
export async function deviceModule(t, { codeA, codeRevoke, adminToken }) {
  const M = 'devices';
  const out = [];
  if (!codeA) {
    out.push(F(M, 'device', 'Device login checks', 'SKIP', 'INFO', 'Give a test enrolment code with --device-code (kt-admin add-device --user <TEST user> --class desktop --out scanner-a.json).'));
    return { out, tokenA: null };
  }
  const ok = await login(t, codeA);
  if (ok.status !== 200 || !ok.token) {
    out.push(F(M, 'login', 'Test device can log in', 'FAIL', 'HIGH', `Login with ${codeA.path} → ${ok.status} ${ok.error || ''}. Is the code for this organisation and still valid?`));
    return { out, tokenA: null };
  }
  out.push(F(M, 'login', 'Test device can log in', 'PASS', 'INFO', `Signed challenge accepted (device ${codeA.deviceId}).`));
  const tokenA = ok.token;

  const rep = await replay(t, ok.body);
  out.push(rep === 401 ? F(M, 'replay', 'Challenge cannot be replayed', 'PASS', 'INFO', 'Second use of the same signed challenge → 401.')
    : F(M, 'replay', 'Challenge cannot be replayed', 'FAIL', 'CRITICAL', `Replaying a used login → ${rep}. Challenges must be single use.`));

  const bad = await login(t, codeA, { tamper: 'sig' });
  out.push(bad.status === 401 ? F(M, 'badsig', 'Forged signature refused', 'PASS', 'INFO', 'One flipped bit in the signature → 401.')
    : F(M, 'badsig', 'Forged signature refused', 'FAIL', 'CRITICAL', `Tampered signature → ${bad.status}.`));

  const org = await login(t, codeA, { tamper: 'org' });
  out.push(org.status === 401 ? F(M, 'org', 'Signature bound to the organisation', 'PASS', 'INFO', 'Signature over another org id → 401.')
    : F(M, 'org', 'Signature bound to the organisation', 'FAIL', 'HIGH', `Signature over a foreign org id → ${org.status}.`));

  // A chain whose device certificate is altered (device id changed) must fail.
  const chain = Buffer.from(codeA.chain); chain[340] ^= 0xff;
  const forgedCode = { ...codeA, chain };
  const fc = await login(t, forgedCode);
  out.push(fc.status === 401 ? F(M, 'chain', 'Altered certificate chain refused', 'PASS', 'INFO', 'Device id changed inside the chain → 401.')
    : F(M, 'chain', 'Altered certificate chain refused', 'FAIL', 'CRITICAL', `Altered chain → ${fc.status}: certificates are not verified.`));

  const old = await t.request('POST', '/v1/auth/login', { body: { chain: b64u(codeA.chain), challenge: b64u(rand(32)), signature: b64u(rand(64)) } });
  out.push(old.status === 401 ? F(M, 'unknown-chal', 'Unknown challenge refused', 'PASS', 'INFO', 'Self-made challenge → 401.')
    : F(M, 'unknown-chal', 'Unknown challenge refused', 'FAIL', 'CRITICAL', `Self-made challenge → ${old.status}.`));

  // Revocation (opt-in: revokes the given throwaway device).
  if (codeRevoke && adminToken) {
    const before = await login(t, codeRevoke);
    if (before.status === 403) {
      out.push(F(M, 'revoke', 'Revoked device is locked out', 'PASS', 'INFO', 'This device was already revoked: login → 403.'));
    } else if (before.status !== 200) {
      out.push(F(M, 'revoke', 'Revoked device is locked out', 'SKIP', 'INFO', `Could not log in the revocation test device (${before.status}).`));
    } else {
      const rv = await t.request('POST', `/v1/admin/devices/${codeRevoke.deviceId}/revoke`, { token: adminToken, body: {} });
      if (rv.status !== 200) {
        out.push(F(M, 'revoke', 'Revoked device is locked out', 'SKIP', 'INFO', `Admin revoke → ${rv.status} ${rv.json?.error || ''}.`));
      } else {
        const use = await t.request('GET', '/v1/messages', { token: before.token });
        const again = await login(t, codeRevoke);
        const good = (use.status === 401 || use.status === 403) && again.status === 403;
        out.push(good ? F(M, 'revoke', 'Revoked device is locked out', 'PASS', 'INFO', 'After revocation its live token → 401 and a new login → 403 "device revoked". (The test device is now revoked.)')
          : F(M, 'revoke', 'Revoked device is locked out', 'FAIL', 'CRITICAL', `After revocation: existing token → ${use.status}, new login → ${again.status}.`));
      }
    }
  } else if (codeRevoke) {
    const r = await login(t, codeRevoke);
    out.push(r.status === 403 ? F(M, 'revoke', 'Revoked device is locked out', 'PASS', 'INFO', 'Login of the revoked device → 403.')
      : F(M, 'revoke', 'Revoked device is locked out', r.status === 200 ? 'WARN' : 'SKIP', 'HIGH', `Login → ${r.status}. Revoke this device in the console (Appareils) and run again, or add --admin-token to let the scanner revoke it.`));
  }
  return { out, tokenA };
}

// ───────────────────────────────────────────────────────────── 6. Authorization (RBAC, BOLA)
export async function authzModule(t, { tokenA, codeA, tokenB, codeB, adminToken, groupId }) {
  const M = 'authz';
  const out = [];
  if (!tokenA) {
    out.push(F(M, 'authz', 'Authorization checks', 'SKIP', 'INFO', 'Needs --device-code.'));
    return out;
  }
  // Device → admin API.
  const leaks = await sweep(t, ADMIN_ROUTES, tokenA);
  out.push(leaks.length ? F(M, 'rbac-dev-admin', 'Device token cannot use the admin API', 'FAIL', 'CRITICAL', leaks.join('; '))
    : F(M, 'rbac-dev-admin', 'Device token cannot use the admin API', 'PASS', 'INFO', `${ADMIN_ROUTES.length} admin routes refused a device token.`));

  // Device → office-server peer API.
  const peer = [];
  for (const [m, p] of [['POST', '/v1/peer/directory'], ['GET', '/v1/peer/pull'], ['POST', '/v1/peer/ack'], ['GET', '/v1/peer/key-package-stock']]) {
    const r = await t.request(m, p, { token: tokenA, body: m === 'GET' ? undefined : {} });
    if (r.status === 200) peer.push(`${m} ${p}`);
  }
  out.push(peer.length ? F(M, 'rbac-peer', 'Only office servers use the peer API', 'FAIL', 'HIGH', peer.join('; '))
    : F(M, 'rbac-peer', 'Only office servers use the peer API', 'PASS', 'INFO', 'Peer routes refused a phone/desktop device.'));

  // Groups: GroupInfo of a group the device is not in.
  const gid = groupId || b64u(rand(32));
  const gi = await t.request('GET', `/v1/groups/${gid}/group-info`, { token: tokenA });
  if (groupId) {
    out.push(gi.status === 200
      ? F(M, 'bola-groupinfo', 'Group membership hidden from non-members', 'FAIL', 'HIGH',
        'A device outside the group read its GroupInfo (full member list) and could join it by external commit.',
        { fix: 'kt-core groups.rs: serve group-info and accept NewMemberCommit only for devices of a user already in the group (fixed in Kumatanga claude/project-thread-lwikuo).' })
      : F(M, 'bola-groupinfo', 'Group membership hidden from non-members', 'PASS', 'INFO', `GroupInfo of a foreign group → ${gi.status}.`));
  } else {
    out.push(F(M, 'bola-groupinfo', 'Group membership hidden from non-members', gi.status === 404 ? 'INFO' : 'WARN', 'LOW',
      `Random group id → ${gi.status}. For the real test pass --group-id <base64url id of a group the test user is NOT in>.`));
  }

  // Calls in someone else's conversation.
  const act = await t.request('GET', `/v1/calls/active?conversation_id=${hex(rand(32))}`, { token: tokenA });
  out.push([403, 404, 503].includes(act.status) ? F(M, 'bola-calls', 'Calls limited to participants', 'PASS', 'INFO', `Active call of a foreign conversation → ${act.status}.`)
    : F(M, 'bola-calls', 'Calls limited to participants', 'FAIL', 'HIGH', `Foreign conversation → ${act.status}.`));
  const join = await t.request('POST', `/v1/calls/${hex(rand(16))}/join`, { token: tokenA, body: { offer: 'v=0' } });
  out.push([403, 404, 503].includes(join.status) ? F(M, 'bola-join', 'Cannot join an unknown call', 'PASS', 'INFO', `→ ${join.status}.`)
    : F(M, 'bola-join', 'Cannot join an unknown call', 'FAIL', 'HIGH', `→ ${join.status}.`));

  // Sending as another device.
  const env = await t.request('POST', '/v1/messages', { token: tokenA, body: { envelope: b64u(rand(200)), recipients: [] } });
  out.push([400, 403, 422].includes(env.status) ? F(M, 'msg-garbage', 'Malformed envelopes refused', 'PASS', 'INFO', `Random envelope → ${env.status}.`)
    : F(M, 'msg-garbage', 'Malformed envelopes refused', 'FAIL', 'MEDIUM', `Random envelope → ${env.status}.`));

  // Mail delegation (ADR 0024): a device can only act on its own mailbox.
  const dl = await t.request('GET', '/v1/mail/delegations', { token: tokenA });
  if (dl.status === 404) {
    out.push(F(M, 'delegation', 'Mail delegation authorization', 'SKIP', 'INFO', 'Delegation API not on this server version (Admin center v2 not deployed).'));
  } else {
    const forge = await t.request('POST', '/v1/mail/delegations', { token: tokenA, body: { cert: b64u(rand(180)) } });
    out.push([400, 403].includes(forge.status) ? F(M, 'delegation-forge', 'Forged delegation certificate refused', 'PASS', 'INFO', `Random certificate → ${forge.status}.`)
      : F(M, 'delegation-forge', 'Forged delegation certificate refused', 'FAIL', 'CRITICAL', `Random certificate → ${forge.status}.`));
    const ref = await t.request('POST', '/v1/mail/delegations/refuse', { token: tokenA, body: { delegate: hex(rand(16)) } });
    out.push([400, 404].includes(ref.status) ? F(M, 'delegation-refuse', 'Refusal limited to own proposals', 'PASS', 'INFO', `→ ${ref.status}.`)
      : F(M, 'delegation-refuse', 'Refusal limited to own proposals', 'WARN', 'LOW', `→ ${ref.status}.`));
    const adm = await t.request('POST', '/v1/admin/mail/delegations', { token: tokenA, body: {} });
    out.push([401, 403].includes(adm.status) ? F(M, 'delegation-admin', 'Only admins propose delegations', 'PASS', 'INFO', `Device → admin delegation API: ${adm.status}.`)
      : F(M, 'delegation-admin', 'Only admins propose delegations', 'FAIL', 'CRITICAL', `Device → admin delegation API: ${adm.status}.`));
    if (tokenB && codeB) {
      const mine = JSON.stringify(dl.json || {});
      out.push(mine.includes(codeB.userId) && !mine.includes(codeA.userId)
        ? F(M, 'delegation-scope', 'Delegations listed only for their parties', 'FAIL', 'HIGH', 'Device A sees delegations of user B.')
        : F(M, 'delegation-scope', 'Delegations listed only for their parties', 'PASS', 'INFO', 'Device A sees only its own delegations.'));
    }
  }

  // Admin token on device routes, and audit chain integrity.
  if (adminToken) {
    const r = await t.request('GET', '/v1/messages', { token: adminToken });
    out.push(r.status === 401 ? F(M, 'rbac-admin-dev', 'Admin token cannot read device queues', 'PASS', 'INFO', 'Admin credential on /v1/messages → 401.')
      : F(M, 'rbac-admin-dev', 'Admin token cannot read device queues', 'FAIL', 'HIGH', `Admin credential on /v1/messages → ${r.status}.`));
    const v = await t.request('GET', '/v1/admin/audit/verify', { token: adminToken });
    if (v.status === 200) {
      const okChain = v.json && (v.json.ok === true || v.json.valid === true || v.json.intact === true);
      out.push(okChain ? F(M, 'audit-chain', 'Admin journal hash chain intact', 'PASS', 'INFO', JSON.stringify(v.json).slice(0, 160))
        : F(M, 'audit-chain', 'Admin journal hash chain intact', 'WARN', 'HIGH', `audit/verify → ${JSON.stringify(v.json).slice(0, 200)}`));
    }
    const arc = await t.request('GET', '/v1/admin/archive?user=00000000000000000000000000000000&from=0&to=1', { token: adminToken });
    out.push(arc.status === 403 ? F(M, 'two-person', 'Archive export needs a second admin', 'PASS', 'INFO', 'Direct archive export with a single credential → 403 (two-person rule).')
      : arc.status === 200
        ? F(M, 'two-person', 'Archive export needs a second admin', 'WARN', 'HIGH',
          'The two-person rule is not on yet: one credential exported the compliance archive directly. It switches on for good when a second admin account is active (ADR 0018).',
          { fix: 'Console › Administrateurs: invite and activate a second admin before real data arrives.' })
        : F(M, 'two-person', 'Archive export needs a second admin', 'INFO', 'INFO', `Direct archive export → ${arc.status}.`));
  }
  return out;
}

// ───────────────────────────────────────────────────────────── 7. Admin sign-in
export async function adminLoginModule(t) {
  const M = 'admin';
  const out = [];
  const ghost = `rac-scan-${hex(rand(4))}`;
  const r1 = await t.request('POST', '/v1/admin/login', { body: { login: ghost, password: 'x'.repeat(12), totp: '000000' } });
  out.push(r1.status === 401 ? F(M, 'login-unknown', 'Unknown admin login → plain 401', 'PASS', 'INFO', `${r1.status} ${r1.json?.error || ''}`)
    : F(M, 'login-unknown', 'Unknown admin login → plain 401', r1.status === 429 ? 'INFO' : 'FAIL', 'MEDIUM', `Unknown login → ${r1.status}.`));
  const r2 = await t.request('POST', '/v1/admin/login', { body: { login: "admin' OR '1'='1", password: "' OR 1=1 --", totp: '000000' } });
  out.push([400, 401, 422, 429].includes(r2.status) ? F(M, 'login-sqli', 'Login resists SQL injection', 'PASS', 'INFO', `→ ${r2.status}.`)
    : F(M, 'login-sqli', 'Login resists SQL injection', 'FAIL', 'CRITICAL', `→ ${r2.status}.`));
  const r3 = await t.request('POST', '/v1/admin/invitations/open', { body: { code: `kti_${b64u(rand(24))}` } });
  out.push([400, 401, 403, 404, 422, 429].includes(r3.status) ? F(M, 'invite-forge', 'Forged invitation refused', 'PASS', 'INFO', `→ ${r3.status}.`)
    : F(M, 'invite-forge', 'Forged invitation refused', 'FAIL', 'CRITICAL', `→ ${r3.status}.`));
  const r4 = await t.request('POST', '/v1/admin/break-glass', { body: {} });
  out.push([400, 401, 403, 422, 429].includes(r4.status) ? F(M, 'break-glass', 'Break-glass needs the Org Root signature', 'PASS', 'INFO', `Unsigned → ${r4.status}.`)
    : F(M, 'break-glass', 'Break-glass needs the Org Root signature', 'FAIL', 'CRITICAL', `Unsigned → ${r4.status}.`));
  return out;
}

// ───────────────────────────────────────────────────────────── 8. Rate limiting
export async function rateModule(t, { burst = 30 } = {}) {
  const M = 'rate';
  const out = [];
  const fire = async (n, fn) => {
    const codes = [];
    for (let i = 0; i < n; i++) { codes.push((await fn()).status); if (codes.at(-1) === 429) break; }
    return codes;
  };
  const saved = t.pace; t.pace = 0;
  try {
    const ch = await fire(burst, () => t.request('POST', '/v1/auth/challenge', { body: {}, noPace: true }));
    out.push(ch.includes(429)
      ? F(M, 'rate-challenge', 'Device challenge is rate limited', 'PASS', 'INFO', `429 after ${ch.length} requests.`)
      : F(M, 'rate-challenge', 'Device challenge is rate limited', 'FAIL', 'MEDIUM', `${ch.length} unauthenticated challenges in a burst, none refused (each one writes a database row).`,
        { fix: 'nginx: limit_req_zone $binary_remote_addr zone=kt_device_auth:1m rate=5r/s; location ^~ /v1/auth/ { limit_req zone=kt_device_auth burst=20 nodelay; … }' }));
    const n = Math.min(burst, 15);
    const ghost = `rac-scan-${hex(rand(4))}`;
    const lg = await fire(n, () => t.request('POST', '/v1/admin/login', { body: { login: ghost, password: 'x', totp: '000000' }, noPace: true }));
    out.push(lg.includes(429)
      ? F(M, 'rate-admin', 'Admin sign-in is rate limited', 'PASS', 'INFO', `429 after ${lg.length} attempts.`)
      : F(M, 'rate-admin', 'Admin sign-in is rate limited', 'FAIL', 'HIGH',
        `${lg.length} admin sign-ins in a burst, none refused. Each costs an Argon2id hash (CPU exhaustion) and anyone on the network can lock every admin with 3 guesses each (no timed unlock).`,
        { fix: 'nginx: limit_req_zone $binary_remote_addr zone=kt_admin_auth:1m rate=10r/m; location ~ ^/v1/admin/(login|invitations/open|invitations/accept|break-glass)$ { limit_req zone=kt_admin_auth burst=5 nodelay; … }' }));
  } finally { t.pace = saved; }
  return out;
}
