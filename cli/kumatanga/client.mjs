// RAC-TesTing · Kumatanga profile — client key storage on THIS computer
// (Kumatanga desktop app, Tauri). Read-only: it looks at files and settings, it
// never opens the keychain secret and never uploads anything.

import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { readFile, readdir, stat, open } from 'node:fs/promises';
import { execFile } from 'node:child_process';

const APP_ID = 'bf.sentri.kumatanga';
const M = 'client';
const F = (id, title, status, severity, detail, extra = {}) =>
  ({ module: M, id, title, status, severity: status === 'PASS' || status === 'SKIP' ? 'INFO' : severity, detail, ...extra });

const run = (cmd, args) => new Promise((resolve) => {
  execFile(cmd, args, { windowsHide: true, timeout: 10000 }, (err, stdout, stderr) => resolve({ err, out: String(stdout || '') + String(stderr || '') }));
});

export function defaultDataDir() {
  const home = os.homedir();
  if (process.platform === 'win32') return path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), APP_ID);
  if (process.platform === 'darwin') return path.join(home, 'Library', 'Application Support', APP_ID);
  return path.join(process.env.XDG_DATA_HOME || path.join(home, '.local', 'share'), APP_ID);
}

async function exists(p) { try { return await stat(p); } catch { return null; } }

async function head(p, n) {
  const fh = await open(p, 'r');
  try { const b = Buffer.alloc(n); const { bytesRead } = await fh.read(b, 0, n, 0); return b.subarray(0, bytesRead); } finally { await fh.close(); }
}

/** Files under `dir` (depth-limited) that look like Kumatanga enrolment codes. */
async function findCodes(dir, depth = 3, found = [], budget = { files: 4000 }) {
  let entries;
  try { entries = await readdir(dir, { withFileTypes: true }); } catch { return found; }
  for (const e of entries) {
    if (budget.files-- <= 0) break;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (depth > 0 && !e.name.startsWith('.') && e.name !== 'node_modules') await findCodes(p, depth - 1, found, budget);
    } else if (e.isFile() && /\.(json|txt|kt|code)$|^[^.]+$/i.test(e.name)) {
      const s = await exists(p);
      if (!s || s.size > 262144) continue;
      try {
        const t = await readFile(p, 'utf8');
        if (/"sig_seed"\s*:/.test(t) && /"chain"\s*:/.test(t)) found.push(p);
      } catch { /* unreadable */ }
    }
  }
  return found;
}

function lanAddresses() {
  return Object.values(os.networkInterfaces()).flat().filter((a) => a && a.family === 'IPv4' && !a.internal).map((a) => a.address);
}

const tcpOpen = (host, port) => new Promise((resolve) => {
  const s = net.connect({ host, port, timeout: 1500 });
  s.on('connect', () => { s.destroy(); resolve(true); });
  s.on('timeout', () => { s.destroy(); resolve(false); });
  s.on('error', () => resolve(false));
});

export async function clientModule({ dataDir, searchDirs = [] }) {
  const out = [];
  const dir = dataDir || defaultDataDir();
  const db = path.join(dir, 'kumatanga.db');

  if (!(await exists(dir))) {
    out.push(F('client-dir', 'Desktop app data', 'SKIP', 'INFO', `No Kumatanga desktop data at ${dir} (app not enrolled on this computer, or pass --data-dir).`));
  } else if (!(await exists(db))) {
    out.push(F('client-db', 'Local database', 'SKIP', 'INFO', `No kumatanga.db in ${dir}.`));
  } else {
    const h = await head(db, 16);
    const plainSqlite = h.toString('latin1').startsWith('SQLite format 3');
    out.push(plainSqlite
      ? F('client-db', 'Local database encrypted at rest', 'WARN', 'MEDIUM',
        'kumatanga.db is a plain SQLite file. Message bodies, names, sessions and keys inside it are sealed with the key held in the OS keychain, but table structure, ids, timestamps and counts are readable by anyone who copies the file (T7 stolen laptop).',
        { fix: 'Planned before the pilot: SQLCipher keyed from the keychain (ADR 0003). Meanwhile require BitLocker on every laptop.' })
      : F('client-db', 'Local database encrypted at rest', 'PASS', 'INFO', 'kumatanga.db is not a plain SQLite file (encrypted).'));

    // Raw key material must never sit in the database in the clear.
    const whole = await readFile(db);
    const leaked = ['"sig_seed"', '"ddh_secret"', 'BEGIN PRIVATE KEY', 'local-storage-key'].filter((m) => whole.includes(Buffer.from(m)));
    out.push(leaked.length
      ? F('client-db-secrets', 'No raw secrets in the database', 'FAIL', 'HIGH', `Found ${leaked.join(', ')} in kumatanga.db.`)
      : F('client-db-secrets', 'No raw secrets in the database', 'PASS', 'INFO', 'No enrolment-code fields or PEM keys in the clear.'));

    if (process.platform === 'win32') {
      const acl = await run('icacls', [db]);
      const broad = /(Everyone|Tout le monde|BUILTIN\\Users|BUILTIN\\Utilisateurs|Authenticated Users|Utilisateurs authentifiés):\([^)]*(R|F|M|RX)/i.test(acl.out);
      out.push(acl.err
        ? F('client-acl', 'Database readable only by its owner', 'SKIP', 'INFO', `icacls failed: ${acl.err.message}`)
        : broad
          ? F('client-acl', 'Database readable only by its owner', 'FAIL', 'MEDIUM', `Other accounts on this PC can read kumatanga.db:\n${acl.out.trim()}`, { fix: 'icacls "%APPDATA%\\bf.sentri.kumatanga" /inheritance:r /grant:r "%USERNAME%":(OI)(CI)F' })
          : F('client-acl', 'Database readable only by its owner', 'PASS', 'INFO', 'Only the user, SYSTEM and Administrators have access.'));
    } else {
      const s = await exists(db);
      const mode = s.mode & 0o777;
      out.push(mode & 0o077
        ? F('client-acl', 'Database readable only by its owner', 'FAIL', 'MEDIUM', `kumatanga.db mode is ${mode.toString(8)}.`, { fix: `chmod 600 "${db}"` })
        : F('client-acl', 'Database readable only by its owner', 'PASS', 'INFO', `Mode ${mode.toString(8)}.`));
    }
  }

  // Local storage key in the OS keychain.
  if (process.platform === 'win32') {
    const ck = await run('cmdkey', ['/list']);
    out.push(new RegExp(APP_ID.replace(/\./g, '\\.'), 'i').test(ck.out)
      ? F('client-keychain', 'Local storage key in Windows Credential Manager', 'PASS', 'INFO', `Entry for ${APP_ID} found (value not read).`)
      : F('client-keychain', 'Local storage key in Windows Credential Manager', (await exists(db)) ? 'WARN' : 'SKIP', 'MEDIUM', `No Credential Manager entry for ${APP_ID}.`));
  } else {
    out.push(F('client-keychain', 'Local storage key in the OS keychain', 'INFO', 'INFO', 'Checked on Windows only (Credential Manager).'));
  }

  // Enrolment codes left on disk are complete device credentials.
  const home = os.homedir();
  const dirs = [...new Set([...searchDirs, ...['Downloads', 'Desktop', 'Documents', 'Téléchargements', 'Bureau'].map((d) => path.join(home, d)), dir])];
  const codes = [];
  for (const d of dirs) if (await exists(d)) await findCodes(d, 3, codes);
  out.push(codes.length
    ? F('client-codes', 'No enrolment codes left on disk', 'FAIL', 'HIGH',
      `These files hold a device's secret keys (anyone who copies one can log in as that device until it is revoked):\n${codes.map((c) => '  ' + c).join('\n')}`,
      { fix: 'Delete them once the device is enrolled (kt-admin prints: "hand it over on site … then delete it"). Revoke any device whose code was copied.' })
    : F('client-codes', 'No enrolment codes left on disk', 'PASS', 'INFO', `Searched ${dirs.length} folders.`));

  // The JMAP bridge must listen on loopback only.
  const lan = lanAddresses();
  const exposed = [];
  for (const a of lan) if (await tcpOpen(a, 8899)) exposed.push(a);
  out.push(exposed.length
    ? F('client-jmap', 'Mail bridge (JMAP) on loopback only', 'FAIL', 'HIGH', `Port 8899 answers on ${exposed.join(', ')}: other machines on the network can reach the decrypted mailbox API.`)
    : F('client-jmap', 'Mail bridge (JMAP) on loopback only', 'PASS', 'INFO', `Port 8899 not reachable on ${lan.join(', ') || 'any LAN address'}.`));

  out.push(F('client-android', 'Android key storage', 'INFO', 'INFO', 'Not reachable from a PC. Source review (Dec 2026): allowBackup="false", no full backup, local key wrapped by a non-exportable Android Keystore AES-256-GCM key (security/LocalKey.kt).'));
  return out;
}
