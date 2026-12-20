// RAC-TesTing · Kumatanga profile — test-device login (kt-core ADR 0002 §2).
//
// A device logs in by signing "KT-v1 auth" || org_id || challenge with its
// Ed25519 device signing key. The scanner uses an enrolment code issued for a
// DEDICATED TEST USER (kt-admin add-device … --out scanner-a.json). The code holds
// that device's secret keys: it is read locally and never uploaded or printed.

import { readFile } from 'node:fs/promises';
import crypto from 'node:crypto';

const AUTH_LABEL = Buffer.from('KT-v1 auth');
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');

export const b64u = (b) => Buffer.from(b).toString('base64url');
export const unb64u = (s) => Buffer.from(String(s), 'base64url');

function bytesOfId(s) {
  if (/^[0-9a-f]{32}$/i.test(s)) return Buffer.from(s, 'hex');
  const b = unb64u(s);
  if (b.length !== 16) throw new Error('org_id must be 16 bytes');
  return b;
}

/** Read an enrolment code file (JSON as written by kt-admin add-device). */
export async function loadCode(path) {
  const raw = JSON.parse(await readFile(path, 'utf8'));
  for (const k of ['org_id', 'chain', 'sig_seed']) if (!raw[k]) throw new Error(`${path}: not a Kumatanga enrolment code (no ${k})`);
  const seed = unb64u(raw.sig_seed);
  if (seed.length !== 32) throw new Error(`${path}: bad sig_seed`);
  const chain = unb64u(raw.chain);
  return {
    path,
    orgId: bytesOfId(raw.org_id),
    chain,
    key: crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: 'der', type: 'pkcs8' }),
    name: raw.name || null,
    // DeviceChain = DirectoryKeyCert (128 B) || UserIdentityCert (176 B) ||
    // DeviceCertificate (org_id, user_id, device_id, …): kt-crypto certs.rs.
    userId: chain.length >= 352 ? chain.subarray(320, 336).toString('hex') : null,
    deviceId: chain.length >= 352 ? chain.subarray(336, 352).toString('hex') : null,
  };
}

export function sign(code, orgId, challenge) {
  return crypto.sign(null, Buffer.concat([AUTH_LABEL, orgId, challenge]), code.key);
}

export async function challenge(t) {
  const r = await t.request('POST', '/v1/auth/challenge', { body: {} });
  if (r.status !== 200 || !r.json?.challenge) return { r, challenge: null };
  return { r, challenge: unb64u(r.json.challenge) };
}

/** Full login. Returns { status, token, error }. */
export async function login(t, code, { tamper = null } = {}) {
  const { r, challenge: c } = await challenge(t);
  if (!c) return { status: r.status, token: null, error: `challenge: HTTP ${r.status}` };
  let orgId = code.orgId;
  let chal = c;
  if (tamper === 'org') orgId = Buffer.alloc(16, 0x41);
  let sig = sign(code, orgId, chal);
  if (tamper === 'sig') { sig = Buffer.from(sig); sig[10] ^= 0x01; }
  const body = { chain: b64u(code.chain), challenge: b64u(chal), signature: b64u(sig) };
  const res = await t.request('POST', '/v1/auth/login', { body });
  return { status: res.status, token: res.json?.token || null, error: res.json?.error || null, body, challenge: chal };
}

/** Replay a login body (same challenge) — must be refused. */
export async function replay(t, body) {
  const res = await t.request('POST', '/v1/auth/login', { body });
  return res.status;
}
