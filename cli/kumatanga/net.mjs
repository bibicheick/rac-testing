// RAC-TesTing · Kumatanga profile — network helpers (Node 18+, no dependencies).
//
// Every request goes to ONE target, paced (default 150 ms apart), with a clear
// user agent. TLS is verified against the organisation's private CA (--ca), and
// the TLS server name can differ from the address dialled (--ip), so the VM can be
// reached by IP while its certificate names kumatanga.sentri.test.

import https from 'node:https';
import http from 'node:http';
import tls from 'node:tls';
import net from 'node:net';
import dns from 'node:dns/promises';

export const UA = 'RAC-TesTing-Kumatanga/1.0 (authorized assessment)';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class Target {
  /**
   * @param {object} o
   * @param {URL} o.url        https://name[:port]
   * @param {string} [o.ip]    address to dial instead of resolving the name
   * @param {Buffer} [o.ca]    PEM of the organisation's CA
   * @param {boolean} [o.insecure] skip certificate verification (reported)
   * @param {number} [o.pace]  ms between requests
   */
  constructor({ url, ip, ca, insecure = false, pace = 150 }) {
    this.url = url;
    this.name = url.hostname;
    this.port = Number(url.port || 443);
    this.ip = ip || null;
    this.ca = ca || undefined;
    this.insecure = insecure;
    this.pace = pace;
    this.last = 0;
    this.count = 0;
  }

  /** The address actually dialled. */
  async address() {
    if (this.ip) return this.ip;
    if (net.isIP(this.name)) return this.name;
    const r = await dns.lookup(this.name);
    return r.address;
  }

  async wait() {
    const d = this.last + this.pace - Date.now();
    if (d > 0) await sleep(d);
    this.last = Date.now();
    this.count++;
  }

  tlsOptions(extra = {}) {
    return {
      host: this.ip || this.name,
      port: this.port,
      servername: net.isIP(this.name) ? undefined : this.name,
      ca: this.ca,
      rejectUnauthorized: !this.insecure,
      ...extra,
    };
  }

  /**
   * One HTTPS request. Never throws for HTTP status codes.
   * @returns {Promise<{status:number, headers:object, body:Buffer, json:any, ms:number, error?:string}>}
   */
  async request(method, path, { headers = {}, body, token, timeout = 15000, noPace = false } = {}) {
    if (!noPace) await this.wait(); else this.count++;
    const h = { 'user-agent': UA, host: this.url.host, accept: 'application/json', ...headers };
    if (token) h.authorization = `Bearer ${token}`;
    let payload;
    if (body !== undefined) {
      payload = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
      if (!h['content-type']) h['content-type'] = 'application/json';
      h['content-length'] = payload.length;
    }
    const t0 = Date.now();
    return new Promise((resolve) => {
      const req = https.request({ ...this.tlsOptions(), method, path, headers: h, agent: false, timeout }, (res) => {
        const chunks = [];
        res.on('data', (c) => { if (chunks.reduce((n, x) => n + x.length, 0) < 2_000_000) chunks.push(c); });
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          let json = null;
          try { json = JSON.parse(buf.toString('utf8')); } catch { /* not JSON */ }
          resolve({ status: res.statusCode, headers: res.headers, body: buf, json, ms: Date.now() - t0 });
        });
      });
      req.on('timeout', () => req.destroy(new Error('timed out')));
      req.on('error', (e) => resolve({ status: 0, headers: {}, body: Buffer.alloc(0), json: null, ms: Date.now() - t0, error: e.code || e.message }));
      if (payload) req.write(payload);
      req.end();
    });
  }

  /** Plain-HTTP request on port 80 (redirect check). */
  async plain(path = '/') {
    await this.wait();
    const host = await this.address();
    return new Promise((resolve) => {
      const req = http.request({ host, port: 80, path, method: 'GET', headers: { host: this.name, 'user-agent': UA }, timeout: 8000, agent: false }, (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
      });
      req.on('timeout', () => req.destroy(new Error('timed out')));
      req.on('error', (e) => resolve({ status: 0, headers: {}, error: e.code || e.message }));
      req.end();
    });
  }

  /** One TLS handshake with the given options; resolves with what was negotiated or the error. */
  async handshake(extra = {}) {
    await this.wait();
    return new Promise((resolve) => {
      const s = tls.connect({ ...this.tlsOptions(), ...extra, timeout: 8000 }, () => {
        const out = {
          ok: true,
          authorized: s.authorized,
          authError: s.authorizationError ? String(s.authorizationError) : null,
          protocol: s.getProtocol(),
          cipher: s.getCipher(),
          ephemeral: s.getEphemeralKeyInfo ? s.getEphemeralKeyInfo() : null,
          cert: s.getPeerCertificate(true),
        };
        s.end();
        resolve(out);
      });
      s.on('timeout', () => { s.destroy(); resolve({ ok: false, error: 'timed out' }); });
      s.on('error', (e) => resolve({ ok: false, error: e.code || e.message }));
    });
  }

  /** TCP connect test (port reachability only; nothing is sent). */
  async tcpOpen(port, timeout = 2500) {
    const host = await this.address();
    return new Promise((resolve) => {
      const s = net.connect({ host, port, timeout });
      s.on('connect', () => { s.destroy(); resolve('open'); });
      s.on('timeout', () => { s.destroy(); resolve('filtered'); });
      s.on('error', (e) => resolve(e.code === 'ECONNREFUSED' ? 'closed' : 'filtered'));
    });
  }
}

/** True for loopback, RFC 1918, link-local, CGNAT and unique-local addresses. */
export function isPrivateAddress(a) {
  if (net.isIPv4(a)) {
    const [x, y] = a.split('.').map(Number);
    return x === 10 || x === 127 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) ||
      (x === 169 && y === 254) || (x === 100 && y >= 64 && y <= 127);
  }
  if (net.isIPv6(a)) {
    const l = a.toLowerCase();
    return l === '::1' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80');
  }
  return false;
}
