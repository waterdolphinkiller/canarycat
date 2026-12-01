import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export class HardenedServerError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'HardenedServerError';
  }
}

const MAX_BODY_BYTES = 256 * 1024; // 256 KB strict limit

/**
 * Validates that bind host is strictly 127.0.0.1 (blocks 0.0.0.0, ::, or external IPs).
 * @param {string} host
 */
export function assertLoopbackHost(host) {
  if (host !== '127.0.0.1') {
    throw new HardenedServerError(
      `Security Redline Violation: CanaryCat refuses non-loopback bind host "${host}". Only 127.0.0.1 is allowed.`
    );
  }
}

/**
 * Validates Host header to prevent DNS Rebinding attacks.
 * @param {string | undefined} hostHeader
 * @param {number} port
 * @returns {boolean}
 */
export function isValidHostHeader(hostHeader, port) {
  if (!hostHeader) return false;
  const allowed = new Set([
    `127.0.0.1:${port}`,
    `localhost:${port}`,
    '127.0.0.1',
    'localhost'
  ]);
  return allowed.has(hostHeader.toLowerCase());
}

/**
 * Validates Origin header when present to prevent cross-site requests from malicious tabs.
 * @param {string | undefined} originHeader
 * @param {number} port
 * @returns {boolean}
 */
export function isValidOriginHeader(originHeader, port) {
  if (!originHeader) return true; // Same-origin / CLI / curl without Origin
  const allowed = new Set([
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`
  ]);
  return allowed.has(originHeader.toLowerCase());
}

/**
 * Safe sandboxed file reader — strictly jailed inside sandboxRoot, zero arbitrary file reads.
 * @param {string} sandboxRoot
 * @param {string} requestedRelativePath
 * @returns {string}
 */
export function safeReadSandboxFile(sandboxRoot, requestedRelativePath) {
  if (!requestedRelativePath || requestedRelativePath.includes('\0')) {
    throw new HardenedServerError('Invalid file path');
  }
  const resolvedRoot = path.resolve(sandboxRoot);
  const resolvedTarget = path.resolve(resolvedRoot, requestedRelativePath);
  const isInside = (child, parent) => {
    const rel = path.relative(parent, child);
    return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
  };
  if (!isInside(resolvedTarget, resolvedRoot)) {
    throw new HardenedServerError('Path traversal blocked: access outside sandbox is forbidden');
  }
  if (!fs.existsSync(resolvedTarget) || fs.statSync(resolvedTarget).isDirectory()) {
    throw new HardenedServerError('Sandbox file not found');
  }
  // Follow symlinks / Windows junctions: a link inside the sandbox must not lead outside it.
  const realTarget = fs.realpathSync(resolvedTarget);
  if (!isInside(realTarget, fs.realpathSync(resolvedRoot))) {
    throw new HardenedServerError('Path traversal blocked: access outside sandbox is forbidden');
  }
  return fs.readFileSync(realTarget, 'utf8');
}

/**
 * Sliding-window in-memory rate limiter.
 */
export class RateLimiter {
  /** @param {number} maxRequestsPerSecond */
  constructor(maxRequestsPerSecond = 120) {
    this.maxRequestsPerSecond = maxRequestsPerSecond;
    /** @type {Map<string, number[]>} */
    this.buckets = new Map();
  }

  /** @param {string} key */
  allow(key = '127.0.0.1') {
    const now = Date.now();
    const cutoff = now - 1000;
    const timestamps = (this.buckets.get(key) || []).filter(t => t > cutoff);
    if (timestamps.length >= this.maxRequestsPerSecond) {
      this.buckets.set(key, timestamps);
      return false;
    }
    timestamps.push(now);
    this.buckets.set(key, timestamps);
    if (this.buckets.size > 1000) {
      for (const [k, list] of this.buckets.entries()) {
        if (list.length === 0 || list[list.length - 1] <= cutoff) this.buckets.delete(k);
      }
    }
    return true;
  }
}

/**
 * Reads HTTP request body with a hard 256 KB limit.
 * @param {import('node:http').IncomingMessage} req
 * @param {number} [maxBytes]
 * @returns {Promise<string>}
 */
export function readBoundedBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let exceeded = false;
    /** @type {Buffer[]} */
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        exceeded = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (exceeded) {
        reject(new HardenedServerError(`Payload Too Large: exceeds ${maxBytes} bytes`));
      } else {
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', reject);
  });
}

/**
 * Creates the hardened 127.0.0.1-only HTTP server with Session Token, Host/Origin validation,
 * rate limiting, body limit, and zero arbitrary proxy/file read.
 * @param {{
 *   host?: string,
 *   port?: number,
 *   rateLimit?: number,
 *   sessionToken?: string,
 *   onRequest: (ctx: { req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, url: URL, body: string, sessionToken: string }) => Promise<void> | void
 * }} options
 */
export function createHardenedServer(options) {
  const host = options.host ?? '127.0.0.1';
  assertLoopbackHost(host);

  const sessionToken = options.sessionToken || crypto.randomBytes(24).toString('hex');
  const rateLimiter = new RateLimiter(options.rateLimit ?? 120);
  let boundPort = options.port ?? 0;

  const server = http.createServer(async (req, res) => {
    try {
      // 1. Rate Limit
      const remoteIp = req.socket?.remoteAddress || '127.0.0.1';
      if (!rateLimiter.allow(remoteIp)) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
        return;
      }

      // 2. Host Header Check (anti-DNS rebinding)
      const actualPort = /** @type {import('node:net').AddressInfo} */ (server.address())?.port || boundPort;
      if (!isValidHostHeader(req.headers.host, actualPort)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden: Invalid Host header (DNS Rebinding protection)' }));
        return;
      }

      // 3. Origin Header Check (anti-CSRF)
      if (!isValidOriginHeader(req.headers.origin, actualPort)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden: Cross-origin request blocked' }));
        return;
      }

      // 4. Reject any proxy-style requests
      const url = new URL(req.url || '/', `http://127.0.0.1:${actualPort}`);
      if (url.pathname.startsWith('/proxy') || url.searchParams.has('proxyUrl')) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden: Arbitrary URL proxy is permanently disabled' }));
        return;
      }

      // 5. Session Token check on /api/* endpoints (except public callback traps /cb* and dashboard /)
      if (url.pathname.startsWith('/api/')) {
        const safeEq = (a, b) => {
          if (typeof a !== 'string' || typeof b !== 'string') return false;
          const ba = Buffer.from(a, 'utf8');
          const bb = Buffer.from(b, 'utf8');
          return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
        };
        const headerToken = typeof req.headers['x-canarycat-token'] === 'string' ? req.headers['x-canarycat-token'] : '';
        const queryToken = url.searchParams.get('token') || '';
        if (!safeEq(headerToken, sessionToken) && !safeEq(queryToken, sessionToken)) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Unauthorized: Missing or invalid Session Token' }));
          return;
        }
      }

      // 6. Bounded Body Read (max 256 KB)
      const body = await readBoundedBody(req, MAX_BODY_BYTES);

      // Security headers
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:;");

      await options.onRequest({ req, res, url, body, sessionToken });
    } catch (err) {
      if (err instanceof HardenedServerError && err.message.includes('Payload Too Large')) {
        if (!res.headersSent) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
        return;
      }
      if (!res.headersSent) {
        const code = err?.statusCode === 400 ? 400 : 500;
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Internal Server Error' }));
      }
    }
  });

  return {
    server,
    sessionToken,
    /** @returns {Promise<{ host: string, port: number, sessionToken: string }>} */
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(boundPort, '127.0.0.1', () => {
          const addr = /** @type {import('node:net').AddressInfo} */ (server.address());
          boundPort = addr.port;
          resolve({ host: '127.0.0.1', port: addr.port, sessionToken });
        });
      });
    },
    close() {
      return new Promise((resolve) => server.close(() => resolve(undefined)));
    }
  };
}
