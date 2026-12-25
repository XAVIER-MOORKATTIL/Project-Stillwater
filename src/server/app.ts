import http from 'node:http';
import { Buffer } from 'node:buffer';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { AuthService } from '../auth/sessionAuth.ts';
import { VaultRepo, VaultOwnershipError } from '../db/vaultRepo.ts';
import { LedgerRepo, type ExternalSignatureInput } from '../db/ledgerRepo.ts';
import { PolicyEngine } from '../policy/engine.ts';
import { Ledger } from '../ledger/chain.ts';
import type { KdfConfig } from '../vault/vault.ts';
import { RateLimiter, getClientIp } from './rateLimit.ts';

export type CallerContext = {
  ownerId: string;
  roles?: string[];
};

export type AppConfig = {
  vaultRepo: VaultRepo;
  ledgerRepo: LedgerRepo;
  policyEngine: PolicyEngine;
  authService?: AuthService;
  resolveCaller?: (req: IncomingMessage) => CallerContext | null | Promise<CallerContext | null>;
  isProduction?: boolean;
  trustProxy?: boolean;
  allowedOrigins?: string[];
  healthCheck?: () => Promise<boolean>;
  authRateLimit?: { loginMax?: number; registerMax?: number; accountFailMax?: number; windowMs?: number };
};

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const VAULT_ALLOWED_FIELDS = new Set(['docId', 'ownerId', 'kdf', 'salt', 'wrappedDek', 'kekIv', 'dataIv', 'ciphertext']);
const VAULT_FORBIDDEN_FIELDS = ['plaintext', 'password', 'body', 'data', 'secret', 'authPassword'];
const AUTH_ALLOWED_FIELDS = new Set(['ownerId', 'authPassword']);
const LEDGER_ALLOWED_FIELDS = new Set(['payload', 'signature', 'signerPublicKey', 'prevHash', 'clientPin', 'metadata']);

function sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res: ServerResponse, statusCode: number, message: string): void {
  sendJson(res, statusCode, { error: message });
}

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
}

const STATIC_ASSETS = new Map<string, { relativePath: string; contentType: string }>([
  ['/', { relativePath: 'index.html', contentType: 'text/html; charset=utf-8' }],
  ['/index.html', { relativePath: 'index.html', contentType: 'text/html; charset=utf-8' }],
  ['/styles.css', { relativePath: 'styles.css', contentType: 'text/css; charset=utf-8' }],
  ['/dist/main.js', { relativePath: 'dist/main.js', contentType: 'text/javascript; charset=utf-8' }],
  ['/dist/kdf.worker.js', { relativePath: 'dist/kdf.worker.js', contentType: 'text/javascript; charset=utf-8' }],
]);

function applyDefenseHeaders(res: ServerResponse, req: IncomingMessage, isProduction: boolean, trustProxy: boolean): void {
  if (isProduction || AuthService.isSecureRequest(req, trustProxy)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

function applyAssetHeaders(res: ServerResponse): void {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');
}

export class HttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
    Object.setPrototypeOf(this, HttpError.prototype);
  }
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function assertAllowedFields(body: Record<string, unknown>, allowed: Set<string>): void {
  for (const field of Object.keys(body)) {
    if (!allowed.has(field)) {
      throw new HttpError(400, `Unknown or unexpected top-level field '${field}'`);
    }
  }
}

function assertVaultFields(body: Record<string, unknown>): void {
  for (const field of VAULT_FORBIDDEN_FIELDS) {
    if (field in body) {
      throw new HttpError(400, `Forbidden plaintext field '${field}' is strictly prohibited on vault routes`);
    }
  }
  assertAllowedFields(body, VAULT_ALLOWED_FIELDS);
}

function validateSafeId(val: unknown, fieldName: string): string {
  if (typeof val !== 'string' || !val.trim()) {
    throw new HttpError(400, `Missing or invalid ${fieldName}`);
  }
  if (!/^[A-Za-z0-9_\-\.]+$/.test(val) || val.length > 256) {
    throw new HttpError(400, `Invalid characters or length in ${fieldName}`);
  }
  return val;
}

function validateClientPin(val: unknown): { seq: number; headHash: string } | undefined {
  if (val === undefined) return undefined;
  if (!isPlainObject(val)) {
    throw new HttpError(400, 'Invalid clientPin');
  }
  for (const key of Object.keys(val)) {
    if (key !== 'seq' && key !== 'headHash') {
      throw new HttpError(400, `Unknown field '${key}' in clientPin`);
    }
  }
  if (
    typeof val.seq !== 'number' ||
    !Number.isInteger(val.seq) ||
    val.seq < 0 ||
    typeof val.headHash !== 'string' ||
    !val.headHash.trim()
  ) {
    throw new HttpError(400, 'Invalid clientPin: seq must be a non-negative integer and headHash must be a non-empty string');
  }
  return { seq: val.seq, headHash: val.headHash };
}

function validateKdfConfig(kdf: unknown): KdfConfig {
  if (!isPlainObject(kdf)) {
    throw new HttpError(400, 'Missing or invalid kdf config');
  }
  const memorySize = kdf.memorySize;
  const iterations = kdf.iterations;
  const parallelism = kdf.parallelism;
  const hashLength = kdf.hashLength;

  if (typeof memorySize !== 'number' || !Number.isInteger(memorySize) || memorySize < 1024 || memorySize > 1024 * 1024) {
    throw new HttpError(400, 'Invalid KDF memorySize (must be integer between 1024 and 1048576)');
  }
  if (typeof iterations !== 'number' || !Number.isInteger(iterations) || iterations < 1 || iterations > 100) {
    throw new HttpError(400, 'Invalid KDF iterations (must be integer between 1 and 100)');
  }
  if (typeof parallelism !== 'number' || !Number.isInteger(parallelism) || parallelism < 1 || parallelism > 16) {
    throw new HttpError(400, 'Invalid KDF parallelism (must be integer between 1 and 16)');
  }
  if (typeof hashLength !== 'number' || !Number.isInteger(hashLength) || hashLength < 16 || hashLength > 128) {
    throw new HttpError(400, 'Invalid KDF hashLength (must be integer between 16 and 128)');
  }

  const out: KdfConfig & { algorithm?: string } = {
    memorySize,
    iterations,
    parallelism,
    hashLength,
  };
  if (kdf.algorithm !== undefined) {
    if (kdf.algorithm !== 'argon2id' && kdf.algorithm !== 'argon2d' && kdf.algorithm !== 'argon2i') {
      throw new HttpError(400, 'Invalid KDF algorithm');
    }
    out.algorithm = kdf.algorithm;
  }
  return out;
}

function parseBase64ToUint8(val: unknown, expectedBytes?: number, fieldName?: string): Uint8Array<ArrayBuffer> {
  if (typeof val !== 'string') {
    throw new HttpError(400, `Field '${fieldName || 'binary field'}' must be a base64 string`);
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(val) || val.length % 4 !== 0) {
    throw new HttpError(400, `Field '${fieldName || 'binary field'}' has invalid base64 encoding`);
  }
  const buf = Buffer.from(val, 'base64');
  if (expectedBytes !== undefined && buf.length !== expectedBytes) {
    throw new HttpError(400, `Field '${fieldName || 'binary field'}' must be exactly ${expectedBytes} bytes, got ${buf.length}`);
  }
  const out = new Uint8Array(new ArrayBuffer(buf.length));
  out.set(buf);
  return out;
}

function uint8ToBase64(u8: Uint8Array): string {
  return Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64');
}

async function readBodyJson(req: IncomingMessage, res: ServerResponse): Promise<Record<string, unknown>> {
  const contentType = req.headers['content-type'] || '';
  if (!contentType.includes('application/json')) {
    throw new HttpError(415, 'Content-Type must be application/json');
  }

  return new Promise((resolveBody, rejectBody) => {
    let size = 0;
    const chunks: Buffer[] = [];
    let oversizedHandled = false;

    req.on('data', (chunk: Buffer) => {
      if (oversizedHandled) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        oversizedHandled = true;
        req.pause();
        const err = new HttpError(413, 'Payload Too Large');

        const errorBody = JSON.stringify({ error: 'Payload Too Large' });
        res.writeHead(413, {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(errorBody),
          'Connection': 'close',
          'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'no-store',
        });
        res.end(errorBody);
        req.destroy();
        rejectBody(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (oversizedHandled) return;
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (!raw.trim()) {
          resolveBody({});
          return;
        }
        const parsed: unknown = JSON.parse(raw);
        if (!isPlainObject(parsed)) {
          throw new Error('Payload not an object');
        }
        resolveBody(parsed);
      } catch {
        rejectBody(new HttpError(400, 'Invalid JSON payload'));
      }
    });

    req.on('error', (err) => {
      if (!oversizedHandled) {
        rejectBody(err);
      }
    });
  });
}

export function createApp(config: AppConfig) {
  const { vaultRepo, ledgerRepo, policyEngine, resolveCaller, authService } = config;
  const ledgerChain = new Ledger();
  const isProduction = config.isProduction ?? (process.env.NODE_ENV === 'production');
  const trustProxy = config.trustProxy ?? (process.env.TRUST_PROXY === 'true');
  const allowedOrigins = new Set((config.allowedOrigins ?? []).map((o) => o.trim().replace(/\/+$/, '')).filter(Boolean));

  const authRateLimit = config.authRateLimit ?? { loginMax: 20, registerMax: 10, accountFailMax: 10, windowMs: 15 * 60 * 1000 };
  const loginLimiter = new RateLimiter({ maxRequests: authRateLimit.loginMax ?? 20, windowMs: authRateLimit.windowMs ?? 15 * 60 * 1000 });
  const registerLimiter = new RateLimiter({ maxRequests: authRateLimit.registerMax ?? 10, windowMs: authRateLimit.windowMs ?? 15 * 60 * 1000 });
  const failLimiter = new RateLimiter({ maxRequests: authRateLimit.accountFailMax ?? 10, windowMs: authRateLimit.windowMs ?? 15 * 60 * 1000 });

  return http.createServer(async (req, res) => {
    try {
      const targetUrl = req.url || '/';
      if (!targetUrl.startsWith('/')) throw new HttpError(400, 'Malformed request target');
      let urlObj: URL;
      try {
        urlObj = new URL(targetUrl, 'http://localhost');
      } catch {
        throw new HttpError(400, 'Malformed request target');
      }
      const pathname = urlObj.pathname;
      const method = req.method || 'GET';

      if (pathname === '/healthz' && method === 'GET') {
        applySecurityHeaders(res);
        applyDefenseHeaders(res, req, isProduction, trustProxy);
        if (config.healthCheck) {
          try {
            const ok = await config.healthCheck();
            if (ok) sendJson(res, 200, { status: 'ok' });
            else sendJson(res, 503, { status: 'degraded' });
          } catch {
            sendJson(res, 503, { status: 'degraded' });
          }
        } else {
          sendJson(res, 200, { status: 'ok' });
        }
        return;
      }

      const asset = STATIC_ASSETS.get(pathname);
      if (asset) {
        if (method !== 'GET' && method !== 'HEAD') {
          throw new HttpError(405, 'Method Not Allowed');
        }
        try {
          const content = await readFile(resolve(process.cwd(), 'public', asset.relativePath));
          applyAssetHeaders(res);
          applyDefenseHeaders(res, req, isProduction, trustProxy);
          res.setHeader('Content-Type', asset.contentType);
          res.setHeader('Content-Length', Buffer.byteLength(content));
          if (method === 'HEAD') {
            res.end();
            return;
          }
          res.end(content);
          return;
        } catch {
          throw new HttpError(404, 'Not Found');
        }
      }

      applySecurityHeaders(res);
      applyDefenseHeaders(res, req, isProduction, trustProxy);

      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        if (req.headers['sec-fetch-site'] === 'cross-site') {
          throw new HttpError(403, 'Cross-site request blocked');
        }
        const origin = req.headers.origin;
        if (origin) {
          const normalizedOrigin = origin.replace(/\/+$/, '');
          if (allowedOrigins.size > 0) {
            if (!allowedOrigins.has(normalizedOrigin)) throw new HttpError(403, 'Invalid Origin');
          } else {
            if (!req.headers.host) throw new HttpError(403, 'Invalid Origin');
            const proto = AuthService.isSecureRequest(req, trustProxy) ? 'https' : 'http';
            const expected = `${proto}://${req.headers.host}`;
            if (normalizedOrigin !== expected) throw new HttpError(403, 'Invalid Origin');
          }
        }
      }

      const secureCookie = isProduction || AuthService.isSecureRequest(req, trustProxy);

      if (authService) {
        if (pathname === '/api/auth/register' && method === 'POST') {
          const clientIp = getClientIp(req, trustProxy);
          const limit = registerLimiter.consume(clientIp);
          if (!limit.allowed) {
            res.setHeader('Retry-After', String(limit.retryAfterSec));
            throw new HttpError(429, 'Too Many Requests');
          }

          const body = await readBodyJson(req, res);
          assertAllowedFields(body, AUTH_ALLOWED_FIELDS);
          const ownerId = validateSafeId(body.ownerId, 'ownerId');
          if (typeof body.authPassword !== 'string' || body.authPassword.length < 12 || body.authPassword.length > 256) {
            throw new HttpError(400, 'authPassword must be a string between 12 and 256 characters');
          }
          try {
            const token = await authService.registerAndLogin(ownerId, body.authPassword);
            res.setHeader('Set-Cookie', AuthService.serializeCookie(token, secureCookie));
            sendJson(res, 201, { ownerId });
          } catch (regErr: unknown) {
            if (regErr instanceof Error && regErr.message === 'User already exists') {
              throw new HttpError(409, 'Account already exists');
            }
            throw regErr;
          }
          return;
        }

        if (pathname === '/api/auth/login' && method === 'POST') {
          const clientIp = getClientIp(req, trustProxy);
          const ipLimit = loginLimiter.consume(clientIp);
          if (!ipLimit.allowed) {
            res.setHeader('Retry-After', String(ipLimit.retryAfterSec));
            throw new HttpError(429, 'Too Many Requests');
          }

          const body = await readBodyJson(req, res);
          assertAllowedFields(body, AUTH_ALLOWED_FIELDS);
          const ownerId = validateSafeId(body.ownerId, 'ownerId');
          
          const accountLimit = failLimiter.consume(ownerId);
          if (!accountLimit.allowed) {
            res.setHeader('Retry-After', String(accountLimit.retryAfterSec));
            throw new HttpError(429, 'Too Many Requests');
          }

          if (typeof body.authPassword !== 'string' || !body.authPassword || body.authPassword.length > 256) {
            throw new HttpError(400, 'Missing or invalid authPassword');
          }
          try {
            const token = await authService.login(ownerId, body.authPassword);
            failLimiter.reset(ownerId);
            res.setHeader('Set-Cookie', AuthService.serializeCookie(token, secureCookie));
            sendJson(res, 200, { ownerId });
          } catch {
            throw new HttpError(401, 'Unauthorized');
          }
          return;
        }

        if (pathname === '/api/auth/logout' && method === 'POST') {
          await authService.logout(req);
          res.setHeader('Set-Cookie', AuthService.serializeClearCookie(secureCookie));
          sendJson(res, 200, { success: true });
          return;
        }

        if (pathname === '/api/auth/session' && method === 'GET') {
          const sessionOwnerId = await authService.resolveSession(req);
          if (!sessionOwnerId) {
            throw new HttpError(401, 'Unauthorized');
          }
          sendJson(res, 200, { ownerId: sessionOwnerId });
          return;
        }
      }

      let ownerId: string | undefined;
      if (authService) {
        ownerId = (await authService.resolveSession(req)) ?? undefined;
      } else if (resolveCaller) {
        const caller = await resolveCaller(req);
        ownerId = caller?.ownerId;
      }

      if (!ownerId || !ownerId.trim()) {
        throw new HttpError(401, 'Unauthorized');
      }

      const checkPolicy = (action: string, resource: string) => {
        const allowed = policyEngine.evaluate(action, resource);
        if (!allowed) {
          throw new HttpError(403, `Policy DSL denied action '${action}' on resource '${resource}'`);
        }
      };

      if (pathname === '/api/vault' && method === 'POST') {
        const body = await readBodyJson(req, res);
        assertVaultFields(body);

        const docId = validateSafeId(body.docId, 'docId');
        if (body.ownerId !== undefined && (typeof body.ownerId !== 'string' || body.ownerId !== ownerId)) {
          throw new HttpError(403, 'body.ownerId does not match caller.ownerId');
        }

        checkPolicy('write', `vault:${docId}`);

        const salt = parseBase64ToUint8(body.salt, undefined, 'salt');
        const wrappedDek = parseBase64ToUint8(body.wrappedDek, undefined, 'wrappedDek');
        const kekIv = parseBase64ToUint8(body.kekIv, 12, 'kekIv');
        const dataIv = parseBase64ToUint8(body.dataIv, 12, 'dataIv');
        const ciphertext = parseBase64ToUint8(body.ciphertext, undefined, 'ciphertext');
        const kdf = validateKdfConfig(body.kdf);

        try {
          await vaultRepo.saveVaultBlob(docId, ownerId, { salt, wrappedDek, kekIv, dataIv, ciphertext, kdf });
        } catch (err: unknown) {
          if (err instanceof VaultOwnershipError) {
            throw new HttpError(409, 'Conflict: Document exists and belongs to another owner');
          }
          throw err;
        }
        sendJson(res, 200, { success: true, docId });
        return;
      }

      if (pathname.startsWith('/api/vault/') && method === 'GET') {
        const rawDocId = pathname.slice('/api/vault/'.length);
        const docId = validateSafeId(rawDocId, 'docId');

        checkPolicy('read', `vault:${docId}`);
        const blob = await vaultRepo.getVaultBlob(docId, ownerId);
        if (!blob) {
          throw new HttpError(404, 'Vault envelope not found');
        }

        sendJson(res, 200, {
          docId: blob.docId,
          ownerId: blob.ownerId,
          updatedAt: blob.updatedAt,
          kdf: blob.kdf,
          salt: uint8ToBase64(blob.salt),
          wrappedDek: uint8ToBase64(blob.wrappedDek),
          kekIv: uint8ToBase64(blob.kekIv),
          dataIv: uint8ToBase64(blob.dataIv),
          ciphertext: uint8ToBase64(blob.ciphertext),
        });
        return;
      }

      if (pathname === '/api/vault' && method === 'GET') {
        checkPolicy('read', 'vault:*');
        const envelopes = await vaultRepo.listVaultBlobs(ownerId);
        const filtered = envelopes.filter((e) => policyEngine.evaluate('read', `vault:${e.docId}`));

        const formatted = filtered.map((e) => ({
          docId: e.docId,
          ownerId: e.ownerId,
          updatedAt: e.updatedAt,
          kdf: e.kdf,
          salt: uint8ToBase64(e.salt),
          wrappedDek: uint8ToBase64(e.wrappedDek),
          kekIv: uint8ToBase64(e.kekIv),
          dataIv: uint8ToBase64(e.dataIv),
          ciphertext: uint8ToBase64(e.ciphertext),
        }));

        sendJson(res, 200, { items: formatted });
        return;
      }

      if (pathname.startsWith('/api/vault/') && method === 'PUT') {
        const rawDocId = pathname.slice('/api/vault/'.length);
        const docId = validateSafeId(rawDocId, 'docId');

        const body = await readBodyJson(req, res);
        assertVaultFields(body);

        if (body.docId !== undefined && body.docId !== docId) {
          throw new HttpError(400, 'body.docId does not match URL docId');
        }
        if (body.ownerId !== undefined && (typeof body.ownerId !== 'string' || body.ownerId !== ownerId)) {
          throw new HttpError(403, 'body.ownerId does not match caller.ownerId');
        }

        checkPolicy('write', `vault:${docId}`);

        const salt = parseBase64ToUint8(body.salt, undefined, 'salt');
        const wrappedDek = parseBase64ToUint8(body.wrappedDek, undefined, 'wrappedDek');
        const kekIv = parseBase64ToUint8(body.kekIv, 12, 'kekIv');
        const dataIv = parseBase64ToUint8(body.dataIv, 12, 'dataIv');
        const ciphertext = parseBase64ToUint8(body.ciphertext, undefined, 'ciphertext');
        const kdf = validateKdfConfig(body.kdf);

        try {
          await vaultRepo.saveVaultBlob(docId, ownerId, { salt, wrappedDek, kekIv, dataIv, ciphertext, kdf });
        } catch (err: unknown) {
          if (err instanceof VaultOwnershipError) {
            throw new HttpError(409, 'Conflict: Document exists and belongs to another owner');
          }
          throw err;
        }
        sendJson(res, 200, { success: true, docId });
        return;
      }

      if (pathname.match(/^\/api\/ledger\/[^/]+\/events$/) && method === 'POST') {
        const parts = pathname.split('/');
        const ledgerId = validateSafeId(parts[3], 'ledgerId');

        const body = await readBodyJson(req, res);
        assertAllowedFields(body, LEDGER_ALLOWED_FIELDS);

        const parsedClientPin = validateClientPin(body.clientPin);

        const payload = body.payload;
        if (payload === undefined) {
          throw new HttpError(400, 'Missing payload in ledger event');
        }

        const action = 'write';
        const resource = `ledger:${ledgerId}`;
        checkPolicy(action, resource);

        const metadata = { action, resource, ownerId };

        let externalSignature: ExternalSignatureInput | undefined;
        if (body.signature !== undefined || body.signerPublicKey !== undefined) {
          if (typeof body.signature !== 'string' || typeof body.signerPublicKey !== 'string') {
            throw new HttpError(400, 'Both signature and signerPublicKey must be base64 strings when signing');
          }
          try {
            const pubBytes = parseBase64ToUint8(body.signerPublicKey, 32, 'signerPublicKey');
            const sigBytes = parseBase64ToUint8(body.signature, 64, 'signature');
            const publicKey = await globalThis.crypto.subtle.importKey(
              'raw',
              pubBytes,
              { name: 'Ed25519' },
              true,
              ['verify']
            );

            const chain = await ledgerRepo.getChain(ledgerId);
            const latest = chain.length > 0 ? chain[chain.length - 1] : null;
            const sequence_num = latest ? latest.sequence_num + 1 : 0;
            let computedPrevHash = '0';
            if (latest) {
              computedPrevHash = await ledgerChain.calculateHash({
                seq: latest.sequence_num,
                payload: latest.payload,
                prevHash: latest.prevHash,
                hash: latest.hash,
                signature: latest.signature,
              });
            }

            const eventObj = { seq: sequence_num, payload, prevHash: computedPrevHash };
            const hash = await ledgerChain.calculateHash(eventObj);

            const isValidSig = await globalThis.crypto.subtle.verify(
              { name: 'Ed25519' },
              publicKey,
              sigBytes,
              new TextEncoder().encode(hash)
            );

            if (!isValidSig) {
              throw new HttpError(400, 'Invalid Ed25519 signature for ledger event');
            }

            externalSignature = {
              signatureHex: Buffer.from(sigBytes).toString('hex'),
              signerPublicKey: body.signerPublicKey,
              expectedSeq: sequence_num,
              expectedHash: hash,
            };
          } catch (sigErr: unknown) {
            if (sigErr instanceof HttpError) throw sigErr;
            throw new HttpError(400, `Signature verification failed: ${sigErr instanceof Error ? sigErr.message : 'Unknown'}`);
          }
        }

        try {
          const doc = await ledgerRepo.append(
            ledgerId,
            payload,
            metadata,
            policyEngine,
            undefined,
            parsedClientPin,
            externalSignature
          );
          sendJson(res, 201, doc);
        } catch (appendErr: unknown) {
          if (appendErr instanceof Error) {
            if (
              appendErr.message.includes('Client rollback pin mismatch') ||
              appendErr.message.includes('duplicate sequence_num')
            ) {
              throw new HttpError(409, appendErr.message);
            }
            if (appendErr.message.includes('Policy DSL denied')) {
              throw new HttpError(403, appendErr.message);
            }
          }
          throw appendErr;
        }
        return;
      }

      if (pathname.match(/^\/api\/ledger\/[^/]+\/events$/) && method === 'GET') {
        const parts = pathname.split('/');
        const ledgerId = validateSafeId(parts[3], 'ledgerId');

        checkPolicy('read', `ledger:${ledgerId}`);
        const chain = await ledgerRepo.getChain(ledgerId);
        sendJson(res, 200, { ledgerId, events: chain });
        return;
      }

      if (pathname.match(/^\/api\/ledger\/[^/]+\/head$/) && method === 'GET') {
        const parts = pathname.split('/');
        const ledgerId = validateSafeId(parts[3], 'ledgerId');

        checkPolicy('read', `ledger:${ledgerId}`);
        const chain = await ledgerRepo.getChain(ledgerId);
        if (chain.length === 0) {
          sendJson(res, 200, { ledgerId, sequence_num: -1, headHash: '0', eventsCount: 0 });
          return;
        }

        const head = chain[chain.length - 1];
        sendJson(res, 200, {
          ledgerId,
          sequence_num: head.sequence_num,
          headHash: head.hash,
          eventsCount: chain.length,
        });
        return;
      }

      if (pathname.startsWith('/api/ledger/')) {
        if (method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
          throw new HttpError(405, 'Method Not Allowed on append-only ledger');
        }
      }

      throw new HttpError(404, 'Not Found');
    } catch (err: unknown) {
      const isHttpError = err instanceof HttpError;
      const statusCode = isHttpError ? err.statusCode : 500;
      let message = isHttpError ? err.message : 'Internal Server Error';

      if (statusCode >= 500) {
        message = 'Internal Server Error';
      }

      if (!res.headersSent) {
        sendError(res, statusCode, message);
      }
    }
  });
}