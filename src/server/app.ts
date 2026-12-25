import http from 'node:http';
import { Buffer } from 'node:buffer';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { VaultRepo } from '../db/vaultRepo.ts';
import { LedgerRepo } from '../db/ledgerRepo.ts';
import { PolicyEngine } from '../policy/engine.ts';
import { Ledger } from '../ledger/chain.ts';
import type { KdfConfig } from '../vault/vault.ts';

export type CallerContext = {
  ownerId: string;
  roles?: string[];
};

export type AppConfig = {
  vaultRepo: VaultRepo;
  ledgerRepo: LedgerRepo;
  policyEngine: PolicyEngine;
  resolveCaller: (req: IncomingMessage) => CallerContext;
};

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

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

function applyAssetHeaders(res: ServerResponse): void {
  res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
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

function validateSafeId(val: unknown, fieldName: string): string {
  if (typeof val !== 'string' || !val.trim()) {
    throw new HttpError(400, `Missing or invalid ${fieldName}`);
  }
  // Strict pattern check: alphanumeric, dash, underscore, dot (no path traversal or MongoDB operators)
  if (!/^[A-Za-z0-9_\-\.]+$/.test(val) || val.length > 256) {
    throw new HttpError(400, `Invalid characters or length in ${fieldName}`);
  }
  return val;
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

  return new Promise((resolve, reject) => {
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
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (oversizedHandled) return;
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (!raw.trim()) {
          resolve({});
          return;
        }
        const parsed = JSON.parse(raw);
        if (!isPlainObject(parsed)) {
          throw new Error('Payload not an object');
        }
        resolve(parsed);
      } catch (e) {
        reject(new HttpError(400, 'Invalid JSON payload'));
      }
    });

    req.on('error', (err) => {
      if (!oversizedHandled) {
        reject(err);
      }
    });
  });
}


export function createApp(config: AppConfig) {
  const { vaultRepo, ledgerRepo, policyEngine, resolveCaller } = config;
  const ledgerChain = new Ledger();

  return http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method || 'GET';

      const asset = STATIC_ASSETS.get(pathname);
      if (asset) {
        if (method !== 'GET' && method !== 'HEAD') {
          throw new HttpError(405, 'Method Not Allowed');
        }
        try {
          // Resolve relative to CWD
          const content = await readFile(resolve(process.cwd(), 'public', asset.relativePath));
          applyAssetHeaders(res);
          res.setHeader('Content-Type', asset.contentType);
          res.end(content);
          return;
        } catch (e) {
          throw new HttpError(404, 'Not Found');
        }
      }

      applySecurityHeaders(res);

      const caller = resolveCaller(req);
      if (!caller.ownerId || !caller.ownerId.trim()) {
        throw new HttpError(403, 'Missing or empty ownerId in caller context');
      }
      const ownerId = caller.ownerId;

      const checkPolicy = (action: string, resource: string) => {
        const allowed = policyEngine.evaluate(action, resource);
        if (!allowed) {
          throw new HttpError(403, `Policy DSL denied action '${action}' on resource '${resource}'`);
        }
      };

      if (pathname === '/api/vault' && method === 'POST') {
        const body = await readBodyJson(req, res);
        if (!isPlainObject(body)) {
          throw new HttpError(400, 'Request body must be a JSON object');
        }

        const allowedFields = new Set(['docId', 'ownerId', 'kdf', 'salt', 'wrappedDek', 'kekIv', 'dataIv', 'ciphertext']);
        for (const field of Object.keys(body)) {
          if (!allowedFields.has(field)) {
            throw new HttpError(400, `Unknown or unexpected top-level field '${field}'`);
          }
        }

        const forbiddenFields = ['plaintext', 'password', 'body', 'data', 'secret'];
        for (const f of forbiddenFields) {
          if (f in body) {
            throw new HttpError(400, `Forbidden plaintext field '${f}' is strictly prohibited on vault routes`);
          }
        }

        const docId = validateSafeId(body.docId, 'docId');
        if (body.ownerId !== undefined) {
          if (typeof body.ownerId !== 'string' || body.ownerId !== ownerId) {
            throw new HttpError(403, 'body.ownerId does not match caller.ownerId');
          }
        }

        checkPolicy('write', `vault:${docId}`);

        const salt = parseBase64ToUint8(body.salt, undefined, 'salt');
        const wrappedDek = parseBase64ToUint8(body.wrappedDek, undefined, 'wrappedDek');
        const kekIv = parseBase64ToUint8(body.kekIv, 12, 'kekIv');
        const dataIv = parseBase64ToUint8(body.dataIv, 12, 'dataIv');
        const ciphertext = parseBase64ToUint8(body.ciphertext, undefined, 'ciphertext');
        const kdf = validateKdfConfig(body.kdf);

        await vaultRepo.saveVaultBlob(docId, ownerId, { salt, wrappedDek, kekIv, dataIv, ciphertext, kdf });
        sendJson(res, 200, { success: true, docId });
        return;
      }

      if (pathname.startsWith('/api/vault/') && method === 'GET') {
        const rawDocId = pathname.slice('/api/vault/'.length);
        const docId = validateSafeId(rawDocId, 'docId');

        checkPolicy('read', `vault:${docId}`);
        const blob = await vaultRepo.getVaultBlob(docId);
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
        const filtered = envelopes.filter(e => policyEngine.evaluate('read', `vault:${e.docId}`));

        const formatted = filtered.map(e => ({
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
        if (!isPlainObject(body)) {
          throw new HttpError(400, 'Request body must be a JSON object');
        }

        const allowedFields = new Set(['docId', 'ownerId', 'kdf', 'salt', 'wrappedDek', 'kekIv', 'dataIv', 'ciphertext']);
        for (const field of Object.keys(body)) {
          if (!allowedFields.has(field)) {
            throw new HttpError(400, `Unknown or unexpected top-level field '${field}'`);
          }
        }

        const forbiddenFields = ['plaintext', 'password', 'body', 'data', 'secret'];
        for (const f of forbiddenFields) {
          if (f in body) {
            throw new HttpError(400, `Forbidden plaintext field '${f}' is strictly prohibited on vault routes`);
          }
        }

        checkPolicy('write', `vault:${docId}`);

        if (body.ownerId !== undefined) {
          if (typeof body.ownerId !== 'string' || body.ownerId !== ownerId) {
            throw new HttpError(403, 'body.ownerId does not match caller.ownerId');
          }
        }
        
        const salt = parseBase64ToUint8(body.salt, undefined, 'salt');
        const wrappedDek = parseBase64ToUint8(body.wrappedDek, undefined, 'wrappedDek');
        const kekIv = parseBase64ToUint8(body.kekIv, 12, 'kekIv');
        const dataIv = parseBase64ToUint8(body.dataIv, 12, 'dataIv');
        const ciphertext = parseBase64ToUint8(body.ciphertext, undefined, 'ciphertext');
        const kdf = validateKdfConfig(body.kdf);

        await vaultRepo.saveVaultBlob(docId, ownerId, { salt, wrappedDek, kekIv, dataIv, ciphertext, kdf });
        sendJson(res, 200, { success: true, docId });
        return;
      }

      if (pathname.match(/^\/api\/ledger\/[^/]+\/events$/) && method === 'POST') {
        const parts = pathname.split('/');
        const ledgerId = parts[3];
        if (!ledgerId || !ledgerId.trim()) {
          throw new HttpError(400, 'Missing ledgerId');
        }

        const body = await readBodyJson(req, res);
        if (!isPlainObject(body)) {
          throw new HttpError(400, 'Request body must be a JSON object');
        }

        const allowedFields = new Set(['payload', 'signature', 'signerPublicKey', 'prevHash', 'clientPin', 'metadata']);
        for (const field of Object.keys(body)) {
          if (!allowedFields.has(field)) {
            throw new HttpError(400, `Unknown or unexpected top-level field '${field}'`);
          }
        }

        const payload = body.payload;
        if (payload === undefined) {
          throw new HttpError(400, 'Missing payload in ledger event');
        }

        const signature = body.signature;
        const signerPublicKeyHex = body.signerPublicKey;
        const clientPin = body.clientPin as { seq: number; headHash: string } | undefined;

        const action = 'write';
        const resource = `ledger:${ledgerId}`;
        checkPolicy(action, resource);

        const metadata = { action, resource, ownerId };

        if (typeof signature === 'string' && typeof signerPublicKeyHex === 'string') {
          try {
            const pubBytes = parseBase64ToUint8(signerPublicKeyHex, undefined, 'signerPublicKey');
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

            const sigBytes = parseBase64ToUint8(signature, undefined, 'signature');
            const isValidSig = await globalThis.crypto.subtle.verify(
              { name: 'Ed25519' },
              publicKey,
              sigBytes,
              new TextEncoder().encode(hash)
            );

            if (!isValidSig) {
              throw new HttpError(400, 'Invalid Ed25519 signature for ledger event');
            }
          } catch (sigErr) {
            if (sigErr instanceof HttpError) throw sigErr;
            throw new HttpError(400, `Signature verification failed: ${sigErr instanceof Error ? sigErr.message : 'Unknown'}`);
          }
        }

        try {
          const doc = await ledgerRepo.append(ledgerId, payload, metadata, policyEngine, undefined, clientPin);
          sendJson(res, 201, doc);
        } catch (appendErr: unknown) {
          if (appendErr instanceof Error) {
            if (appendErr.message?.includes('Client rollback pin mismatch') || appendErr.message?.includes('duplicate sequence_num')) {
              throw new HttpError(409, appendErr.message);
            }
            if (appendErr.message?.includes('Policy DSL denied')) {
              throw new HttpError(403, appendErr.message);
            }
          }
          throw appendErr;
        }
        return;
      }

      if (pathname.match(/^\/api\/ledger\/[^/]+\/events$/) && method === 'GET') {
        const parts = pathname.split('/');
        const ledgerId = parts[3];
        if (!ledgerId || !ledgerId.trim()) {
          throw new HttpError(400, 'Missing ledgerId');
        }

        checkPolicy('read', `ledger:${ledgerId}`);
        const chain = await ledgerRepo.getChain(ledgerId);
        sendJson(res, 200, { ledgerId, events: chain });
        return;
      }

      if (pathname.match(/^\/api\/ledger\/[^/]+\/head$/) && method === 'GET') {
        const parts = pathname.split('/');
        const ledgerId = parts[3];
        if (!ledgerId || !ledgerId.trim()) {
          throw new HttpError(400, 'Missing ledgerId');
        }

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
      const statusCode = (err instanceof HttpError) ? err.statusCode : 500;
      let message = (err instanceof Error) ? err.message : 'Internal Server Error';
      if (message.includes('MONGODB_URI') || message.includes('mongodb://') || message.includes('mongodb+srv://') || message.includes('at ')) {
        message = 'Internal Server Error';
      }
      if (!res.headersSent) {
        sendError(res, statusCode, message);
      }
    }
  });
}


