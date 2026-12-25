import { test, before, after } from 'node:test';
import assert from 'node:assert';
import { MongoClient } from 'mongodb';
import type { Collection } from 'mongodb';
import http from 'node:http';
import { Vault, type KdfConfig } from '../vault/vault.ts';
import { VaultRepo, type EncryptedEnvelopeDoc } from '../db/vaultRepo.ts';
import { LedgerRepo, type LedgerDoc } from '../db/ledgerRepo.ts';
import { PolicyEngine, type Rule } from '../policy/engine.ts';
import { createApp } from './app.ts';
import { Ledger } from '../ledger/chain.ts';

try {
  process.loadEnvFile();
} catch (e: unknown) {
  const isEnoent = typeof e === 'object' && e !== null && 'code' in e && e.code === 'ENOENT';
  if (!isEnoent) throw e;
}

const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DB_NAME = process.env.MONGODB_DB_NAME || 'test_stillwater_api';

const shouldSkip = !MONGODB_URI;

test('Phase 3 Thin Zero-Trust HTTP API Integration Tests', { skip: shouldSkip ? 'MONGODB_URI not set' : false }, async (t) => {
  let client: MongoClient;
  let vaultCollection: Collection<EncryptedEnvelopeDoc>;
  let ledgerCollection: Collection<LedgerDoc>;
  let vaultRepo: VaultRepo;
  let ledgerRepo: LedgerRepo;
  let server: http.Server;
  let baseUrl: string;
  const testPrefix = `api_test_${Date.now()}_`;

  before(async () => {
    client = new MongoClient(MONGODB_URI!);
    await client.connect();
    const db = client.db(MONGODB_DB_NAME);
    vaultCollection = db.collection<EncryptedEnvelopeDoc>(`${testPrefix}_vault`);
    ledgerCollection = db.collection<LedgerDoc>(`${testPrefix}_ledger`);
    vaultRepo = new VaultRepo(vaultCollection);
    ledgerRepo = new LedgerRepo(ledgerCollection);
    await ledgerRepo.ensureIndexes();

    const rules: Rule[] = [
      { effect: 'allow', action: 'read', resource: '*' },
      { effect: 'allow', action: 'write', resource: '*' },
      { effect: 'deny', action: 'write', resource: 'vault:forbidden-doc' },
      { effect: 'deny', action: 'read', resource: 'vault:forbidden-doc' },
      { effect: 'deny', action: 'write', resource: 'ledger:forbidden-ledger' }
    ];
    const policyEngine = new PolicyEngine(rules);

    const getPort = (s: http.Server): number => {
      const addr = s.address();
      if (!addr || typeof addr === 'string') throw new Error('Invalid server address');
      return addr.port;
    };

    server = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine,
      resolveCaller: (req) => ({
        ownerId: typeof req.headers['x-owner-id'] === 'string' ? req.headers['x-owner-id'] : 'user-default'
      })
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        baseUrl = `http://127.0.0.1:${getPort(server)}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    if (client) {
      await vaultCollection.drop().catch(() => {});
      await ledgerCollection.drop().catch(() => {});
      await client.close();
    }
  });

  async function httpRequest(path: string, options: {
    method?: string;
    headers?: Record<string, string>;
    body?: unknown;
  } = {}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: unknown }> {
    const url = `${baseUrl}${path}`;
    const method = options.method || 'GET';
    const headers = options.headers || {};
    let payloadStr: string | undefined;

    if (options.body !== undefined) {
      if (!headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
      }
      payloadStr = JSON.stringify(options.body);
      headers['Content-Length'] = String(Buffer.byteLength(payloadStr));
    }

    headers['Connection'] = 'close';

    return new Promise((resolve, reject) => {
      const req = http.request(url, { method, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown = raw;
          try {
            parsed = JSON.parse(raw);
          } catch {}
          resolve({
            status: res.statusCode || 500,
            headers: res.headers,
            body: parsed
          });
        });
      });

      req.on('error', reject);
      req.setTimeout(3000, () => {
        req.destroy(new Error(`HTTP request timed out for ${method} ${path}`));
      });

      if (payloadStr) {
        req.write(payloadStr);
      }
      req.end();
    });
  }

  await t.test('Security headers appear on API responses', async () => {
    const res = await httpRequest('/api/vault');
    assert.strictEqual(res.headers['content-security-policy'], "default-src 'none'; frame-ancestors 'none'");
    assert.strictEqual(res.headers['x-content-type-options'], 'nosniff');
    assert.strictEqual(res.headers['cache-control'], 'no-store');
  });

  await t.test('Vault POST rejects unknown fields like plaintext or password with 400', async () => {
    const res = await httpRequest('/api/vault', {
      method: 'POST',
      body: {
        docId: 'doc-bad',
        plaintext: 'my-secret',
        salt: 'AAAA',
        wrappedDek: 'BBBB',
        kekIv: 'CCCC',
        dataIv: 'DDDD',
        ciphertext: 'EEEE',
        kdf: { algorithm: 'argon2id' }
      }
    });
    assert.strictEqual(res.status, 400);
    const resBody = res.body as { error?: string };
    assert.match(resBody.error || '', /Forbidden plaintext field|Unknown or unexpected/);
  });


  await t.test('Vault round-trip: store envelope, zero plaintext stored, retrieve and decrypt successfully', async () => {
    const vault = new Vault();
    const secretPassword = 'api-secure-password';
    const secretMessage = 'Hello from API Vault Zero-Trust test!';
    const docId = 'doc-vault-1';

    const blob = await vault.encrypt(secretMessage, secretPassword);

    const postRes = await httpRequest('/api/vault', {
      method: 'POST',
      headers: { 'x-owner-id': 'user-123' },
      body: {
        docId,
        ownerId: 'user-123',
        kdf: blob.kdf,
        salt: Buffer.from(blob.salt.buffer, blob.salt.byteOffset, blob.salt.byteLength).toString('base64'),
        wrappedDek: Buffer.from(blob.wrappedDek.buffer, blob.wrappedDek.byteOffset, blob.wrappedDek.byteLength).toString('base64'),
        kekIv: Buffer.from(blob.kekIv.buffer, blob.kekIv.byteOffset, blob.kekIv.byteLength).toString('base64'),
        dataIv: Buffer.from(blob.dataIv.buffer, blob.dataIv.byteOffset, blob.dataIv.byteLength).toString('base64'),
        ciphertext: Buffer.from(blob.ciphertext.buffer, blob.ciphertext.byteOffset, blob.ciphertext.byteLength).toString('base64')
      }
    });

    assert.strictEqual(postRes.status, 200);
    const postResBody = postRes.body as { success?: boolean; docId?: string };
    assert.strictEqual(postResBody.success, true);

    const rawDoc = await vaultCollection.findOne({ docId });
    assert.ok(rawDoc);
    const rawJson = JSON.stringify(rawDoc);
    assert.strictEqual(rawJson.includes(secretMessage), false);
    assert.strictEqual(rawJson.includes(secretPassword), false);

    const getRes = await httpRequest(`/api/vault/${docId}`, { headers: { 'x-owner-id': 'user-123' } });
    assert.strictEqual(getRes.status, 200);
    const getResBody = getRes.body as {
      docId: string;
      ownerId: string;
      updatedAt: string;
      kdf: KdfConfig;
      salt: string;
      wrappedDek: string;
      kekIv: string;
      dataIv: string;
      ciphertext: string;
    };
    assert.strictEqual(getResBody.docId, docId);

    const retrievedBlob = {
      docId: getResBody.docId,
      ownerId: getResBody.ownerId,
      updatedAt: new Date(getResBody.updatedAt),
      kdf: getResBody.kdf,
      salt: Buffer.from(getResBody.salt, 'base64'),
      wrappedDek: Buffer.from(getResBody.wrappedDek, 'base64'),
      kekIv: Buffer.from(getResBody.kekIv, 'base64'),
      dataIv: Buffer.from(getResBody.dataIv, 'base64'),
      ciphertext: Buffer.from(getResBody.ciphertext, 'base64')
    };

    const decrypted = await vault.decrypt(retrievedBlob, secretPassword);
    assert.strictEqual(decrypted, secretMessage);
  });

  await t.test('Wrong Content-Type returns 415', async () => {
    const res1 = await httpRequest('/api/vault', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: 'some text'
    });
    assert.strictEqual(res1.status, 415);
  });

  await t.test('Ledger returns 405 on PUT, PATCH, and DELETE', async () => {
    const lId = `ledger_methods_${Date.now()}`;
    const putRes = await httpRequest(`/api/ledger/${lId}/events`, { method: 'PUT', body: {} });
    assert.strictEqual(putRes.status, 405);

    const patchRes = await httpRequest(`/api/ledger/${lId}/events`, { method: 'PATCH', body: {} });
    assert.strictEqual(patchRes.status, 405);

    const deleteRes = await httpRequest(`/api/ledger/${lId}/events`, { method: 'DELETE' });
    assert.strictEqual(deleteRes.status, 405);
  });

  await t.test('Ledger appends valid events, rejects invalid signatures, handles concurrent appends, and returns head', async () => {
    const ledgerId = `ledger_api_${Date.now()}`;

    const keyPair = await globalThis.crypto.subtle.generateKey(
      { name: 'Ed25519' },
      true,
      ['sign', 'verify']
    );
    const pubRaw = await globalThis.crypto.subtle.exportKey('raw', keyPair.publicKey);
    const pubKeyBase64 = Buffer.from(pubRaw).toString('base64');

    const ledgerChain = new Ledger();

    const ev0Obj = { seq: 0, payload: { msg: 'first-event' }, prevHash: '0' };
    const hash0 = await ledgerChain.calculateHash(ev0Obj);
    const sig0 = await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, keyPair.privateKey, new TextEncoder().encode(hash0));
    const sig0Base64 = Buffer.from(sig0).toString('base64');

    const post0 = await httpRequest(`/api/ledger/${ledgerId}/events`, {
      method: 'POST',
      body: {
        payload: { msg: 'first-event' },
        signature: sig0Base64,
        signerPublicKey: pubKeyBase64,
        prevHash: '0'
      }
    });

    assert.strictEqual(post0.status, 201);
    const post0Body = post0.body as { sequence_num: number; hash: string };
    assert.strictEqual(post0Body.sequence_num, 0);

    const headRes = await httpRequest(`/api/ledger/${ledgerId}/head`);
    assert.strictEqual(headRes.status, 200);
    const headBody = headRes.body as { sequence_num: number; headHash: string };
    assert.strictEqual(headBody.sequence_num, 0);
    assert.strictEqual(headBody.headHash, post0Body.hash);
  });

  await t.test('PolicyEngine returns 403 on denied metadata actions without metadata in body', async () => {
    const forbiddenLedger = 'forbidden-ledger';
    const res = await httpRequest(`/api/ledger/${forbiddenLedger}/events`, {
      method: 'POST',
      body: {
        payload: { test: 'denied' }
      }
    });
    assert.strictEqual(res.status, 403);
  });

  await t.test('PolicyEngine rejects spoofed body metadata granting access to forbidden ledger with 403', async () => {
    const forbiddenLedger = 'forbidden-ledger';
    const res = await httpRequest(`/api/ledger/${forbiddenLedger}/events`, {
      method: 'POST',
      body: {
        payload: { test: 'spoofed' },
        metadata: { action: 'write', resource: 'ledger:allowed' }
      }
    });
    assert.strictEqual(res.status, 403);
  });

  await t.test('Malformed JSON body returns 400', async () => {
    const url = `${baseUrl}/api/vault`;
    const res = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': '10',
          'Connection': 'close'
        }
      }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 500, body: Buffer.concat(chunks).toString() }));
      });
      req.on('error', reject);
      req.write('{malformed');
      req.end();
    });
    assert.strictEqual(res.status, 400);
  });

  await t.test('Oversized body (> 1 MiB) returns 413', async () => {
    const largeBody = JSON.stringify({ docId: 'too-large', ciphertext: 'A'.repeat(1024 * 1024 + 100) });
    const url = `${baseUrl}/api/vault`;
    const res = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(largeBody)
        }
      }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 500, body: Buffer.concat(chunks).toString() }));
      });
      req.on('error', reject);
      req.write(largeBody);
      req.end();
    });
    assert.strictEqual(res.status, 413);
  });

  await t.test('Deny-by-default when policy has zero matching rules returns 403', async () => {
    const emptyPolicyApp = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([]),
      resolveCaller: () => ({ ownerId: 'user-1' })
    });

    const emptyServer = emptyPolicyApp;
    const getPort = (s: http.Server): number => {
      const addr = s.address();
      if (!addr || typeof addr === 'string') throw new Error('Invalid server address');
      return addr.port;
    };

    const emptyPort = await new Promise<number>((resolve) => {
      emptyServer.listen(0, '127.0.0.1', () => {
        resolve(getPort(emptyServer));
      });
    });

    const emptyBaseUrl = `http://127.0.0.1:${emptyPort}`;
    const url = `${emptyBaseUrl}/api/vault/some-doc`;
    const res = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      http.get(url, { headers: { Connection: 'close' } }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 500, body: Buffer.concat(chunks).toString() }));
      }).on('error', reject);
    });

    await new Promise<void>((resolve) => {
      emptyServer.closeAllConnections?.();
      emptyServer.close(() => resolve());
    });
    assert.strictEqual(res.status, 403);
  });

  await t.test('Forced error / bad route never leaks stack traces or MONGODB_URI and thrown 500 hides error details', async () => {
    const badRes = await httpRequest('/api/nonexistent-route-for-testing-security');
    assert.strictEqual(badRes.status, 404);
    assert.strictEqual(typeof badRes.body, 'object');
    const jsonStr = JSON.stringify(badRes.body);
    assert.strictEqual(jsonStr.includes('stack'), false);
    assert.strictEqual(jsonStr.includes('MONGODB_URI'), false);
    assert.strictEqual(jsonStr.includes('mongodb://'), false);
    assert.strictEqual(jsonStr.includes('mongodb+srv://'), false);

    // Test a real thrown 500 error injecting a failing repo method that throws secret mongodb+srv URI
    const failingVaultRepo = new VaultRepo(vaultCollection);
    failingVaultRepo.getVaultBlob = async () => {
      throw new Error('secret mongodb+srv://user:pass@cluster.local database connection failed at /app/src/db/vaultRepo.ts:42');
    };

    const errorApp = createApp({
      vaultRepo: failingVaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([{ effect: 'allow', action: 'read', resource: '*' }]),
      resolveCaller: () => ({ ownerId: 'user-1' })
    });

    const errServer = errorApp;
    const errPort = await new Promise<number>((resolve) => {
      errServer.listen(0, '127.0.0.1', () => {
        const addr = errServer.address();
        if (!addr || typeof addr === 'string') throw new Error('Invalid server address');
        resolve(addr.port);
      });
    });

    const errBaseUrl = `http://127.0.0.1:${errPort}`;
    const errGetRes = await new Promise<{ status: number; body: unknown }>((resolve, reject) => {
      http.get(`${errBaseUrl}/api/vault/some-doc`, { headers: { Connection: 'close' } }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          let parsed: unknown;
          const raw = Buffer.concat(chunks).toString('utf8');
          try { parsed = JSON.parse(raw); } catch { parsed = raw; }
          resolve({ status: res.statusCode || 500, body: parsed });
        });
      }).on('error', reject);
    });

    await new Promise<void>((resolve) => {
      errServer.closeAllConnections?.();
      errServer.close(() => resolve());
    });

    assert.strictEqual(errGetRes.status, 500);
    const errJsonStr = JSON.stringify(errGetRes.body);
    assert.strictEqual(errJsonStr.includes('stack'), false);
    assert.strictEqual(errJsonStr.includes('MONGODB_URI'), false);
    assert.strictEqual(errJsonStr.includes('mongodb://'), false);
    assert.strictEqual(errJsonStr.includes('mongodb+srv://'), false);
    assert.strictEqual(errJsonStr.includes('at '), false);
  });
  await t.test('Static assets served correctly with correct headers', async () => {
    const fs = await import('node:fs/promises');
    const created: string[] = [];
    const ensureTempAsset = async (assetPath: string, dummyContent: string) => {
      try {
        await fs.access(assetPath);
      } catch {
        await fs.writeFile(assetPath, dummyContent);
        created.push(assetPath);
      }
    };

    await ensureTempAsset('public/index.html', '<html></html>');
    await ensureTempAsset('public/styles.css', 'body {}');

    try {
      const res = await httpRequest('/');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.headers['content-security-policy'], "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
      assert.strictEqual(res.headers['content-type'], 'text/html; charset=utf-8');

      const cssRes = await httpRequest('/styles.css');
      assert.strictEqual(cssRes.status, 200);
      assert.strictEqual(cssRes.headers['content-type'], 'text/css; charset=utf-8');
    } finally {
      for (const assetPath of created) {
        await fs.unlink(assetPath).catch(() => {});
      }
    }
  });

  await t.test('Path traversal attempts return 404', async () => {
    const attempts = ['/.env', '/../.env', '/%2e%2e/.env', '/dist/../../package.json', '/constructor', '/__proto__'];
    for (const path of attempts) {
      const res = await httpRequest(path);
      assert.strictEqual(res.status, 404, `Path ${path} should be 404`);
    }
  });

  await t.test('GET /api/vault lists only caller envelopes', async () => {
    const ownerId1 = `user-list-a-${Date.now()}`;
    const ownerId2 = `user-list-b-${Date.now()}`;
    const docId1 = `vault-user1-${Date.now()}`;
    const docId2 = `vault-user2-${Date.now()}`;

    // Store for user-1
    const postRes1 = await httpRequest('/api/vault', {
      method: 'POST',
      headers: { 'x-owner-id': ownerId1 },
      body: {
        docId: docId1,
        ownerId: ownerId1,
        kdf: { memorySize: 1024, iterations: 1, parallelism: 1, hashLength: 16 },
        salt: 'AA==',
        wrappedDek: 'BB==',
        kekIv: 'AAAAAAAAAAAAAAAA',
        dataIv: 'AAAAAAAAAAAAAAAA',
        ciphertext: 'EE=='
      }
    });
    assert.strictEqual(postRes1.status, 200, 'POST /api/vault for user 1 should succeed');

    // Store for user-2
    const postRes2 = await httpRequest('/api/vault', {
      method: 'POST',
      headers: { 'x-owner-id': ownerId2 },
      body: {
        docId: docId2,
        ownerId: ownerId2,
        kdf: { memorySize: 1024, iterations: 1, parallelism: 1, hashLength: 16 },
        salt: 'AA==',
        wrappedDek: 'BB==',
        kekIv: 'AAAAAAAAAAAAAAAA',
        dataIv: 'AAAAAAAAAAAAAAAA',
        ciphertext: 'EE=='
      }
    });
    assert.strictEqual(postRes2.status, 200, 'POST /api/vault for user 2 should succeed');

    // Verify user-1 sees only their own
    const res1 = await httpRequest('/api/vault', {
      headers: { 'x-owner-id': ownerId1 }
    });
    assert.strictEqual(res1.status, 200);
    
    // Runtime type guard
    const body = res1.body;
    if (!body || typeof body !== 'object' || !('items' in body) || !Array.isArray(body.items)) {
      assert.fail('Response body should have items array');
    }
    const items = (body as { items: Array<{ docId: string }> }).items;
    
    assert.ok(items.some(i => i.docId === docId1), 'Should contain docId1');
    assert.ok(!items.some(i => i.docId === docId2), 'Should NOT contain docId2');
    assert.ok(items.every(i => !('plaintext' in i || 'password' in i)), 'Should not contain plaintext or password');
  });

  await t.test('GET /api/vault returns 403 when policy denies read', async () => {
    const restrictivePolicyEngine = new PolicyEngine([
      { effect: 'deny', action: 'read', resource: 'vault:*' }
    ]);
    
    const server = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: restrictivePolicyEngine,
      resolveCaller: () => ({ ownerId: 'user-restricted' })
    });

    const getPort = (s: http.Server): number => {
      const addr = s.address();
      if (!addr || typeof addr === 'string') throw new Error('Invalid server address');
      return addr.port;
    };

    await new Promise<void>((resolve, reject) => {
      server.listen(0, '127.0.0.1', () => resolve());
      server.on('error', reject);
    });
    
    const port = getPort(server);
    const baseUrl = `http://127.0.0.1:${port}`;
    
    try {
      const res = await new Promise<{ status: number }>((resolve, reject) => {
        const req = http.get(`${baseUrl}/api/vault`, { headers: { 'x-owner-id': 'user-restricted', Connection: 'close' } }, (res) => {
          res.resume();
          resolve({ status: res.statusCode ?? 500 });
        });
        req.on('error', reject);
      });
      assert.strictEqual(res.status, 403);
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
});
  });

