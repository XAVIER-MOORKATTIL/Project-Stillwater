import { test, before, after } from 'node:test';
import assert from 'node:assert';
import { Buffer } from 'node:buffer';
import http from 'node:http';
import { MongoClient, type Collection, type Db } from 'mongodb';
import { AuthService } from '../auth/sessionAuth.ts';
import { VaultRepo, type EncryptedEnvelopeDoc } from '../db/vaultRepo.ts';
import { LedgerRepo, type LedgerDoc } from '../db/ledgerRepo.ts';
import { PolicyEngine } from '../policy/engine.ts';
import { Ledger } from '../ledger/chain.ts';
import { createApp } from './app.ts';

try {
  process.loadEnvFile();
} catch (e: unknown) {
  const isEnoent = typeof e === 'object' && e !== null && 'code' in e && e.code === 'ENOENT';
  if (!isEnoent) throw e;
}

const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DB_NAME = process.env.MONGODB_DB_NAME || 'test_stillwater_api';
const shouldSkip = !MONGODB_URI;

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function getCookiePair(headers: http.IncomingHttpHeaders): string {
  const setCookie = headers['set-cookie'];
  const first = Array.isArray(setCookie) ? setCookie[0] : setCookie;
  assert.ok(first, 'Expected Set-Cookie header');
  const eq = first.indexOf(';');
  return eq === -1 ? first : first.slice(0, eq);
}

test('Phase 5A Auth, Tenant Isolation, Validation & Persisted Ed25519 Tests', { skip: shouldSkip ? 'MONGODB_URI not set' : false }, async (t) => {
  let client: MongoClient;
  let db: Db;
  let vaultCollection: Collection<EncryptedEnvelopeDoc>;
  let ledgerCollection: Collection<LedgerDoc>;
  let server: http.Server;
  let baseUrl: string;
  const suffix = `${Date.now()}_${Math.floor(Math.random() * 10000)}`;
  const ownerA = `alice-${suffix}`;
  const ownerB = `bob-${suffix}`;
  const passA = 'Alice-Correct-Horse-99!';
  const passB = 'Bob-Correct-Horse-88!';

  before(async () => {
    client = new MongoClient(MONGODB_URI!);
    await client.connect();
    db = client.db(MONGODB_DB_NAME);
    vaultCollection = db.collection<EncryptedEnvelopeDoc>(`p5a_${suffix}_vault`);
    ledgerCollection = db.collection<LedgerDoc>(`p5a_${suffix}_ledger`);

    const vaultRepo = new VaultRepo(vaultCollection);
    const ledgerRepo = new LedgerRepo(ledgerCollection);
    const authService = new AuthService(db);

    await vaultRepo.ensureIndexes();
    await ledgerRepo.ensureIndexes();
    await authService.ensureIndexes();

    const policyEngine = new PolicyEngine([
      { effect: 'allow', action: 'read', resource: '*' },
      { effect: 'allow', action: 'write', resource: '*' },
    ]);

    server = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine,
      authService,
      resolveCaller: () => null,
    });

    await new Promise<void>((resolveListen) => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (!addr || typeof addr === 'string') throw new Error('Invalid server address');
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolveListen();
      });
    });
  });

  after(async () => {
    if (server) {
      server.closeAllConnections?.();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
    if (client) {
      await db.collection('server_users').deleteMany({ ownerId: { $in: [ownerA, ownerB] } }).catch(() => {});
      await db.collection('server_sessions').deleteMany({ ownerId: { $in: [ownerA, ownerB] } }).catch(() => {});
      await vaultCollection.drop().catch(() => {});
      await ledgerCollection.drop().catch(() => {});
      await client.close();
    }
  });

  async function reqJson(
    path: string,
    options: { method?: string; cookie?: string; body?: unknown; headers?: Record<string, string> } = {}
  ): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: unknown }> {
    const headers: Record<string, string> = { ...(options.headers ?? {}), Connection: 'close' };
    if (options.cookie) headers.Cookie = options.cookie;
    let payloadStr: string | undefined;
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payloadStr = JSON.stringify(options.body);
      headers['Content-Length'] = String(Buffer.byteLength(payloadStr));
    }

    return new Promise((resolveReq, rejectReq) => {
      const req = http.request(`${baseUrl}${path}`, { method: options.method ?? 'GET', headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown = raw;
          try {
            parsed = JSON.parse(raw);
          } catch {
            // Leave raw string
          }
          resolveReq({ status: res.statusCode ?? 500, headers: res.headers, body: parsed });
        });
      });
      req.on('error', rejectReq);
      if (payloadStr) req.write(payloadStr);
      req.end();
    });
  }

  const validEnvelope = (docId: string, cipherTextB64: string) => ({
    docId,
    kdf: { memorySize: 19456, iterations: 2, parallelism: 1, hashLength: 32 },
    salt: Buffer.alloc(16, 1).toString('base64'),
    wrappedDek: Buffer.alloc(48, 2).toString('base64'),
    kekIv: Buffer.alloc(12, 3).toString('base64'),
    dataIv: Buffer.alloc(12, 4).toString('base64'),
    ciphertext: cipherTextB64,
  });

  await t.test('Unauthenticated vault, ledger, and session routes return 401 (x-owner-id ignored)', async () => {
    for (const path of ['/api/vault', '/api/vault/some-doc', '/api/ledger/test-log/events', '/api/ledger/test-log/head', '/api/auth/session']) {
      const res = await reqJson(path, { headers: { 'x-owner-id': ownerA } });
      assert.strictEqual(res.status, 401, `Expected 401 for ${path}`);
    }
  });

  await t.test('Register, login, session, logout enforce HttpOnly cookie and hashed storage', async () => {
    const shortRes = await reqJson('/api/auth/register', { method: 'POST', body: { ownerId: ownerA, authPassword: 'short' } });
    assert.strictEqual(shortRes.status, 400);

    const extraRes = await reqJson('/api/auth/register', { method: 'POST', body: { ownerId: ownerA, authPassword: passA, role: 'admin' } });
    assert.strictEqual(extraRes.status, 400);

    const regRes = await reqJson('/api/auth/register', { method: 'POST', body: { ownerId: ownerA, authPassword: passA } });
    assert.strictEqual(regRes.status, 201);
    const setCookieHeader = String(regRes.headers['set-cookie'] ?? '');
    assert.match(setCookieHeader, /HttpOnly/);
    assert.match(setCookieHeader, /SameSite=Strict/);
    const regCookie = getCookiePair(regRes.headers);
    const rawToken = regCookie.split('=')[1];

    const rawUser = await db.collection('server_users').findOne({ ownerId: ownerA });
    assert.ok(rawUser);
    assert.strictEqual(JSON.stringify(rawUser).includes(passA), false);

    const rawSession = await db.collection('server_sessions').findOne({ ownerId: ownerA });
    assert.ok(rawSession);
    assert.strictEqual(JSON.stringify(rawSession).includes(rawToken), false);

    const dupRes = await reqJson('/api/auth/register', { method: 'POST', body: { ownerId: ownerA, authPassword: passA } });
    assert.strictEqual(dupRes.status, 409);

    const badPass = await reqJson('/api/auth/login', { method: 'POST', body: { ownerId: ownerA, authPassword: 'wrong-password-123' } });
    const badUser = await reqJson('/api/auth/login', { method: 'POST', body: { ownerId: `nobody-${suffix}`, authPassword: 'wrong-password-123' } });
    assert.strictEqual(badPass.status, 401);
    assert.strictEqual(badUser.status, 401);
    assert.deepStrictEqual(badPass.body, badUser.body);

    const sessionRes = await reqJson('/api/auth/session', { cookie: regCookie });
    assert.strictEqual(sessionRes.status, 200);
    assert.deepStrictEqual(sessionRes.body, { ownerId: ownerA });

    const logoutRes = await reqJson('/api/auth/logout', { method: 'POST', cookie: regCookie });
    assert.strictEqual(logoutRes.status, 200);
    assert.match(String(logoutRes.headers['set-cookie'] ?? ''), /Max-Age=0/);

    const afterLogout = await reqJson('/api/auth/session', { cookie: regCookie });
    assert.strictEqual(afterLogout.status, 401);
  });

  await t.test('Cross-tenant isolation blocks GET, POST overwrite, and PUT overwrite', async () => {
    const loginA = await reqJson('/api/auth/login', { method: 'POST', body: { ownerId: ownerA, authPassword: passA } });
    assert.strictEqual(loginA.status, 200);
    const cookieA = getCookiePair(loginA.headers);

    const regB = await reqJson('/api/auth/register', { method: 'POST', body: { ownerId: ownerB, authPassword: passB } });
    assert.strictEqual(regB.status, 201);
    const cookieB = getCookiePair(regB.headers);

    const cipherA = Buffer.from('alice-ciphertext').toString('base64');
    const cipherB = Buffer.from('bob-overwrite-attempt').toString('base64');

    const saveA = await reqJson('/api/vault', { method: 'POST', cookie: cookieA, body: validEnvelope('shared-doc', cipherA) });
    assert.strictEqual(saveA.status, 200);

    const readB = await reqJson('/api/vault/shared-doc', { cookie: cookieB });
    assert.strictEqual(readB.status, 404);

    const listB = await reqJson('/api/vault', { cookie: cookieB });
    assert.strictEqual(listB.status, 200);
    assert.ok(isPlainObject(listB.body) && Array.isArray(listB.body.items));
    assert.strictEqual(listB.body.items.length, 0);

    const postOverwrite = await reqJson('/api/vault', { method: 'POST', cookie: cookieB, body: validEnvelope('shared-doc', cipherB) });
    assert.strictEqual(postOverwrite.status, 409);

    const putOverwrite = await reqJson('/api/vault/shared-doc', { method: 'PUT', cookie: cookieB, body: validEnvelope('shared-doc', cipherB) });
    assert.strictEqual(putOverwrite.status, 409);

    const readA = await reqJson('/api/vault/shared-doc', { cookie: cookieA });
    assert.strictEqual(readA.status, 200);
    assert.ok(isPlainObject(readA.body));
    assert.strictEqual(readA.body.ciphertext, cipherA);
  });

  await t.test('Ledger validates clientPin/ledgerId and persists verified Ed25519 signatures', async () => {
    const loginA = await reqJson('/api/auth/login', { method: 'POST', body: { ownerId: ownerA, authPassword: passA } });
    const cookieA = getCookiePair(loginA.headers);
    const ledgerId = `signed-ledger-${suffix}`;

    for (const badId of ['bad$id', 'a%20b']) {
      assert.strictEqual((await reqJson(`/api/ledger/${badId}/events`, { cookie: cookieA })).status, 400);
      assert.strictEqual((await reqJson(`/api/ledger/${badId}/head`, { cookie: cookieA })).status, 400);
      assert.strictEqual((await reqJson(`/api/ledger/${badId}/events`, { method: 'POST', cookie: cookieA, body: { payload: 'x' } })).status, 400);
    }

    for (const badPin of [
      { seq: 1.5, headHash: 'abc' },
      { seq: -1, headHash: 'abc' },
      { seq: 0, headHash: '   ' },
      { seq: 0, headHash: 'abc', extra: true },
    ]) {
      const pinRes = await reqJson(`/api/ledger/${ledgerId}/events`, {
        method: 'POST',
        cookie: cookieA,
        body: { payload: { msg: 'bad pin' }, clientPin: badPin },
      });
      assert.strictEqual(pinRes.status, 400);
    }

    const partialSig = await reqJson(`/api/ledger/${ledgerId}/events`, {
      method: 'POST',
      cookie: cookieA,
      body: { payload: { msg: 'missing pubkey' }, signature: Buffer.alloc(64, 5).toString('base64') },
    });
    assert.strictEqual(partialSig.status, 400);

    const keyPair = await globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', keyPair.publicKey));
    const ledger = new Ledger();
    const payload = { msg: 'signed genesis event' };
    const hash = await ledger.calculateHash({ seq: 0, payload, prevHash: '0' });
    const sigBuf = await globalThis.crypto.subtle.sign(
      { name: 'Ed25519' },
      keyPair.privateKey,
      new TextEncoder().encode(hash)
    );

    const appendRes = await reqJson(`/api/ledger/${ledgerId}/events`, {
      method: 'POST',
      cookie: cookieA,
      body: {
        payload,
        signature: Buffer.from(sigBuf).toString('base64'),
        signerPublicKey: Buffer.from(rawPub).toString('base64'),
      },
    });
    assert.strictEqual(appendRes.status, 201);

    const eventsRes = await reqJson(`/api/ledger/${ledgerId}/events`, { cookie: cookieA });
    assert.strictEqual(eventsRes.status, 200);
    assert.ok(isPlainObject(eventsRes.body) && Array.isArray(eventsRes.body.events));
    assert.strictEqual(eventsRes.body.events.length, 1);

    const stored = eventsRes.body.events[0];
    assert.ok(isPlainObject(stored));
    const storedSig = stored.signature; if (typeof storedSig !== 'string') throw new Error('Expected stored.signature to be a string');
    assert.strictEqual(storedSig.length, 128, 'Expected 64-byte hex Ed25519 signature persisted');
    assert.strictEqual(stored.signerPublicKey, Buffer.from(rawPub).toString('base64'));

    const verified = await ledger.verifyEvent(
      {
        seq: 0,
        payload: stored.payload,
        prevHash: String(stored.prevHash),
        hash: String(stored.hash),
        signature: storedSig,
      },
      keyPair.publicKey
    );
    assert.strictEqual(verified, true);
  });
});