import { test, before, after } from 'node:test';
import assert from 'node:assert';
import { Buffer } from 'node:buffer';
import { randomBytes, scrypt } from 'node:crypto';
import http from 'node:http';
import { MongoClient, type Collection, type Db } from 'mongodb';
import { AuthService, type UserDoc, type SessionDoc } from '../auth/sessionAuth.ts';
import { VaultRepo, type EncryptedEnvelopeDoc } from '../db/vaultRepo.ts';
import { LedgerRepo, type LedgerDoc } from '../db/ledgerRepo.ts';
import { PolicyEngine } from '../policy/engine.ts';
import { RateLimiter } from './rateLimit.ts';
import { createApp } from './app.ts';

try {
  process.loadEnvFile();
} catch (err: unknown) {
  const isEnoent = typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT';
  if (!isEnoent) throw err;
}

const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DB_NAME = process.env.MONGODB_DB_NAME || 'test_stillwater_phase6';
const shouldSkip = !MONGODB_URI;

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function getBaseUrl(server: http.Server): string {
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Expected TCP server address');
  }
  return `http://127.0.0.1:${addr.port}`;
}

function getCookiePair(headers: http.IncomingHttpHeaders): string {
  const raw = headers['set-cookie'];
  const first = Array.isArray(raw) ? raw[0] : raw;
  assert.ok(first, 'Expected Set-Cookie header');
  return first.split(';')[0];
}

function flattenSetCookie(headers: http.IncomingHttpHeaders): string {
  const raw = headers['set-cookie'];
  if (!raw) return '';
  return Array.isArray(raw) ? raw.join('; ') : raw;
}

function rawRequest(
  baseUrl: string,
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: unknown } = {}
): Promise<{ status: number; headers: http.IncomingHttpHeaders; rawBody: string; body: unknown }> {
  const base = new URL(baseUrl);
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = { ...(options.headers ?? {}) };
  let payload: string | undefined;

  if (options.body !== undefined) {
    payload = JSON.stringify(options.body);
    headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
    headers['Content-Length'] = String(Buffer.byteLength(payload));
  }

  return new Promise((resolveReq, rejectReq) => {
    const req = http.request(
      {
        hostname: base.hostname,
        port: Number.parseInt(base.port, 10),
        path,
        method,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown = null;
          if (rawBody) {
            try {
              parsed = JSON.parse(rawBody);
            } catch {
              parsed = rawBody;
            }
          }
          resolveReq({ status: res.statusCode ?? 0, headers: res.headers, rawBody, body: parsed });
        });
      }
    );
    req.on('error', rejectReq);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function startServer(server: http.Server): Promise<string> {
  return new Promise((resolveStart, rejectStart) => {
    server.once('error', rejectStart);
    server.listen(0, '127.0.0.1', () => {
      resolveStart(getBaseUrl(server));
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolveClose) => {
    server.close(() => resolveClose());
  });
}

function legacyScryptHex(password: string, salt: string): Promise<string> {
  return new Promise((resolveHash, rejectHash) => {
    scrypt(password, salt, 64, (err, derived) => {
      if (err) rejectHash(err);
      else resolveHash(derived.toString('hex'));
    });
  });
}

class ThrowingVaultRepo extends VaultRepo {
  override async getVaultBlob(_docId: string, _ownerId?: string): Promise<null> {
    throw new Error('secret-internal-failure');
  }
}

test('RateLimiter enforces window cap, resets, and bounds keys via maxKeys eviction', () => {
  const limiter = new RateLimiter({ maxRequests: 2, windowMs: 60_000, maxKeys: 2 });

  const a1 = limiter.consume('ip-a');
  const a2 = limiter.consume('ip-a');
  const a3 = limiter.consume('ip-a');
  assert.strictEqual(a1.allowed, true);
  assert.strictEqual(a1.remaining, 1);
  assert.strictEqual(a2.allowed, true);
  assert.strictEqual(a2.remaining, 0);
  assert.strictEqual(a3.allowed, false);
  assert.ok(a3.retryAfterSec >= 1);

  limiter.consume('ip-b');
  limiter.consume('ip-c');
  // Adding ip-c must evict oldest key (ip-a), allowing ip-a again
  const aAfterEvict = limiter.consume('ip-a');
  assert.strictEqual(aAfterEvict.allowed, true);

  limiter.reset('ip-b');
  const b1 = limiter.consume('ip-b');
  assert.strictEqual(b1.allowed, true);
  assert.strictEqual(b1.remaining, 1);
});

test('Phase 6 Production Security Hardening', { skip: shouldSkip ? 'MONGODB_URI not set' : false }, async (t) => {
  let client: MongoClient;
  let db: Db;
  let vaultCollection: Collection<EncryptedEnvelopeDoc>;
  let ledgerCollection: Collection<LedgerDoc>;
  let usersCollection: Collection<UserDoc>;
  let sessionsCollection: Collection<SessionDoc>;
  let vaultRepo: VaultRepo;
  let ledgerRepo: LedgerRepo;
  let authService: AuthService;
  let mainServer: http.Server;
  let baseUrl: string;

  const extraServers: http.Server[] = [];
  const createdOwners: string[] = [];
  const suffix = `${Date.now()}_${Math.floor(Math.random() * 10000)}`;

  const trackOwner = (id: string): string => {
    createdOwners.push(id);
    return id;
  };

  before(async () => {
    client = new MongoClient(MONGODB_URI!);
    await client.connect();
    db = client.db(MONGODB_DB_NAME);

    vaultCollection = db.collection<EncryptedEnvelopeDoc>(`p6_${suffix}_vault`);
    ledgerCollection = db.collection<LedgerDoc>(`p6_${suffix}_ledger`);
    usersCollection = db.collection<UserDoc>('server_users');
    sessionsCollection = db.collection<SessionDoc>('server_sessions');

    vaultRepo = new VaultRepo(vaultCollection);
    ledgerRepo = new LedgerRepo(ledgerCollection);
    authService = new AuthService(db);

    await vaultRepo.ensureIndexes();
    await ledgerRepo.ensureIndexes();
    await authService.ensureIndexes();

    mainServer = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([{ effect: 'allow', action: '*', resource: '*' }]),
      authService,
      healthCheck: async () => true,
    });
    baseUrl = await startServer(mainServer);
  });

  after(async () => {
    for (const s of extraServers) {
      await closeServer(s);
    }
    if (mainServer) {
      await closeServer(mainServer);
    }
    if (createdOwners.length > 0) {
      await usersCollection.deleteMany({ ownerId: { $in: createdOwners } }).catch(() => {});
      await sessionsCollection.deleteMany({ ownerId: { $in: createdOwners } }).catch(() => {});
    }
    await vaultCollection.drop().catch(() => {});
    await ledgerCollection.drop().catch(() => {});
    await client.close();
  });

  await t.test('Password bounds, versioned OWASP scrypt storage, duplicate 409, and single-hash registerAndLogin', async () => {
    const owner = trackOwner(`p6-owasp-${suffix}`);
    const password = 'Valid-OWASP-Password-123!';

    const shortRes = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: owner, authPassword: 'short' },
    });
    assert.strictEqual(shortRes.status, 400);

    const tooLong = 'x'.repeat(257);
    const longRegRes = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: owner, authPassword: tooLong },
    });
    assert.strictEqual(longRegRes.status, 400);

    const longLoginRes = await rawRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      body: { ownerId: owner, authPassword: tooLong },
    });
    assert.strictEqual(longLoginRes.status, 400);

    const regRes = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: owner, authPassword: password },
    });
    assert.strictEqual(regRes.status, 201);
    const cookie = getCookiePair(regRes.headers);

    const sessionRes = await rawRequest(baseUrl, '/api/auth/session', { headers: { Cookie: cookie } });
    assert.strictEqual(sessionRes.status, 200);
    assert.deepStrictEqual(sessionRes.body, { ownerId: owner });

    const stored = await usersCollection.findOne({ ownerId: owner });
    assert.ok(stored);
    assert.match(stored.hash, /^scrypt\$N=32768,r=8,p=3\$[0-9a-f]{32}\$[0-9a-f]{128}$/);

    const dupRes = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: owner, authPassword: password },
    });
    assert.strictEqual(dupRes.status, 409);
  });

  await t.test('Legacy salt:hash verifies and transparently upgrades to versioned OWASP scrypt', async () => {
    const owner = trackOwner(`p6-legacy-${suffix}`);
    const password = 'Legacy-Upgrade-Password-77!';
    const salt = randomBytes(16).toString('hex');
    const legacyHex = await legacyScryptHex(password, salt);

    await usersCollection.insertOne({ ownerId: owner, salt, hash: `${salt}:${legacyHex}` });

    const loginRes = await rawRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      body: { ownerId: owner, authPassword: password },
    });
    assert.strictEqual(loginRes.status, 200);
    assert.ok(getCookiePair(loginRes.headers));

    const upgraded = await usersCollection.findOne({ ownerId: owner });
    assert.ok(upgraded);
    assert.match(upgraded.hash, /^scrypt\$N=32768,r=8,p=3\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    assert.notStrictEqual(upgraded.salt, salt);
  });

  await t.test('Authenticated ledger POST and GET never expose MongoDB _id; vault rejects authPassword', async () => {
    const owner = trackOwner(`p6-ledger-${suffix}`);
    const regRes = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: owner, authPassword: 'Ledger-Test-Password-99!' },
    });
    assert.strictEqual(regRes.status, 201);
    const cookie = getCookiePair(regRes.headers);

    const ledgerId = `p6-clean-ledger-${suffix}`;
    const postRes = await rawRequest(baseUrl, `/api/ledger/${ledgerId}/events`, {
      method: 'POST',
      headers: { Cookie: cookie },
      body: { payload: { action: 'check-no-id' } },
    });
    assert.strictEqual(postRes.status, 201);
    assert.ok(isPlainObject(postRes.body));
    assert.strictEqual('_id' in postRes.body, false);

    const getRes = await rawRequest(baseUrl, `/api/ledger/${ledgerId}/events`, {
      headers: { Cookie: cookie },
    });
    assert.strictEqual(getRes.status, 200);
    assert.ok(isPlainObject(getRes.body) && Array.isArray(getRes.body.events));
    assert.strictEqual(getRes.body.events.length, 1);
    const evt = getRes.body.events[0];
    assert.ok(isPlainObject(evt));
    assert.strictEqual('_id' in evt, false);

    const vaultBadRes = await rawRequest(baseUrl, '/api/vault', {
      method: 'POST',
      headers: { Cookie: cookie },
      body: {
        docId: 'bad-doc',
        authPassword: 'should-be-blocked-here',
      },
    });
    assert.strictEqual(vaultBadRes.status, 400);
  });

  await t.test('GET /healthz returns 200 ok, 503 degraded on false or thrown error without leaking details', async () => {
    const okRes = await rawRequest(baseUrl, '/healthz');
    assert.strictEqual(okRes.status, 200);
    assert.deepStrictEqual(okRes.body, { status: 'ok' });
    assert.strictEqual(okRes.headers['x-content-type-options'], 'nosniff');
    assert.strictEqual(okRes.headers['referrer-policy'], 'no-referrer');
    assert.strictEqual(okRes.headers['cross-origin-opener-policy'], 'same-origin');
    assert.strictEqual(okRes.headers['cross-origin-resource-policy'], 'same-origin');

    const falseServer = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([]),
      healthCheck: async () => false,
    });
    extraServers.push(falseServer);
    const falseUrl = await startServer(falseServer);
    const falseRes = await rawRequest(falseUrl, '/healthz');
    assert.strictEqual(falseRes.status, 503);
    assert.deepStrictEqual(falseRes.body, { status: 'degraded' });

    const throwServer = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([]),
      healthCheck: async () => {
        throw new Error('mongodb-secret-ping-failure');
      },
    });
    extraServers.push(throwServer);
    const throwUrl = await startServer(throwServer);
    const throwRes = await rawRequest(throwUrl, '/healthz');
    assert.strictEqual(throwRes.status, 503);
    assert.deepStrictEqual(throwRes.body, { status: 'degraded' });
    assert.strictEqual(throwRes.rawBody.includes('mongodb-secret-ping-failure'), false);
  });

  await t.test('Auth rate limiting returns 429 and Retry-After on login failures and register bursts', async () => {
    const limitedServer = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([{ effect: 'allow', action: '*', resource: '*' }]),
      authService,
      authRateLimit: { loginMax: 10, registerMax: 1, accountFailMax: 2, windowMs: 60_000 },
    });
    extraServers.push(limitedServer);
    const limitedUrl = await startServer(limitedServer);

    const regOwner = trackOwner(`p6-rl-${suffix}`);
    const r1 = await rawRequest(limitedUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: regOwner, authPassword: 'RateLimit-Password-123!' },
    });
    assert.strictEqual(r1.status, 201);

    const r2 = await rawRequest(limitedUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: `p6-rl2-${suffix}`, authPassword: 'RateLimit-Password-123!' },
    });
    assert.strictEqual(r2.status, 429);
    assert.ok(Number.parseInt(String(r2.headers['retry-after'] ?? '0'), 10) >= 1);

    const fail1 = await rawRequest(limitedUrl, '/api/auth/login', {
      method: 'POST',
      body: { ownerId: regOwner, authPassword: 'wrong-password-1' },
    });
    const fail2 = await rawRequest(limitedUrl, '/api/auth/login', {
      method: 'POST',
      body: { ownerId: regOwner, authPassword: 'wrong-password-2' },
    });
    const blockedStart = Date.now();
    const fail3 = await rawRequest(limitedUrl, '/api/auth/login', {
      method: 'POST',
      body: { ownerId: regOwner, authPassword: 'wrong-password-3' },
    });
    const blockedMs = Date.now() - blockedStart;

    assert.strictEqual(fail1.status, 401);
    assert.strictEqual(fail2.status, 401);
    assert.strictEqual(fail3.status, 429);
    assert.ok(Number.parseInt(String(fail3.headers['retry-after'] ?? '0'), 10) >= 1);
    assert.ok(blockedMs < 200, `Expected 429 block before scrypt, took ${blockedMs}ms`);
  });

  await t.test('Origin and Sec-Fetch-Site block cross-site writes and allow matching origins', async () => {
    const crossSite = await rawRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      headers: { 'Sec-Fetch-Site': 'cross-site' },
      body: { ownerId: 'someone', authPassword: 'some-password-123' },
    });
    assert.strictEqual(crossSite.status, 403);

    const badOrigin = await rawRequest(baseUrl, '/api/auth/login', {
      method: 'POST',
      headers: { Origin: 'https://evil.example' },
      body: { ownerId: 'someone', authPassword: 'some-password-123' },
    });
    assert.strictEqual(badOrigin.status, 403);

    const sameOrigin = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      headers: { Origin: baseUrl },
      body: { ownerId: 'someone', authPassword: 'short' },
    });
    assert.strictEqual(sameOrigin.status, 400);

    const explicitServer = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([{ effect: 'allow', action: '*', resource: '*' }]),
      authService,
      allowedOrigins: ['https://app.stillwater.example'],
    });
    extraServers.push(explicitServer);
    const explicitUrl = await startServer(explicitServer);

    const rejectedOrigin = await rawRequest(explicitUrl, '/api/auth/register', {
      method: 'POST',
      headers: { Origin: explicitUrl },
      body: { ownerId: 'someone', authPassword: 'short' },
    });
    assert.strictEqual(rejectedOrigin.status, 403);

    const allowedOrigin = await rawRequest(explicitUrl, '/api/auth/register', {
      method: 'POST',
      headers: { Origin: 'https://app.stillwater.example' },
      body: { ownerId: 'someone', authPassword: 'short' },
    });
    assert.strictEqual(allowedOrigin.status, 400);
  });

  await t.test('Secure cookie and HSTS respect trustProxy and ignore spoofed x-forwarded-proto', async () => {
    const ownerSpoof = trackOwner(`p6-spoof-${suffix}`);
    const spoofRes = await rawRequest(baseUrl, '/api/auth/register', {
      method: 'POST',
      headers: { 'x-forwarded-proto': 'https' },
      body: { ownerId: ownerSpoof, authPassword: 'Spoof-Check-Password-12!' },
    });
    assert.strictEqual(spoofRes.status, 201);
    assert.strictEqual(flattenSetCookie(spoofRes.headers).includes('Secure'), false);
    assert.strictEqual(spoofRes.headers['strict-transport-security'], undefined);

    const proxyServer = createApp({
      vaultRepo,
      ledgerRepo,
      policyEngine: new PolicyEngine([{ effect: 'allow', action: '*', resource: '*' }]),
      authService,
      trustProxy: true,
      isProduction: false,
    });
    extraServers.push(proxyServer);
    const proxyUrl = await startServer(proxyServer);

    const ownerProxy = trackOwner(`p6-proxy-${suffix}`);
    const proxyRes = await rawRequest(proxyUrl, '/api/auth/register', {
      method: 'POST',
      headers: { 'x-forwarded-proto': 'https' },
      body: { ownerId: ownerProxy, authPassword: 'Proxy-Check-Password-12!' },
    });
    assert.strictEqual(proxyRes.status, 201);
    assert.strictEqual(flattenSetCookie(proxyRes.headers).includes('Secure'), true);
    assert.strictEqual(proxyRes.headers['strict-transport-security'], 'max-age=31536000; includeSubDomains');
  });

  await t.test('Unconditional 500 error scrubbing, malformed target rejection, and HEAD static assets', async () => {
    const throwVault = new ThrowingVaultRepo(vaultCollection);
    const errServer = createApp({
      vaultRepo: throwVault,
      ledgerRepo,
      policyEngine: new PolicyEngine([{ effect: 'allow', action: '*', resource: '*' }]),
      authService,
    });
    extraServers.push(errServer);
    const errUrl = await startServer(errServer);

    const ownerErr = trackOwner(`p6-err-${suffix}`);
    const regRes = await rawRequest(errUrl, '/api/auth/register', {
      method: 'POST',
      body: { ownerId: ownerErr, authPassword: 'Error-Scrub-Password-12!' },
    });
    assert.strictEqual(regRes.status, 201);
    const cookie = getCookiePair(regRes.headers);

    const errRes = await rawRequest(errUrl, '/api/vault/any-doc', { headers: { Cookie: cookie } });
    assert.strictEqual(errRes.status, 500);
    assert.deepStrictEqual(errRes.body, { error: 'Internal Server Error' });

    const malformedRes = await rawRequest(baseUrl, 'http://evil.example/healthz');
    assert.strictEqual(malformedRes.status, 400);

    for (const assetPath of ['/', '/styles.css']) {
      const headRes = await rawRequest(baseUrl, assetPath, { method: 'HEAD' });
      assert.strictEqual(headRes.status, 200);
      assert.strictEqual(headRes.rawBody, '');
      assert.ok(Number.parseInt(String(headRes.headers['content-length'] ?? '0'), 10) > 0);
      assert.strictEqual(headRes.headers['cross-origin-opener-policy'], 'same-origin');
      assert.strictEqual(headRes.headers['cross-origin-resource-policy'], 'same-origin');
      assert.strictEqual(headRes.headers['permissions-policy'], 'camera=(), microphone=(), geolocation=()');
    }
  });
});
