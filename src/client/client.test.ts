import { test } from 'node:test';
import assert from 'node:assert';
import { Buffer } from 'node:buffer';
import { WireGlass } from './wireGlass.ts';
import { VaultClient } from './vaultClient.ts';
import { RollbackScanner } from './rollbackPin.ts';
import { type LedgerEvent, Ledger } from '../ledger/chain.ts';

test('WireGlass leak detection and sanitization', () => {
  const wg = new WireGlass(2);
  const secret = 'supersecret';
  wg.registerSecret(secret);
  
  // Leak case
  const snapshot = {
    id: '1',
    timestamp: 1,
    method: 'POST',
    path: '/api/vault',
    status: 200,
    requestBytes: 100,
    responseBytes: 0,
    requestPreview: `contains ${secret}`,
    responsePreview: '',
    leakedSecretsCount: 1,
    forbiddenKeysFound: ['password']
  };
  
  wg.record(snapshot);
  const history = wg.getHistory();
  assert.strictEqual(history[0].requestPreview, 'contains [REDACTED]');
});

test('RollbackScanner validation', async () => {
  const storage = {
    data: new Map<string, string>(),
    getItem(key: string) { return this.data.get(key) || null; },
    setItem(key: string, value: string) { this.data.set(key, value); },
    removeItem(key: string) { this.data.delete(key); }
  };
  const rs = new RollbackScanner(storage);
  const ledger = new Ledger();
  
  const e1: LedgerEvent = { seq: 0, payload: { data: 'a' }, prevHash: '0' };
  const h1 = await ledger.calculateHash(e1);
  e1.hash = h1;
  
  const chain: LedgerEvent[] = [e1];
  rs.pin('testLedger', 0, h1);
  
  // Valid monotonic growth
  await assert.doesNotReject(rs.validate('testLedger', chain));
  
  // Truncated tail
  const truncated = rs.simulateTruncateTail(chain);
  await assert.rejects(rs.validate('testLedger', truncated), { message: 'ROLLBACK_DETECTED' });
  
  // Tampered payload
  const tampered = rs.simulateTamperPayload(chain);
  await assert.rejects(rs.validate('testLedger', tampered), { message: 'FORK_OR_EQUIVOCATION' });
  
  // Swapped head hash (should reject)
  const swapped = rs.simulateSwapHeadHash(chain);
  await assert.rejects(rs.validate('testLedger', swapped), { message: 'FORK_OR_EQUIVOCATION' });

  // Test non-mutation
  const originalChainLength = chain.length;
  rs.simulateTruncateTail(chain);
  rs.simulateTamperPayload(chain);
  rs.simulateSwapHeadHash(chain);
  assert.strictEqual(chain.length, originalChainLength);
  assert.strictEqual(chain[0].hash, h1);
});

test('WireGlass auth secrets', () => {
  const wg = new WireGlass();
  const authPass = 'someAuthPassword123';
  wg.registerAuthSecret(authPass);

  // Auth route: authSecrets are allowed (still redacted in preview)
  const res1 = wg.inspectRequest('POST', '/api/auth/login', { authPassword: authPass });
  assert.strictEqual(res1.leakedCount, 0);
  assert.strictEqual(res1.forbiddenKeys.length, 0);

  // Vault route: raw authSecret value triggers a leak alert
  const res2 = wg.inspectRequest('POST', '/api/vault', { data: authPass });
  assert.strictEqual(res2.leakedCount, 1);

  // Vault and ledger routes: authPassword key is forbidden and value is flagged
  const resVaultKey = wg.inspectRequest('POST', '/api/vault', { authPassword: authPass });
  assert.strictEqual(resVaultKey.leakedCount, 1);
  assert.ok(resVaultKey.forbiddenKeys.includes('authPassword'));

  const resLedgerKey = wg.inspectRequest('POST', '/api/ledger/test/events', { authPassword: authPass });
  assert.strictEqual(resLedgerKey.leakedCount, 1);
  assert.ok(resLedgerKey.forbiddenKeys.includes('authPassword'));

  // Preview redaction
  wg.record({
    id: 'auth-1',
    timestamp: 1,
    method: 'POST',
    path: '/api/auth/login',
    status: 200,
    requestBytes: 40,
    responseBytes: 20,
    requestPreview: `{"authPassword":"${authPass}"}`,
    responsePreview: '{"ownerId":"alice"}',
    leakedSecretsCount: 0,
    forbiddenKeysFound: [],
  });
  assert.strictEqual(wg.getHistory()[0].requestPreview, '{"authPassword":"[REDACTED]"}');

  // Clear resets authSecrets
  wg.clear();
  const res3 = wg.inspectRequest('POST', '/api/vault', { data: authPass });
  assert.strictEqual(res3.leakedCount, 0);
});

test('VaultClient session auth uses credentials, omits x-owner-id, redacts authPassword, and keeps pins on logout', async () => {
  const storageData = new Map<string, string>();
  const storage = {
    getItem(key: string) { return storageData.get(key) ?? null; },
    setItem(key: string, value: string) { storageData.set(key, value); },
    removeItem(key: string) { storageData.delete(key); },
  };

  const calls: Array<{ url: string; method: string; credentials: RequestCredentials | undefined; ownerHeader: string | null }> = [];
  const authPassword = 'Client-Auth-Password-42!';

  const fetchFn = async (input: string, init?: RequestInit): Promise<Response> => {
    const hdrs = new Headers(init?.headers);
    calls.push({
      url: input,
      method: init?.method ?? 'GET',
      credentials: init?.credentials,
      ownerHeader: hdrs.get('x-owner-id'),
    });

    if (input === '/api/auth/session') {
      return new Response(JSON.stringify({ error: 'Unauthorized' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (input === '/api/auth/register') {
      return new Response(JSON.stringify({ ownerId: 'alice' }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (input === '/api/auth/login') {
      return new Response(JSON.stringify({ ownerId: 'alice' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (input === '/api/auth/logout') {
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ error: 'Not Found' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const client = new VaultClient(storage, { fetchFn });
  client.rollbackScanner.pin('audit-log', 2, 'abc123');

  assert.strictEqual(await client.checkSession(), null);
  assert.strictEqual(await client.register('alice', authPassword), 'alice');
  assert.strictEqual(client.getAuthenticatedOwnerId(), 'alice');

  const regSnap = client.wireGlass.getHistory()[0];
  assert.strictEqual(regSnap.leakedSecretsCount, 0);
  assert.strictEqual(regSnap.requestPreview.includes(authPassword), false);
  assert.strictEqual(regSnap.requestPreview.includes('[REDACTED]'), true);

  assert.strictEqual(await client.login('alice', authPassword), 'alice');
  await client.logout();

  assert.strictEqual(client.getAuthenticatedOwnerId(), null);
  assert.strictEqual(client.wireGlass.getHistory().length, 0);
  const persistedPin = client.rollbackScanner.getPin('audit-log');
  assert.ok(persistedPin);
  assert.strictEqual(persistedPin.ledgerId, 'audit-log');
  assert.strictEqual(persistedPin.seq, 2);
  assert.strictEqual(persistedPin.headHash, 'abc123');
  assert.strictEqual(typeof persistedPin.pinnedAt, 'number');

  for (const call of calls) {
    assert.strictEqual(call.credentials, 'same-origin', `Expected same-origin credentials on ${call.url}`);
    assert.strictEqual(call.ownerHeader, null, `Unexpected x-owner-id header on ${call.url}`);
  }
});

test('VaultClient preserves and verifies persisted hex Ed25519 signatures from server', async () => {
  const storageData = new Map<string, string>();
  const storage = {
    getItem(key: string) { return storageData.get(key) ?? null; },
    setItem(key: string, value: string) { storageData.set(key, value); },
    removeItem(key: string) { storageData.delete(key); },
  };

  const ledger = new Ledger();
  const keyPair = await globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', keyPair.publicKey));
  const signerPublicKey = Buffer.from(rawPub).toString('base64');

  const payload = { action: 'seal-entry' };
  const hash = await ledger.calculateHash({ seq: 0, payload, prevHash: '0' });
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    new TextEncoder().encode(hash)
  );
  const signatureHex = Buffer.from(sigBuf).toString('hex');

  const fetchFn = async (input: string): Promise<Response> => {
    if (input === '/api/ledger/signed-log/events') {
      return new Response(
        JSON.stringify({
          ledgerId: 'signed-log',
          events: [
            {
              ledger_id: 'signed-log',
              sequence_num: 0,
              payload,
              prevHash: '0',
              hash,
              signature: signatureHex,
              signerPublicKey,
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ error: 'Not Found' }), { status: 404 });
  };

  const client = new VaultClient(storage, { fetchFn });
  const { events } = await client.loadAndVerifyLedger('signed-log');

  assert.strictEqual(events.length, 1);
  assert.strictEqual(events[0].signature, signatureHex);
  assert.strictEqual(events[0].signerPublicKey, signerPublicKey);
  assert.strictEqual(events[0].verificationStatus, 'verified');

  const tamperedStatus = await client.verifyEventSignature({
    seq: 0,
    payload,
    prevHash: '0',
    hash: 'f'.repeat(64),
    signature: signatureHex,
    signerPublicKey,
  });
  assert.strictEqual(tamperedStatus, 'invalid');

  const unsignedStatus = await client.verifyEventSignature({
    seq: 0,
    payload,
    prevHash: '0',
    hash,
  });
  assert.strictEqual(unsignedStatus, 'unsigned');
});
