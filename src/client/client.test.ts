import { test } from 'node:test';
import assert from 'node:assert';
import { WireGlass } from './wireGlass.ts';
import { RollbackScanner } from './rollbackPin.ts';
import { type LedgerEvent } from '../ledger/chain.ts';

test('WireGlass leak detection', () => {
  const wg = new WireGlass(2);
  wg.registerSecret('supersecret');
  
  // Clean envelope (no secrets)
  const cleanResult = wg.inspectRequest('POST', '/api/vault', { data: 'safe', key: 'value' });
  assert.strictEqual(cleanResult.leakedCount, 0);
  assert.strictEqual(cleanResult.forbiddenKeys.length, 0);

  // Leak case
  const result = wg.inspectRequest('POST', '/api/vault', { data: 'my supersecret data', password: 'abc' });
  assert.strictEqual(result.leakedCount, 1);
  assert.ok(result.forbiddenKeys.includes('password'));

  // Ring buffer test
  wg.record({ id: '1', timestamp: 1, method: 'POST', path: '/1', status: 200, requestBytes: 0, responseBytes: 0, requestPreview: 'p1', responsePreview: 'r1', leakedSecretsCount: 0, forbiddenKeysFound: [] });
  wg.record({ id: '2', timestamp: 2, method: 'POST', path: '/2', status: 200, requestBytes: 0, responseBytes: 0, requestPreview: 'p2', responsePreview: 'r2', leakedSecretsCount: 0, forbiddenKeysFound: [] });
  wg.record({ id: '3', timestamp: 3, method: 'POST', path: '/3', status: 200, requestBytes: 0, responseBytes: 0, requestPreview: 'p3', responsePreview: 'r3', leakedSecretsCount: 0, forbiddenKeysFound: [] });
  assert.strictEqual(wg.getHistory().length, 2);
});

test('RollbackScanner validation', async () => {
  const storage = {
    data: new Map<string, string>(),
    getItem(key: string) { return this.data.get(key) || null; },
    setItem(key: string, value: string) { this.data.set(key, value); },
    removeItem(key: string) { this.data.delete(key); }
  };
  const rs = new RollbackScanner(storage);
  
  const chain: LedgerEvent[] = [{ seq: 0, payload: {}, prevHash: '0', hash: 'hash0' }];
  rs.pin('testLedger', 0, 'hash0');
  
  // Valid monotonic growth
  await assert.doesNotReject(rs.validate('testLedger', chain));
  
  // Truncated tail
  const truncated = rs.simulateTruncateTail(chain);
  await assert.rejects(rs.validate('testLedger', truncated), { message: 'ROLLBACK_DETECTED' });
  
  // Tampered payload
  const tampered = rs.simulateTamperPayload(chain);
  await assert.doesNotReject(rs.validate('testLedger', tampered)); // Payload doesn't affect hash verification in RollbackScanner's validate if hash matches pin
  
  // Swapped head hash (should reject)
  const swapped = rs.simulateSwapHeadHash(chain);
  await assert.rejects(rs.validate('testLedger', swapped), { message: 'FORK_OR_EQUIVOCATION' });
});
