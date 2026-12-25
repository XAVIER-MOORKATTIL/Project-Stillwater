import { test } from 'node:test';
import assert from 'node:assert';
import { WireGlass } from './wireGlass.ts';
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
