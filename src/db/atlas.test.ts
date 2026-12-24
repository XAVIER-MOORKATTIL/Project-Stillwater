import { test, before, after } from 'node:test';
import assert from 'node:assert';
import { MongoClient } from 'mongodb';
import type { Collection } from 'mongodb';
import { Vault } from '../vault/vault.ts';
import { VaultRepo, type EncryptedEnvelopeDoc } from './vaultRepo.ts';
import { LedgerRepo, type LedgerDoc } from './ledgerRepo.ts';
import { PolicyEngine, type Rule } from '../policy/engine.ts';

try {
  process.loadEnvFile();
} catch (e: unknown) {
  const isEnoent = typeof e === 'object' && e !== null && 'code' in e && e.code === 'ENOENT';
  if (!isEnoent) throw e;
}

const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DB_NAME = process.env.MONGODB_DB_NAME || 'test_stillwater';

const shouldSkip = !MONGODB_URI;

test('Real MongoDB Atlas Integration Tests (Option A)', { skip: shouldSkip ? 'MONGODB_URI not set' : false }, async (t) => {
  let client: MongoClient;
  let vaultCollection: Collection<EncryptedEnvelopeDoc>;
  let ledgerCollection: Collection<LedgerDoc>;
  let vaultRepo: VaultRepo;
  let ledgerRepo: LedgerRepo;
  const testPrefix = `test_${Date.now()}_`;

  before(async () => {
    client = new MongoClient(MONGODB_URI!);
    await client.connect();
    const db = client.db(MONGODB_DB_NAME);
    vaultCollection = db.collection<EncryptedEnvelopeDoc>(`${testPrefix}_vault`);
    ledgerCollection = db.collection<LedgerDoc>(`${testPrefix}_ledger`);
    vaultRepo = new VaultRepo(vaultCollection);
    ledgerRepo = new LedgerRepo(ledgerCollection);
    await ledgerRepo.ensureIndexes();
  });

  after(async () => {
    if (client) {
      await vaultCollection.drop().catch(() => {});
      await ledgerCollection.drop().catch(() => {});
      await client.close();
    }
  });

  await t.test('Vault Option A: Zero plaintext stored in raw MongoDB document', async () => {
    const vault = new Vault();
    const secretPassword = 'atlas-secure-password';
    const secretMessage = 'Top-secret-plaintext-document-body';
    const docId = 'doc-xyz-1';
    const ownerId = 'user-123';

    const blob = await vault.encrypt(secretMessage, secretPassword);
    await vaultRepo.saveVaultBlob(docId, ownerId, blob);

    const rawDoc = await vaultCollection.findOne({ docId });
    assert.ok(rawDoc, 'Raw document should exist in MongoDB');
    assert.strictEqual(rawDoc.docId, docId);
    assert.strictEqual(rawDoc.ownerId, ownerId);

    const docJson = JSON.stringify(rawDoc);
    assert.strictEqual(docJson.includes(secretMessage), false, 'Raw MongoDB document must NOT contain plaintext message body');
    assert.strictEqual(docJson.includes(secretPassword), false, 'Raw MongoDB document must NOT contain password');

    const retrievedBlob = await vaultRepo.getVaultBlob(docId);
    assert.ok(retrievedBlob);
    const decrypted = await vault.decrypt(retrievedBlob, secretPassword);
    assert.strictEqual(decrypted, secretMessage);
  });

  await t.test('Ledger: Concurrent Promise.all appends with E11000 retry & zero forks', async () => {
    const ledgerId = `ledger_concurrent_${Date.now()}`;
    const numAppends = 10;

    const promises = Array.from({ length: numAppends }, (_, i) => 
      ledgerRepo.append(ledgerId, { eventIndex: i, data: `payload-${i}` })
    );

    const results = await Promise.all(promises);
    assert.strictEqual(results.length, numAppends);

    const chain = await ledgerRepo.getChain(ledgerId);
    assert.strictEqual(chain.length, numAppends);

    for (let i = 0; i < chain.length; i++) {
      assert.strictEqual(chain[i].sequence_num, i);
    }

    const isValid = await ledgerRepo.verifyChain(ledgerId);
    assert.strictEqual(isValid, true, 'Ledger chain verification must succeed with valid prevHash links');
  });

  await t.test('Ledger: Direct duplicate (ledger_id, sequence_num) fails with error code 11000', async () => {
    const ledgerId = `ledger_dup_${Date.now()}`;
    await ledgerRepo.append(ledgerId, { step: 1 });

    await assert.rejects(async () => {
      await ledgerCollection.insertOne({
        ledger_id: ledgerId,
        sequence_num: 0,
        payload: { step: 'malicious duplicate' },
        prevHash: '0',
        hash: 'dummyhash',
        signature: 'dummysig'
      });
    }, (err: unknown) => {
      const e = err as { code?: number; message?: string };
      return e && (e.code === 11000 || e.message?.includes('11000'));
    }, 'Duplicate (ledger_id, sequence_num) must fail with error code 11000');
  });


  await t.test('Ledger: verifyChain catches tampered payload', async () => {
    const ledgerId = `ledger_tamper_${Date.now()}`;
    await ledgerRepo.append(ledgerId, { val: 100 });
    await ledgerRepo.append(ledgerId, { val: 200 });

    const isValidBefore = await ledgerRepo.verifyChain(ledgerId);
    assert.strictEqual(isValidBefore, true);

    await ledgerCollection.updateOne(
      { ledger_id: ledgerId, sequence_num: 0 },
      { $set: { payload: { val: 9999 } } }
    );

    const isValidAfter = await ledgerRepo.verifyChain(ledgerId);
    assert.strictEqual(isValidAfter, false, 'verifyChain must catch tampered payload');
  });
  await t.test('Ledger: client rollback pinning catching truncated tail / mismatched head', async () => {
    const ledgerId = `ledger_rollback_${Date.now()}`;
    const ev0 = await ledgerRepo.append(ledgerId, { step: 0 });

    // Try appending with valid clientPin
    const ev1 = await ledgerRepo.append(ledgerId, { step: 1 }, undefined, undefined, undefined, {
      seq: 0,
      headHash: ev0.hash
    });
    assert.ok(ev1);

    // Try appending with invalid/truncated clientPin (e.g. stale seq or wrong headHash)
    await assert.rejects(async () => {
      await ledgerRepo.append(ledgerId, { step: 2 }, undefined, undefined, undefined, {
        seq: 0,
        headHash: 'stale_or_tampered_hash'
      });
    }, /Client rollback pin mismatch/);
  });


  await t.test('Policy DSL Gating on Metadata in Ledger Repo', async () => {
    const ledgerId = `ledger_policy_${Date.now()}`;
    const rules: Rule[] = [
      { effect: 'allow', action: 'write', resource: 'secure-ledger' },
      { effect: 'deny', action: 'write', resource: 'forbidden-ledger' }
    ];
    const engine = new PolicyEngine(rules);

    const doc = await ledgerRepo.append(
      ledgerId, 
      { msg: 'allowed' }, 
      { action: 'write', resource: 'secure-ledger' },
      engine
    );
    assert.ok(doc);

    await assert.rejects(async () => {
      await ledgerRepo.append(
        ledgerId,
        { msg: 'denied' },
        { action: 'write', resource: 'forbidden-ledger' },
        engine
      );
    }, /Policy DSL denied/);
  });
});

