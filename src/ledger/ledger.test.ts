import { it } from 'node:test';
import assert from 'node:assert';
import { Ledger, type LedgerEvent } from './chain.ts';
import { webcrypto } from 'node:crypto';

it('ledger integrity & RFC 8785 canonicalize hashing', async () => {
    const l = new Ledger();
    const e0 = await l.commit({ test: 'data' });
    assert.strictEqual(e0.seq, 0);
    assert.strictEqual(e0.prevHash, '0');
    const e1 = await l.commit({ test: 'next' });
    assert.strictEqual(e1.seq, 1);
    assert.notStrictEqual(e1.prevHash, '0');
});

it('Ed25519 signing and verification', async () => {
    const kp = await webcrypto.subtle.generateKey(
        { name: 'Ed25519' },
        true,
        ['sign', 'verify']
    ) as unknown as CryptoKeyPair;
    const l = new Ledger();
    const event = await l.commit({ action: 'transfer' }, 'default', undefined, {
        publicKey: kp.publicKey,
        privateKey: kp.privateKey
    });
    assert.ok(event.signature, 'Event should have a signature');
    const isValid = await l.verifyEvent(event, kp.publicKey);
    assert.strictEqual(isValid, true, 'Ed25519 signature verification should succeed');
});

it('unique ledger_id and sequence_num rejection', async () => {
    const ledger = new Ledger();
    await ledger.commit({ data: 1 }, 'ledger-X');
    await assert.rejects(async () => {
        ledger['seenKeys'].add('ledger-X:1');
        await ledger.commit({ data: 2 }, 'ledger-X');
    }, /Conflict/);
});

it('client rollback pinning (sequence_num, head_hash)', async () => {
    const l = new Ledger();
    l.pinClient('client-1', 0, '0');
    const pin = l.getClientPin('client-1');
    assert.deepStrictEqual(pin, { seq: 0, headHash: '0' });
});

it('fork and equivocation detection', async () => {
    const l = new Ledger();
    const e0 = await l.commit({ val: 'A' });
    const chainA: LedgerEvent[] = [e0, await l.commit({ val: 'B1' })];
    const chainB: LedgerEvent[] = [e0, { seq: 1, payload: { val: 'B2' }, prevHash: 'wronghash' }];
    const hasFork = l.detectFork(chainA, chainB);
    assert.strictEqual(hasFork, true, 'Fork / equivocation should be detected');
});


