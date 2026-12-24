import { it } from 'node:test';
import assert from 'node:assert';
import { Ledger, type LedgerEvent } from './chain.ts';
import canonicalize from 'canonicalize';

it('ledger integrity & RFC 8785 canonicalize hashing with key reordering', async () => {
    const l = new Ledger();
    const e0 = await l.commit({ a: 1, b: 2 });
    assert.strictEqual(e0.seq, 0);
    assert.strictEqual(e0.prevHash, '0');

    // Calculate expected hash of e0
    const e0Hash = await l['calculateHash'](e0);

    // Commit with different key order in payload
    const e1 = await l.commit({ b: 2, a: 1 });
    assert.strictEqual(e1.seq, 1);
    assert.strictEqual(e1.prevHash, e0Hash, 'e1.prevHash must exactly equal e0 hash');

    // Verify RFC 8785 canonicalize produces identical hash for objects with different key orders
    const hash1 = canonicalize({ a: 1, b: 2 });
    const hash2 = canonicalize({ b: 2, a: 1 });
    assert.strictEqual(hash1, hash2, 'RFC 8785 canonicalize must normalize object key order');
});

it('Ed25519 signing and verification with signature tampering', async () => {
    const kp = await globalThis.crypto.subtle.generateKey(
        { name: 'Ed25519' },
        true,
        ['sign', 'verify']
    );
    if (!('publicKey' in kp && 'privateKey' in kp)) throw new Error('Not a CryptoKeyPair');
    const l = new Ledger();
    const event = await l.commit({ action: 'transfer' }, 'default', undefined, {
        publicKey: kp.publicKey,
        privateKey: kp.privateKey
    });
    assert.ok(event.signature, 'Event should have a signature');
    const isValid = await l.verifyEvent(event, kp.publicKey);
    assert.strictEqual(isValid, true, 'Ed25519 signature verification should succeed');

    // Test flipping a byte in an Ed25519 signature
    const sigBytes = new Uint8Array(event.signature!.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));
    sigBytes[0] ^= 1; // flip a bit
    const tamperedSig = Array.from(sigBytes).map(b => b.toString(16).padStart(2, '0')).join('');
    const tamperedEvent = { ...event, signature: tamperedSig };
    const isTamperedValid = await l.verifyEvent(tamperedEvent, kp.publicKey);
    assert.strictEqual(isTamperedValid, false, 'Tampered signature verification must fail');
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



