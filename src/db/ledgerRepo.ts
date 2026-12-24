import { Ledger, type LedgerEvent } from '../ledger/chain.ts';
import type { Collection } from 'mongodb';
import { PolicyEngine } from '../policy/engine.ts';

export type LedgerDoc = {
  ledger_id: string;
  sequence_num: number;
  payload: unknown;
  prevHash: string;
  hash: string;
  signature: string;
  signerPublicKey?: string;
  metadata?: {
    ownerId?: string;
    action?: string;
    resource?: string;
  };
};

export class LedgerRepo {
  private collection: Collection<LedgerDoc>;
  private ledgerChain: Ledger;

  constructor(collection: Collection<LedgerDoc>) {
    this.collection = collection;
    this.ledgerChain = new Ledger();
  }

  async ensureIndexes(): Promise<void> {
    await this.collection.createIndex(
      { ledger_id: 1, sequence_num: 1 },
      { unique: true }
    );
  }

  async append(
    ledgerId: string,
    payload: unknown,
    metadata?: { ownerId?: string; action?: string; resource?: string },
    policyEngine?: PolicyEngine,
    clientKeyPair?: { publicKey: CryptoKey; privateKey: CryptoKey },
    clientPin?: { seq: number; headHash: string }
  ): Promise<LedgerDoc> {
    // Gate metadata reads/writes through Policy DSL engine if action & resource provided
    if (policyEngine && metadata?.action && metadata?.resource) {
      const allowed = policyEngine.evaluate(metadata.action, metadata.resource);
      if (!allowed) {
        throw new Error(`Policy DSL denied action '${metadata.action}' on resource '${metadata.resource}'`);
      }
    }

    const maxRetries = 25;
    for (let attempt = 0; attempt < maxRetries; attempt++) {
      if (attempt > 0) {
        // Random jitter backoff to disperse concurrent racing writers
        await new Promise(r => setTimeout(r, Math.floor(Math.random() * 40) + 10));
      }

      // Find latest event for this ledger
      const latest = await this.collection.findOne(
        { ledger_id: ledgerId },
        { sort: { sequence_num: -1 } }
      );

      const sequence_num = latest ? latest.sequence_num + 1 : 0;
      
      let prevHash = '0';
      if (latest) {
        const prevEventObj: LedgerEvent = {
          seq: latest.sequence_num,
          payload: latest.payload,
          prevHash: latest.prevHash,
          hash: latest.hash,
          signature: latest.signature
        };
        prevHash = await this.ledgerChain.calculateHash(prevEventObj);
      }

    // Client rollback pinning check
      if (clientPin) {
        const currentHeadHash = sequence_num === 0 ? '0' : (latest ? latest.hash : '0');
        if (clientPin.seq !== sequence_num - (sequence_num === 0 ? 0 : 1) || clientPin.headHash !== currentHeadHash) {
          throw new Error(`Client rollback pin mismatch: expected seq ${sequence_num - 1} with headHash '${currentHeadHash}', got seq ${clientPin.seq} with headHash '${clientPin.headHash}'`);
        }
      }


      let eventObj: LedgerEvent = { seq: sequence_num, payload, prevHash };
      const hash = await this.ledgerChain.calculateHash(eventObj);
      eventObj.hash = hash;

      let signature = '';
      if (clientKeyPair) {
        const sig = await globalThis.crypto.subtle.sign(
          { name: 'Ed25519' },
          clientKeyPair.privateKey,
          new TextEncoder().encode(hash)
        );
        signature = Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
        eventObj.signature = signature;
      }

      const doc: LedgerDoc = {
        ledger_id: ledgerId,
        sequence_num,
        payload,
        prevHash,
        hash,
        signature,
        metadata
      };

      try {
        await this.collection.insertOne(doc);
        return doc;
      } catch (err: unknown) {
        // E11000 duplicate key error on sequence_num race condition -> retry
        const mongoErr = err as { code?: number; message?: string };
        if (mongoErr && (mongoErr.code === 11000 || mongoErr.message?.includes('E11000'))) {
          if (attempt === maxRetries - 1) {
            throw new Error(`Failed to append to ledger '${ledgerId}' after ${maxRetries} concurrent retry attempts due to duplicate sequence_num.`);
          }
          continue;
        }
        throw err;
      }
    }

    throw new Error('Unexpected exit from append retry loop');
  }

  async getChain(ledgerId: string): Promise<LedgerDoc[]> {
    return await this.collection.find({ ledger_id: ledgerId }).sort({ sequence_num: 1 }).toArray();
  }

  async verifyChain(ledgerId: string, publicKey?: CryptoKey): Promise<boolean> {
    const chain = await this.getChain(ledgerId);
    for (let i = 0; i < chain.length; i++) {
      const curr = chain[i];
      if (curr.sequence_num !== i) return false;

      if (i === 0) {
        if (curr.prevHash !== '0') return false;
      } else {
        const prev = chain[i - 1];
        const prevEventObj: LedgerEvent = {
          seq: prev.sequence_num,
          payload: prev.payload,
          prevHash: prev.prevHash,
          hash: prev.hash,
          signature: prev.signature
        };
        const expectedPrevHash = await this.ledgerChain.calculateHash(prevEventObj);
        if (curr.prevHash !== expectedPrevHash) return false;
      }

      const currEventObj: LedgerEvent = {
        seq: curr.sequence_num,
        payload: curr.payload,
        prevHash: curr.prevHash,
        hash: curr.hash
      };
      const expectedHash = await this.ledgerChain.calculateHash(currEventObj);
      if (curr.hash !== expectedHash) return false;

      if (publicKey && curr.signature) {
        const validSig = await this.ledgerChain.verifyEvent({
          seq: curr.sequence_num,
          payload: curr.payload,
          prevHash: curr.prevHash,
          hash: curr.hash,
          signature: curr.signature
        }, publicKey);
        if (!validSig) return false;
      }
    }
    return true;
  }
}

