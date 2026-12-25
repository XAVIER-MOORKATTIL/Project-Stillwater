import { type LedgerEvent, Ledger } from '../ledger/chain.ts';

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export type RollbackPin = {
  ledgerId: string;
  seq: number;
  headHash: string;
  pinnedAt: number;
};

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

export class RollbackScanner {
  private storage: StorageLike;
  private ledger: Ledger;

  constructor(storage: StorageLike) {
    this.storage = storage;
    this.ledger = new Ledger();
  }

  private keyFor(ledgerId: string): string {
    return `rollback_pin_${ledgerId}`;
  }

  async validate(ledgerId: string, chain: LedgerEvent[]): Promise<void> {
    const pin = this.getPin(ledgerId);

    if (chain.length === 0) {
      if (pin) {
        throw new Error('ROLLBACK_DETECTED');
      }
      return;
    }

    if (pin) {
      const lastEvent = chain[chain.length - 1];
      if (lastEvent.seq < pin.seq) {
        throw new Error('ROLLBACK_DETECTED');
      }
    }

    let expectedPrevHash = '0';
    for (let i = 0; i < chain.length; i++) {
      const event = chain[i];

      if (event.prevHash !== expectedPrevHash) {
        throw new Error('FORK_OR_EQUIVOCATION');
      }

      const computedHash = await this.ledger.calculateHash(event);
      if (typeof event.hash !== 'string' || computedHash !== event.hash) {
        throw new Error('FORK_OR_EQUIVOCATION');
      }

      expectedPrevHash = computedHash;
    }

    if (pin) {
      const pinnedEvent = chain.find((e) => e.seq === pin.seq);
      if (!pinnedEvent) {
        throw new Error('ROLLBACK_DETECTED');
      }
      if (pinnedEvent.hash !== pin.headHash) {
        throw new Error('FORK_OR_EQUIVOCATION');
      }
    }
  }

  async verifyAndPin(ledgerId: string, chain: LedgerEvent[]): Promise<RollbackPin | null> {
    await this.validate(ledgerId, chain);
    if (chain.length === 0) {
      return this.getPin(ledgerId);
    }

    const head = chain[chain.length - 1];
    if (typeof head.hash !== 'string' || !head.hash) {
      throw new Error('FORK_OR_EQUIVOCATION');
    }

    const existing = this.getPin(ledgerId);
    if (!existing || head.seq > existing.seq) {
      this.pin(ledgerId, head.seq, head.hash);
    }

    return this.getPin(ledgerId);
  }

  getPin(ledgerId: string): RollbackPin | null {
    const raw = this.storage.getItem(this.keyFor(ledgerId));
    if (!raw) return null;

    try {
      const parsed: unknown = JSON.parse(raw);
      if (!isPlainObject(parsed)) return null;
      if (parsed.ledgerId !== ledgerId) return null;
      if (typeof parsed.seq !== 'number' || !Number.isInteger(parsed.seq) || parsed.seq < 0) return null;
      if (typeof parsed.headHash !== 'string' || !parsed.headHash) return null;
      if (typeof parsed.pinnedAt !== 'number' || !Number.isFinite(parsed.pinnedAt)) return null;

      return {
        ledgerId: parsed.ledgerId,
        seq: parsed.seq,
        headHash: parsed.headHash,
        pinnedAt: parsed.pinnedAt,
      };
    } catch {
      return null;
    }
  }

  pin(ledgerId: string, seq: number, headHash: string): void {
    const entry: RollbackPin = {
      ledgerId,
      seq,
      headHash,
      pinnedAt: Date.now(),
    };
    this.storage.setItem(this.keyFor(ledgerId), JSON.stringify(entry));
  }

  clearPin(ledgerId: string): void {
    this.storage.removeItem(this.keyFor(ledgerId));
  }

  simulateTruncateTail(chain: LedgerEvent[]): LedgerEvent[] {
    return chain.slice(0, Math.max(0, chain.length - 1));
  }

  simulateTamperPayload(chain: LedgerEvent[]): LedgerEvent[] {
    const copy = [...chain];
    if (copy.length > 0) {
      const tail = copy[copy.length - 1];
      const nextPayload = tail.payload === 'TAMPERED' ? 'TAMPERED_PAYLOAD' : 'TAMPERED';
      copy[copy.length - 1] = { ...tail, payload: nextPayload };
    }
    return copy;
  }

  simulateSwapHeadHash(chain: LedgerEvent[]): LedgerEvent[] {
    const copy = [...chain];
    if (copy.length > 0) {
      const tail = copy[copy.length - 1];
      const fakeHash = tail.hash === 'f'.repeat(64) ? '0'.repeat(64) : 'f'.repeat(64);
      copy[copy.length - 1] = { ...tail, hash: fakeHash };
    }
    return copy;
  }
}