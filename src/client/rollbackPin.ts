import { type LedgerEvent } from '../ledger/chain.ts';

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

export class RollbackScanner {
  private storage: StorageLike;

  constructor(storage: StorageLike) {
    this.storage = storage;
  }

  async validate(ledgerId: string, chain: LedgerEvent[]): Promise<void> {
    const pin = this.getPin(ledgerId);
    if (!pin) return;

    if (chain.length === 0) {
      throw new Error('ROLLBACK_DETECTED');
    }

    const lastEvent = chain[chain.length - 1];
    if (lastEvent.seq < pin.seq) {
      throw new Error('ROLLBACK_DETECTED');
    }

    const pinnedEvent = chain.find(e => e.seq === pin.seq);
    if (!pinnedEvent) {
      throw new Error('ROLLBACK_DETECTED');
    }

    if (pinnedEvent.hash !== pin.headHash) {
      throw new Error('FORK_OR_EQUIVOCATION');
    }
  }

  getPin(ledgerId: string): RollbackPin | null {
    const item = this.storage.getItem(`rollback_pin_${ledgerId}`);
    return item ? JSON.parse(item) : null;
  }

  pin(ledgerId: string, seq: number, headHash: string) {
    this.storage.setItem(`rollback_pin_${ledgerId}`, JSON.stringify({
      ledgerId,
      seq,
      headHash,
      pinnedAt: Date.now()
    }));
  }

  simulateTruncateTail(chain: LedgerEvent[]): LedgerEvent[] {
    return chain.slice(0, Math.max(0, chain.length - 1));
  }

  simulateTamperPayload(chain: LedgerEvent[]): LedgerEvent[] {
    const copy = [...chain];
    if (copy.length > 0) {
      copy[copy.length - 1] = { ...copy[copy.length - 1], payload: 'TAMPERED' };
    }
    return copy;
  }

  simulateSwapHeadHash(chain: LedgerEvent[]): LedgerEvent[] {
    const copy = [...chain];
    if (copy.length > 0) {
      copy[copy.length - 1] = { ...copy[copy.length - 1], hash: 'FAKE_HASH' };
    }
    return copy;
  }
}

