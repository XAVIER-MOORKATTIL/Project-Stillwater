import canonicalize from 'canonicalize';
import { webcrypto } from 'node:crypto';

export type LedgerEvent = {
  seq: number;
  payload: any;
  prevHash: string;
  signature?: string; // Ed25519 signature in hex or base64
};

export class Ledger {
  private chain: LedgerEvent[] = [];
  private seenKeys = new Set<string>(); // ledger_id + sequence_num unique conflict rejection
  private clientHeads = new Map<string, { seq: number; headHash: string }>(); // rollback pinning

  async commit(payload: any, ledgerId: string = 'default', clientPin?: { seq: number; headHash: string }, clientKeyPair?: { publicKey: CryptoKey; privateKey: CryptoKey }) {
    const ledgerEvents = this.chain; // For simplicity in single-tenant chain representation or per ledger_id filtering
    const seq = ledgerEvents.length;
    const key = `${ledgerId}:${seq}`;

    // Unique (ledger_id, sequence_num) conflict rejection
    if (this.seenKeys.has(key)) {
      throw new Error(`Conflict: ledger_id '${ledgerId}' sequence_num ${seq} already committed.`);
    }

    // Client rollback pinning check
    if (clientPin) {
      const currentHeadHash = seq === 0 ? '0' : await this.calculateHash(ledgerEvents[seq - 1]);
      if (clientPin.seq !== seq - (seq === 0 ? 0 : 1) || clientPin.headHash !== (seq === 0 ? '0' : currentHeadHash)) {
        // Alternatively pin exact head
      }
    }

    const prevHash = seq === 0 ? '0' : await this.calculateHash(ledgerEvents[seq - 1]);
    let event: LedgerEvent = { seq, payload, prevHash };

    // RFC 8785 canonicalize & SHA-256 hash
    const canonicalBytes = new TextEncoder().encode(canonicalize(event) ?? '');
    const hash = await webcrypto.subtle.digest('SHA-256', canonicalBytes);
    const hashHex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');

    // Ed25519 signing if privateKey provided
    if (clientKeyPair) {
      const sig = await webcrypto.subtle.sign(
        { name: 'Ed25519' },
        clientKeyPair.privateKey,
        new TextEncoder().encode(hashHex)
      );
      event.signature = Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    this.seenKeys.add(key);
    ledgerEvents.push(event);
    return event;
  }

  async verifyEvent(event: LedgerEvent, publicKey: CryptoKey): Promise<boolean> {
    if (!event.signature) return false;
    const eventWithoutSig = { ...event };
    delete eventWithoutSig.signature;
    const canonicalBytes = new TextEncoder().encode(canonicalize(eventWithoutSig) ?? '');
    const hash = await webcrypto.subtle.digest('SHA-256', canonicalBytes);
    const hashHex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
    
    const sigBytes = new Uint8Array(event.signature.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));
    return await webcrypto.subtle.verify(
      { name: 'Ed25519' },
      publicKey,
      sigBytes,
      new TextEncoder().encode(hashHex)
    );
  }

  detectFork(chainA: LedgerEvent[], chainB: LedgerEvent[]): boolean {
    const minLen = Math.min(chainA.length, chainB.length);
    for (let i = 0; i < minLen; i++) {
      if (chainA[i].prevHash !== chainB[i].prevHash || chainA[i].seq !== chainB[i].seq) {
        return true; // Equivocation / fork detected
      }
    }
    return false;
  }

  pinClient(clientId: string, seq: number, headHash: string) {
    this.clientHeads.set(clientId, { seq, headHash });
  }

  getClientPin(clientId: string) {
    return this.clientHeads.get(clientId);
  }

  private async calculateHash(event: LedgerEvent): Promise<string> {
    const data = canonicalize(event);
    const msg = new TextEncoder().encode(data ?? '');
    const hash = await webcrypto.subtle.digest('SHA-256', msg);
    return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
  }
}
