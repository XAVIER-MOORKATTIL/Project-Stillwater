import { Vault } from '../vault/vault.ts';
import { WireGlass } from './wireGlass.ts';
import { RollbackScanner, type StorageLike } from './rollbackPin.ts';

export type ClientState = 'locked' | 'deriving' | 'unlocked';

export class VaultClient {
  private vault: Vault;
  private state: ClientState = 'locked';
  private decryptedEntries: Record<string, unknown>[] = [];
  public wireGlass: WireGlass;
  private rollbackScanner: RollbackScanner;
  private fetchFn: typeof fetch;

  constructor(storage: StorageLike, fetchFn: typeof fetch = globalThis.fetch) {
    this.vault = new Vault();
    this.wireGlass = new WireGlass();
    this.rollbackScanner = new RollbackScanner(storage);
    this.fetchFn = fetchFn;
  }

  getState() { return this.state; }

  async lock() {
    this.state = 'locked';
    this.decryptedEntries = [];
    this.wireGlass.clear();
  }

  async search(query: string): Promise<Record<string, unknown>[]> {
    if (this.state !== 'unlocked') throw new Error('Vault locked');
    const q = query.toLowerCase();
    return this.decryptedEntries.filter(e => 
      JSON.stringify(e).toLowerCase().includes(q)
    );
  }

  async fetchVault(docId: string, password: string) {
    this.state = 'deriving';
    try {
      const response = await this.fetchFn(`/api/vault/${docId}`);
      
      // WireGlass record
      const snapshot = {
        id: docId,
        timestamp: Date.now(),
        method: 'GET',
        path: `/api/vault/${docId}`,
        status: response.status,
        requestBytes: 0,
        responseBytes: 0,
        requestPreview: '',
        responsePreview: '',
        leakedSecretsCount: 0,
        forbiddenKeysFound: []
      };
      this.wireGlass.record(snapshot);

      if (!response.ok) throw new Error('Failed to fetch vault');
      const blob = await response.json();
      
      // Decrypt
      const decrypted = await this.vault.decrypt(blob, password);
      this.decryptedEntries = JSON.parse(decrypted);
      this.state = 'unlocked';
    } catch (err) {
      this.state = 'locked';
      throw err;
    }
  }

  async appendLedgerEvent(ledgerId: string, payload: unknown, pin?: { seq: number; headHash: string }) {
    const body = { payload, clientPin: pin };
    const { leakedCount, forbiddenKeys } = this.wireGlass.inspectRequest('POST', `/api/ledger/${ledgerId}/events`, body);
    
    const response = await this.fetchFn(`/api/ledger/${ledgerId}/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });

    this.wireGlass.record({
      id: `${ledgerId}_${Date.now()}`,
      timestamp: Date.now(),
      method: 'POST',
      path: `/api/ledger/${ledgerId}/events`,
      status: response.status,
      requestBytes: JSON.stringify(body).length,
      responseBytes: 0,
      requestPreview: `Leaks: ${leakedCount}, ForbiddenKeys: ${forbiddenKeys.join(',')}`,
      responsePreview: '',
      leakedSecretsCount: leakedCount,
      forbiddenKeysFound: forbiddenKeys
    });
    
    if (!response.ok) {
      const err = await response.json() as { error?: string };
      throw new Error(err.error || 'Failed to append');
    }
    
    return response.json();
  }
}
