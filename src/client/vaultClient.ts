import { Vault, DEFAULT_KDF_CONFIG, type KdfConfig } from '../vault/vault.ts';
import { Ledger, type LedgerEvent } from '../ledger/chain.ts';
import { WireGlass } from './wireGlass.ts';
import { RollbackScanner, type RollbackPin, type StorageLike } from './rollbackPin.ts';

export type ClientState = 'locked' | 'deriving' | 'unlocked';

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export type KdfMetrics = {
  elapsedMs: number;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
};

export type KdfResult = {
  keyBytes: Uint8Array<ArrayBuffer>;
  metrics: KdfMetrics;
};

export type KdfDeriver = (
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  kdf: KdfConfig
) => Promise<KdfResult>;

export type VaultRecord = {
  docId: string;
  title: string;
  body: string;
  createdAt: string;
  updatedAt: string;
};

export type UnlockResult = {
  unlockedCount: number;
  failedCount: number;
  totalCount: number;
};

export type AppendResult = {
  ledgerId: string;
  sequenceNum: number;
  hash: string;
  signedOnSubmit: boolean;
};

type WireVaultEnvelope = {
  docId: string;
  ownerId: string;
  updatedAt: string;
  kdf: KdfConfig;
  salt: string;
  wrappedDek: string;
  kekIv: string;
  dataIv: string;
  ciphertext: string;
};

type BinaryVaultEnvelope = {
  salt: Uint8Array<ArrayBuffer>;
  wrappedDek: Uint8Array<ArrayBuffer>;
  kekIv: Uint8Array<ArrayBuffer>;
  dataIv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  kdf: KdfConfig;
};

type VaultClientOptions = {
  fetchFn?: FetchLike;
  kdfDeriver?: KdfDeriver;
  ownerId?: string;
};

const SAFE_ID_RE = /^[A-Za-z0-9_\-\.]+$/;
const PREVIEW_LIMIT = 1200;

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function validateSafeId(val: string, fieldName: string): string {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 256 || !SAFE_ID_RE.test(trimmed)) {
    throw new Error(`Invalid ${fieldName}: use only letters, numbers, '-', '_', or '.' (max 256 chars)`);
  }
  return trimmed;
}

function copyToArrayBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(length));
  globalThis.crypto.getRandomValues(out);
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return globalThis.btoa(binary);
}

function base64ToBytes(b64: string, fieldName: string, expectedBytes?: number): Uint8Array<ArrayBuffer> {
  const binary = globalThis.atob(b64);
  if (expectedBytes !== undefined && binary.length !== expectedBytes) {
    throw new Error(`Invalid ${fieldName} length: expected ${expectedBytes} bytes, got ${binary.length}`);
  }
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).byteLength;
}

function truncatePreview(text: string): string {
  if (text.length <= PREVIEW_LIMIT) return text;
  return `${text.slice(0, PREVIEW_LIMIT)}… [truncated]`;
}

function parseKdfConfig(val: unknown): KdfConfig {
  if (!isPlainObject(val)) {
    throw new Error('Envelope missing valid kdf config');
  }
  if (
    typeof val.memorySize !== 'number' ||
    typeof val.iterations !== 'number' ||
    typeof val.parallelism !== 'number' ||
    typeof val.hashLength !== 'number'
  ) {
    throw new Error('Envelope kdf fields must be numbers');
  }
  return {
    memorySize: val.memorySize,
    iterations: val.iterations,
    parallelism: val.parallelism,
    hashLength: val.hashLength,
  };
}

function parseWireEnvelope(val: unknown): WireVaultEnvelope {
  if (!isPlainObject(val)) {
    throw new Error('Invalid vault envelope object');
  }
  if (
    typeof val.docId !== 'string' ||
    typeof val.ownerId !== 'string' ||
    typeof val.salt !== 'string' ||
    typeof val.wrappedDek !== 'string' ||
    typeof val.kekIv !== 'string' ||
    typeof val.dataIv !== 'string' ||
    typeof val.ciphertext !== 'string'
  ) {
    throw new Error('Vault envelope missing required string fields');
  }

  return {
    docId: val.docId,
    ownerId: val.ownerId,
    updatedAt: typeof val.updatedAt === 'string' ? val.updatedAt : '',
    kdf: parseKdfConfig(val.kdf),
    salt: val.salt,
    wrappedDek: val.wrappedDek,
    kekIv: val.kekIv,
    dataIv: val.dataIv,
    ciphertext: val.ciphertext,
  };
}

export type ClientLedgerEvent = LedgerEvent & {
  signature?: string;
  signerPublicKey?: string;
  verificationStatus?: 'verified' | 'invalid' | 'unsigned';
};

function parseLedgerEvents(val: unknown): ClientLedgerEvent[] {
  if (!isPlainObject(val) || !Array.isArray(val.events)) {
    throw new Error('Invalid ledger response payload');
  }

  const out: ClientLedgerEvent[] = [];
  for (const item of val.events) {
    if (!isPlainObject(item)) {
      throw new Error('Invalid ledger event entry');
    }
    const seq = typeof item.sequence_num === 'number' ? item.sequence_num : item.seq;
    if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 0) {
      throw new Error('Ledger event missing valid sequence_num');
    }
    if (typeof item.prevHash !== 'string' || typeof item.hash !== 'string') {
      throw new Error('Ledger event missing hash chain fields');
    }
    const mapped: ClientLedgerEvent = {
      seq,
      payload: item.payload,
      prevHash: item.prevHash,
      hash: item.hash,
    };
    if (typeof item.signature === 'string') {
      mapped.signature = item.signature;
    }
    if (typeof item.signerPublicKey === 'string') {
      mapped.signerPublicKey = item.signerPublicKey;
    }
    out.push(mapped);
  }
  return out;
}


function extractErrorMessage(parsed: unknown, fallback: string): string {
  if (isPlainObject(parsed) && typeof parsed.error === 'string' && parsed.error.trim()) {
    return parsed.error;
  }
  return fallback;
}

function parseRecordContent(docId: string, updatedAt: string, plaintext: string): VaultRecord {
  try {
    const parsed: unknown = JSON.parse(plaintext);
    if (isPlainObject(parsed)) {
      const title = typeof parsed.title === 'string' && parsed.title.trim() ? parsed.title : docId;
      const body = typeof parsed.body === 'string' ? parsed.body : plaintext;
      const createdAt = typeof parsed.createdAt === 'string' ? parsed.createdAt : updatedAt;
      return { docId, title, body, createdAt, updatedAt };
    }
  } catch {
    // Non-JSON plaintext from an external tool/test is still displayed cleanly.
  }
  return { docId, title: docId, body: plaintext, createdAt: updatedAt, updatedAt };
}

function parseWorkerReply(data: unknown):
  | { id: string; ok: true; keyBytes: Uint8Array<ArrayBuffer>; metrics: KdfMetrics }
  | { id: string; ok: false; error: string }
  | null {
  if (!isPlainObject(data) || typeof data.id !== 'string' || typeof data.ok !== 'boolean') {
    return null;
  }

  if (data.ok) {
    if (
      !(data.keyBytes instanceof Uint8Array) ||
      typeof data.elapsedMs !== 'number' ||
      typeof data.memoryKiB !== 'number' ||
      typeof data.iterations !== 'number' ||
      typeof data.parallelism !== 'number'
    ) {
      return { id: data.id, ok: false, error: 'Malformed KDF worker response' };
    }
    return {
      id: data.id,
      ok: true,
      keyBytes: copyToArrayBuffer(data.keyBytes),
      metrics: {
        elapsedMs: data.elapsedMs,
        memoryKiB: data.memoryKiB,
        iterations: data.iterations,
        parallelism: data.parallelism,
      },
    };
  }

  const errMsg = typeof data.error === 'string' && data.error.trim() ? data.error : 'KDF worker failed';
  return { id: data.id, ok: false, error: errMsg };
}

export function createWorkerKdfDeriver(worker: Worker): KdfDeriver {
  type PendingRequest = {
    resolve: (result: KdfResult) => void;
    reject: (error: Error) => void;
  };

  const pending = new Map<string, PendingRequest>();

  worker.addEventListener('message', (event: MessageEvent<unknown>) => {
    const reply = parseWorkerReply(event.data);
    if (!reply) return;

    const entry = pending.get(reply.id);
    if (!entry) return;
    pending.delete(reply.id);

    if (reply.ok) {
      entry.resolve({ keyBytes: reply.keyBytes, metrics: reply.metrics });
    } else {
      entry.reject(new Error(reply.error));
    }
  });

  worker.addEventListener('error', () => {
    const workerError = new Error('Argon2id Web Worker encountered an error');
    for (const [id, entry] of pending.entries()) {
      pending.delete(id);
      entry.reject(workerError);
    }
  });

  return (password: string, salt: Uint8Array<ArrayBuffer>, kdf: KdfConfig): Promise<KdfResult> => {
    const id = globalThis.crypto.randomUUID();
    const saltCopy = copyToArrayBuffer(salt);

    return new Promise<KdfResult>((resolve, reject) => {
      pending.set(id, { resolve, reject });
      worker.postMessage({
        id,
        password,
        salt: saltCopy,
        kdf: {
          memorySize: kdf.memorySize,
          iterations: kdf.iterations,
          parallelism: kdf.parallelism,
          hashLength: kdf.hashLength,
        },
      });
    });
  };
}

export class VaultClient {
  public readonly wireGlass: WireGlass;
  public readonly rollbackScanner: RollbackScanner;

  private readonly fetchFn: FetchLike;
  private readonly kdfDeriver: KdfDeriver | null;
  private readonly ledger: Ledger;
  private fallbackVault: Vault | null = null;

  private state: ClientState = 'locked';
  private authenticatedOwnerId: string | null = null;
  private sessionPassword: string | null = null;
  private decryptedEntries: VaultRecord[] = [];
  private failedDecryptCount = 0;
  private lastKdfMetrics: KdfMetrics | null = null;
  private signingKeyPair: CryptoKeyPair | null = null;
  private sessionSubmittedHashes = new Set<string>();
  private totalRequestBytes = 0;

  constructor(storage: StorageLike, options: VaultClientOptions = {}) {
    this.wireGlass = new WireGlass();
    this.rollbackScanner = new RollbackScanner(storage);
    this.ledger = new Ledger();
    this.fetchFn = options.fetchFn ?? ((input: string, init?: RequestInit) => globalThis.fetch(input, init));
    this.kdfDeriver = options.kdfDeriver ?? null;
  }


  async verifyEventSignature(event: ClientLedgerEvent): Promise<'verified' | 'invalid' | 'unsigned'> {
    if (!event.signature || !event.signerPublicKey || !event.hash) return 'unsigned';
    try {
      const rawPub = base64ToBytes(event.signerPublicKey, 'signerPublicKey');
      if (rawPub.length !== 32) return 'invalid';

      let sig: Uint8Array<ArrayBuffer>;
      if (/^[0-9a-f]{128}$/i.test(event.signature)) {
        sig = new Uint8Array(new ArrayBuffer(64));
        for (let i = 0; i < 64; i++) {
          sig[i] = parseInt(event.signature.slice(i * 2, i * 2 + 2), 16);
        }
      } else {
        sig = base64ToBytes(event.signature, 'signature');
        if (sig.length !== 64) return 'invalid';
      }

      const pubKey = await globalThis.crypto.subtle.importKey(
        'raw',
        rawPub,
        { name: 'Ed25519' },
        false,
        ['verify']
      );
      const valid = await globalThis.crypto.subtle.verify(
        { name: 'Ed25519' },
        pubKey,
        sig,
        new TextEncoder().encode(event.hash)
      );
      return valid ? 'verified' : 'invalid';
    } catch {
      return 'invalid';
    }
  }

  getAuthenticatedOwnerId(): string | null {
    return this.authenticatedOwnerId;
  }

  async checkSession(): Promise<string | null> {
    const res = await this.tracedRequest('GET', '/api/auth/session');
    if (res.ok && isPlainObject(res.json) && typeof res.json.ownerId === 'string') {
      this.authenticatedOwnerId = res.json.ownerId;
      return res.json.ownerId;
    }
    this.authenticatedOwnerId = null;
    return null;
  }

  async register(ownerId: string, authPassword: string): Promise<string> {
    const id = validateSafeId(ownerId, 'ownerId');
    if (authPassword.length < 12) throw new Error('Password must be at least 12 chars');
    this.wireGlass.registerAuthSecret(authPassword);

    const res = await this.tracedRequest('POST', '/api/auth/register', { ownerId: id, authPassword });
    if (!res.ok) throw new Error(extractErrorMessage(res.json, 'Registration failed'));
    
    this.authenticatedOwnerId = id;
    return id;
  }

  async login(ownerId: string, authPassword: string): Promise<string> {
    const id = validateSafeId(ownerId, 'ownerId');
    this.wireGlass.registerAuthSecret(authPassword);

    const res = await this.tracedRequest('POST', '/api/auth/login', { ownerId: id, authPassword });
    if (!res.ok) throw new Error(extractErrorMessage(res.json, 'Login failed'));
    
    this.authenticatedOwnerId = id;
    return id;
  }

  async logout(): Promise<void> {
    try {
      await this.tracedRequest('POST', '/api/auth/logout');
    } finally {
      this.authenticatedOwnerId = null;
      this.lock();
    }
  }


  private getFallbackVault(): Vault {
    if (!this.fallbackVault) {
      this.fallbackVault = new Vault();
    }
    return this.fallbackVault;
  }

  getState(): ClientState {
    return this.state;
  }

  private async tracedRequest(
    method: 'GET' | 'POST',
    path: string,
    body?: Record<string, unknown>
  ): Promise<{ status: number; ok: boolean; json: unknown }> {
    const requestText = body !== undefined ? JSON.stringify(body) : '';
    const requestBytes = requestText ? utf8ByteLength(requestText) : 0;
    const inspection =
      body !== undefined
        ? this.wireGlass.inspectRequest(method, path, body)
        : { leakedCount: 0, forbiddenKeys: [] };

    const headers: Record<string, string> = {};
    const init: RequestInit = { method, headers, credentials: 'same-origin' };

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = requestText;
    }

    let response: Response;
    try {
      response = await this.fetchFn(path, init);
    } catch (err: unknown) {
      this.totalRequestBytes += requestBytes;
      this.wireGlass.record({
        id: globalThis.crypto.randomUUID(),
        timestamp: Date.now(),
        method,
        path,
        status: 0,
        requestBytes,
        responseBytes: 0,
        requestPreview: requestText ? truncatePreview(requestText) : '(empty body)',
        responsePreview: err instanceof Error ? err.message : 'Network error',
        leakedSecretsCount: inspection.leakedCount,
        forbiddenKeysFound: inspection.forbiddenKeys,
      });
      throw err;
    }

    const responseText = await response.text();
    const responseBytes = responseText ? utf8ByteLength(responseText) : 0;
    this.totalRequestBytes += requestBytes;

    this.wireGlass.record({
      id: globalThis.crypto.randomUUID(),
      timestamp: Date.now(),
      method,
      path,
      status: response.status,
      requestBytes,
      responseBytes,
      requestPreview: requestText ? truncatePreview(requestText) : '(empty body)',
      responsePreview: responseText ? truncatePreview(responseText) : '(empty response)',
      leakedSecretsCount: inspection.leakedCount,
      forbiddenKeysFound: inspection.forbiddenKeys,
    });

    let parsed: unknown = null;
    if (responseText.trim()) {
      try {
        parsed = JSON.parse(responseText);
      } catch {
        parsed = { raw: truncatePreview(responseText) };
      }
    }

    return { status: response.status, ok: response.ok, json: parsed };
  }
  getLastKdfMetrics(): KdfMetrics | null {
    return this.lastKdfMetrics ? { ...this.lastKdfMetrics } : null;
  }

  getRecords(): VaultRecord[] {
    return this.decryptedEntries.map((entry) => ({ ...entry }));
  }

  getFailedDecryptCount(): number {
    return this.failedDecryptCount;
  }

  getTotalRequestBytes(): number {
    return this.totalRequestBytes;
  }

  wasSignedInSession(hash: string | undefined): boolean {
    return typeof hash === 'string' && this.sessionSubmittedHashes.has(hash);
  }

  lock(): void {
    this.state = 'locked';
    this.sessionPassword = null;
    this.decryptedEntries = [];
    this.failedDecryptCount = 0;
    this.lastKdfMetrics = null;
    this.signingKeyPair = null;
    this.sessionSubmittedHashes.clear();
    this.totalRequestBytes = 0;
    this.wireGlass.clear();
  }

  search(query: string): VaultRecord[] {
    if (this.state !== 'unlocked') {
      return [];
    }
    const q = query.trim().toLowerCase();
    if (!q) {
      return this.getRecords();
    }
    return this.decryptedEntries
      .filter((entry) => {
        return (
          entry.docId.toLowerCase().includes(q) ||
          entry.title.toLowerCase().includes(q) ||
          entry.body.toLowerCase().includes(q)
        );
      })
      .map((entry) => ({ ...entry }));
  }



  private async encryptEnvelope(plaintext: string, password: string): Promise<BinaryVaultEnvelope> {
    if (!this.kdfDeriver) {
      return this.getFallbackVault().encrypt(plaintext, password);
    }

    const kdf: KdfConfig = { ...DEFAULT_KDF_CONFIG };
    const salt = randomBytes(16);
    const derived = await this.kdfDeriver(password, salt, kdf);
    this.lastKdfMetrics = derived.metrics;

    const dek = randomBytes(32);
    let kek: CryptoKey;
    try {
      kek = await globalThis.crypto.subtle.importKey('raw', derived.keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
    } finally {
      derived.keyBytes.fill(0);
    }

    const kekIv = randomBytes(12);
    const wrappedDek = copyToArrayBuffer(
      new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv: kekIv }, kek, dek))
    );

    let dekKey: CryptoKey;
    try {
      dekKey = await globalThis.crypto.subtle.importKey('raw', dek, { name: 'AES-GCM' }, false, ['encrypt']);
    } finally {
      dek.fill(0);
    }

    const dataIv = randomBytes(12);
    const ciphertext = copyToArrayBuffer(
      new Uint8Array(
        await globalThis.crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: dataIv },
          dekKey,
          new TextEncoder().encode(plaintext)
        )
      )
    );

    return { salt, wrappedDek, kekIv, dataIv, ciphertext, kdf };
  }

  private async decryptEnvelope(envelope: BinaryVaultEnvelope, password: string): Promise<string> {
    if (!this.kdfDeriver) {
      return this.getFallbackVault().decrypt(envelope, password);
    }

    const derived = await this.kdfDeriver(password, envelope.salt, envelope.kdf);
    this.lastKdfMetrics = derived.metrics;

    let kek: CryptoKey;
    try {
      kek = await globalThis.crypto.subtle.importKey('raw', derived.keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    } finally {
      derived.keyBytes.fill(0);
    }

    const dek = copyToArrayBuffer(
      new Uint8Array(
        await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: envelope.kekIv }, kek, envelope.wrappedDek)
      )
    );

    let decrypted: ArrayBuffer;
    try {
      const dekKey = await globalThis.crypto.subtle.importKey('raw', dek, { name: 'AES-GCM' }, false, ['decrypt']);
      decrypted = await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: envelope.dataIv },
        dekKey,
        envelope.ciphertext
      );
    } finally {
      dek.fill(0);
    }

    return new TextDecoder().decode(decrypted);
  }

  async unlock(password: string): Promise<UnlockResult> {
    if (!password) {
      throw new Error('Passphrase is required');
    }

    this.state = 'deriving';
    this.wireGlass.registerSecret(password);

    try {
      const res = await this.tracedRequest('GET', '/api/vault');
      if (!res.ok) {
        throw new Error(extractErrorMessage(res.json, `Failed to list vault envelopes (${res.status})`));
      }
      if (!isPlainObject(res.json) || !Array.isArray(res.json.items)) {
        throw new Error('Unexpected vault list response from server');
      }

      const envelopes = res.json.items.map(parseWireEnvelope);

      if (envelopes.length === 0) {
        if (this.kdfDeriver) {
          const probe = await this.kdfDeriver(password, randomBytes(16), { ...DEFAULT_KDF_CONFIG });
          probe.keyBytes.fill(0);
          this.lastKdfMetrics = probe.metrics;
        }
        this.sessionPassword = password;
        this.decryptedEntries = [];
        this.failedDecryptCount = 0;
        this.state = 'unlocked';
        return { unlockedCount: 0, failedCount: 0, totalCount: 0 };
      }

      const loaded: VaultRecord[] = [];
      let failedCount = 0;

      for (const env of envelopes) {
        try {
          const binary: BinaryVaultEnvelope = {
            salt: base64ToBytes(env.salt, 'salt'),
            wrappedDek: base64ToBytes(env.wrappedDek, 'wrappedDek'),
            kekIv: base64ToBytes(env.kekIv, 'kekIv', 12),
            dataIv: base64ToBytes(env.dataIv, 'dataIv', 12),
            ciphertext: base64ToBytes(env.ciphertext, 'ciphertext'),
            kdf: env.kdf,
          };
          const plaintext = await this.decryptEnvelope(binary, password);
          const record = parseRecordContent(env.docId, env.updatedAt, plaintext);
          this.wireGlass.registerSecret(record.title);
          this.wireGlass.registerSecret(record.body);
          loaded.push(record);
        } catch {
          failedCount++;
        }
      }

      if (loaded.length === 0 && failedCount > 0) {
        this.sessionPassword = null;
        this.decryptedEntries = [];
        this.failedDecryptCount = failedCount;
        this.state = 'locked';
        throw new Error('Decryption failed — check passphrase (zero passphrase bytes were sent)');
      }

      this.sessionPassword = password;
      this.decryptedEntries = loaded;
      this.failedDecryptCount = failedCount;
      this.state = 'unlocked';
      return { unlockedCount: loaded.length, failedCount, totalCount: envelopes.length };
    } catch (err: unknown) {
      this.state = 'locked';
      this.sessionPassword = null;
      this.decryptedEntries = [];
      throw err;
    }
  }

  async saveRecord(input: { docId?: string; title: string; body: string }): Promise<VaultRecord> {
    if (this.state !== 'unlocked' || this.sessionPassword === null) {
      throw new Error('Unlock the vault before encrypting and storing records');
    }

    const title = input.title.trim();
    const body = input.body.trim();
    if (!title || !body) {
      throw new Error('Both title and secret body are required');
    }

    const rawDocId = input.docId?.trim();
    const docId = rawDocId
      ? validateSafeId(rawDocId, 'docId')
      : `note-${Date.now()}-${bytesToBase64(randomBytes(3)).replace(/[^A-Za-z0-9]/g, '')}`;

    this.wireGlass.registerSecret(title);
    this.wireGlass.registerSecret(body);

    const createdAt = new Date().toISOString();
    const plaintext = JSON.stringify({ title, body, createdAt });
    const encrypted = await this.encryptEnvelope(plaintext, this.sessionPassword);

    const wirePayload: Record<string, unknown> = {
      docId,
      kdf: encrypted.kdf,
      salt: bytesToBase64(encrypted.salt),
      wrappedDek: bytesToBase64(encrypted.wrappedDek),
      kekIv: bytesToBase64(encrypted.kekIv),
      dataIv: bytesToBase64(encrypted.dataIv),
      ciphertext: bytesToBase64(encrypted.ciphertext),
    };

    const res = await this.tracedRequest('POST', '/api/vault', wirePayload);
    if (!res.ok) {
      throw new Error(extractErrorMessage(res.json, `Failed to store encrypted envelope (${res.status})`));
    }

    const record: VaultRecord = { docId, title, body, createdAt, updatedAt: createdAt };
    this.decryptedEntries = [record, ...this.decryptedEntries.filter((e) => e.docId !== docId)];
    return record;
  }

  async loadAndVerifyLedger(ledgerId: string): Promise<{ events: ClientLedgerEvent[]; pin: RollbackPin | null }> {
    const safeId = validateSafeId(ledgerId, 'ledgerId');
    const res = await this.tracedRequest('GET', `/api/ledger/${encodeURIComponent(safeId)}/events`);
    if (!res.ok) {
      throw new Error(extractErrorMessage(res.json, `Failed to fetch ledger (${res.status})`));
    }

    const events = parseLedgerEvents(res.json);
    for (const event of events) {
      event.verificationStatus = await this.verifyEventSignature(event);
    }
    const pin = await this.rollbackScanner.verifyAndPin(safeId, events);
    return { events, pin };
  }

  private async trySignHash(hash: string): Promise<{ signature: string; signerPublicKey: string } | null> {
    try {
      if (!this.signingKeyPair) {
        this.signingKeyPair = await globalThis.crypto.subtle.generateKey(
          { name: 'Ed25519' },
          false,
          ['sign', 'verify']
        );
      }
      const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', this.signingKeyPair.publicKey));
      const sigBuf = await globalThis.crypto.subtle.sign(
        { name: 'Ed25519' },
        this.signingKeyPair.privateKey,
        new TextEncoder().encode(hash)
      );
      return {
        signature: bytesToBase64(new Uint8Array(sigBuf)),
        signerPublicKey: bytesToBase64(rawPub),
      };
    } catch {
      return null;
    }
  }

  async appendLedgerEvent(
    ledgerId: string,
    payload: unknown,
    verifiedChain: LedgerEvent[]
  ): Promise<AppendResult> {
    const safeId = validateSafeId(ledgerId, 'ledgerId');
    const latest = verifiedChain.length > 0 ? verifiedChain[verifiedChain.length - 1] : null;
    const seq = latest ? latest.seq + 1 : 0;
    const prevHash = latest && typeof latest.hash === 'string' ? latest.hash : '0';
    const hash = await this.ledger.calculateHash({ seq, payload, prevHash });

    const body: Record<string, unknown> = { payload };
    const sigBundle = await this.trySignHash(hash);
    if (sigBundle) {
      body.signature = sigBundle.signature;
      body.signerPublicKey = sigBundle.signerPublicKey;
    }
    if (latest && typeof latest.hash === 'string') {
      body.clientPin = { seq: latest.seq, headHash: latest.hash };
    }

    const res = await this.tracedRequest('POST', `/api/ledger/${encodeURIComponent(safeId)}/events`, body);
    if (!res.ok) {
      throw new Error(extractErrorMessage(res.json, `Failed to append event (${res.status})`));
    }

    const responseHash =
      isPlainObject(res.json) && typeof res.json.hash === 'string' ? res.json.hash : hash;
    const responseSeq =
      isPlainObject(res.json) && typeof res.json.sequence_num === 'number' ? res.json.sequence_num : seq;

    if (sigBundle) {
      this.sessionSubmittedHashes.add(responseHash);
    }

    return {
      ledgerId: safeId,
      sequenceNum: responseSeq,
      hash: responseHash,
      signedOnSubmit: sigBundle !== null,
    };
  }
}