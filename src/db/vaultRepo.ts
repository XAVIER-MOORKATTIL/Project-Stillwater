import { Buffer } from 'node:buffer';
import { Binary, type Collection } from 'mongodb';
import type { KdfConfig } from '../vault/vault.ts';

export type EncryptedEnvelopeDoc = {
  docId: string;
  ownerId: string;
  updatedAt: Date;
  kdf: KdfConfig;
  salt: Binary;
  wrappedDek: Binary;
  kekIv: Binary;
  dataIv: Binary;
  ciphertext: Binary;
};

export type VaultBlobResult = {
  salt: Uint8Array<ArrayBuffer>;
  wrappedDek: Uint8Array<ArrayBuffer>;
  kekIv: Uint8Array<ArrayBuffer>;
  dataIv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  kdf: KdfConfig;
  docId: string;
  ownerId: string;
  updatedAt: Date;
};

export class VaultOwnershipError extends Error {
  constructor(message: string = 'Vault envelope belongs to another owner') {
    super(message);
    this.name = 'VaultOwnershipError';
    Object.setPrototypeOf(this, VaultOwnershipError.prototype);
  }
}

function isDuplicateKeyError(err: unknown): boolean {
  return typeof err === 'object' && err !== null && 'code' in err && err.code === 11000;
}

export class VaultRepo {
  private collection: Collection<EncryptedEnvelopeDoc>;

  constructor(collection: Collection<EncryptedEnvelopeDoc>) {
    this.collection = collection;
  }

  async ensureIndexes(): Promise<void> {
    await this.collection.createIndex({ docId: 1 }, { unique: true });
  }

  private toBinary(u8: Uint8Array): Binary {
    return new Binary(Buffer.from(u8));
  }

  private fromBinary(bin: Binary): Uint8Array<ArrayBuffer> {
    const raw = bin.buffer;
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    const end = bin.position !== undefined ? Math.min(bin.position, buf.length) : buf.length;
    const sliced = buf.subarray(0, end);
    const out = new Uint8Array(new ArrayBuffer(sliced.length));
    out.set(sliced);
    return out;
  }

  async saveVaultBlob(
    docId: string,
    ownerId: string,
    blob: {
      salt: Uint8Array;
      wrappedDek: Uint8Array;
      kekIv: Uint8Array;
      dataIv: Uint8Array;
      ciphertext: Uint8Array;
      kdf: KdfConfig;
    }
  ): Promise<void> {
    const existing = await this.collection.findOne({ docId }, { projection: { ownerId: 1 } });
    if (existing && existing.ownerId !== ownerId) {
      throw new VaultOwnershipError();
    }

    const doc: EncryptedEnvelopeDoc = {
      docId,
      ownerId,
      updatedAt: new Date(),
      kdf: blob.kdf,
      salt: this.toBinary(blob.salt),
      wrappedDek: this.toBinary(blob.wrappedDek),
      kekIv: this.toBinary(blob.kekIv),
      dataIv: this.toBinary(blob.dataIv),
      ciphertext: this.toBinary(blob.ciphertext),
    };

    try {
      await this.collection.updateOne(
        { docId, ownerId },
        { $set: doc },
        { upsert: true }
      );
    } catch (err: unknown) {
      if (isDuplicateKeyError(err)) {
        const after = await this.collection.findOne({ docId }, { projection: { ownerId: 1 } });
        if (after && after.ownerId !== ownerId) {
          throw new VaultOwnershipError();
        }
        await this.collection.updateOne({ docId, ownerId }, { $set: doc });
        return;
      }
      throw err;
    }
  }

  async getVaultBlob(docId: string, ownerId?: string): Promise<VaultBlobResult | null> {
    const query = ownerId !== undefined ? { docId, ownerId } : { docId };
    const doc = await this.collection.findOne(query);
    if (!doc) return null;

    return {
      docId: doc.docId,
      ownerId: doc.ownerId,
      updatedAt: doc.updatedAt,
      kdf: doc.kdf,
      salt: this.fromBinary(doc.salt),
      wrappedDek: this.fromBinary(doc.wrappedDek),
      kekIv: this.fromBinary(doc.kekIv),
      dataIv: this.fromBinary(doc.dataIv),
      ciphertext: this.fromBinary(doc.ciphertext),
    };
  }

  async listVaultBlobs(ownerId?: string): Promise<VaultBlobResult[]> {
    const query = ownerId ? { ownerId } : {};
    const docs = await this.collection.find(query).toArray();
    return docs.map((doc) => ({
      docId: doc.docId,
      ownerId: doc.ownerId,
      updatedAt: doc.updatedAt,
      kdf: doc.kdf,
      salt: this.fromBinary(doc.salt),
      wrappedDek: this.fromBinary(doc.wrappedDek),
      kekIv: this.fromBinary(doc.kekIv),
      dataIv: this.fromBinary(doc.dataIv),
      ciphertext: this.fromBinary(doc.ciphertext),
    }));
  }
}