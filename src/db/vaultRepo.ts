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

export class VaultRepo {
  private collection: Collection<EncryptedEnvelopeDoc>;

  constructor(collection: Collection<EncryptedEnvelopeDoc>) {
    this.collection = collection;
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

    await this.collection.updateOne(
      { docId },
      { $set: doc },
      { upsert: true }
    );
  }

  async getVaultBlob(docId: string): Promise<{
    salt: Uint8Array<ArrayBuffer>;
    wrappedDek: Uint8Array<ArrayBuffer>;
    kekIv: Uint8Array<ArrayBuffer>;
    dataIv: Uint8Array<ArrayBuffer>;
    ciphertext: Uint8Array<ArrayBuffer>;
    kdf: KdfConfig;
    docId: string;
    ownerId: string;
    updatedAt: Date;
  } | null> {
    const doc = await this.collection.findOne({ docId });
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

  async listVaultBlobs(ownerId?: string): Promise<Array<{
    salt: Uint8Array<ArrayBuffer>;
    wrappedDek: Uint8Array<ArrayBuffer>;
    kekIv: Uint8Array<ArrayBuffer>;
    dataIv: Uint8Array<ArrayBuffer>;
    ciphertext: Uint8Array<ArrayBuffer>;
    kdf: KdfConfig;
    docId: string;
    ownerId: string;
    updatedAt: Date;
  }>> {
    const query = ownerId ? { ownerId } : {};
    const docs = await this.collection.find(query).toArray();
    return docs.map(doc => ({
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

