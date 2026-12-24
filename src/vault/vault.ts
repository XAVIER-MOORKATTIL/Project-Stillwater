import { argon2id } from "hash-wasm";

export interface KdfConfig {
  memorySize: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

export const DEFAULT_KDF_CONFIG: KdfConfig = {
  memorySize: 19456,
  iterations: 2,
  parallelism: 1,
  hashLength: 32,
};

export class Vault {
  private config: KdfConfig;

  constructor(config: Partial<KdfConfig> = {}) {
    this.config = { ...DEFAULT_KDF_CONFIG, ...config };
  }

  private toBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
    out.set(bytes);
    return out;
  }

  private async deriveKek(password: string, salt: Uint8Array, config: KdfConfig): Promise<Uint8Array<ArrayBuffer>> {
    const kek = await argon2id({
      password,
      salt,
      iterations: config.iterations,
      memorySize: config.memorySize,
      parallelism: config.parallelism,
      hashLength: config.hashLength,
      outputType: "binary",
    });
    return this.toBufferBytes(new Uint8Array(kek));
  }

  async encrypt(data: string, password: string) {
    const salt: Uint8Array<ArrayBuffer> = this.toBufferBytes(globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16))));
    const kekBytes = await this.deriveKek(password, salt, this.config);
    
    const dek: Uint8Array<ArrayBuffer> = this.toBufferBytes(globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))));
    
    let kek: CryptoKey;
    try {
        kek = await globalThis.crypto.subtle.importKey(
          "raw",
          kekBytes,
          { name: "AES-GCM" },
          false,
          ["encrypt"]
        );
    } finally {
        kekBytes.fill(0);
    }

    const kekIv: Uint8Array<ArrayBuffer> = this.toBufferBytes(globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12))));
    const wrappedDek: Uint8Array<ArrayBuffer> = this.toBufferBytes(new Uint8Array(await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: kekIv },
      kek,
      dek
    )));

    let dekKey: CryptoKey;
    try {
        dekKey = await globalThis.crypto.subtle.importKey(
          "raw",
          dek,
          { name: "AES-GCM" },
          false,
          ["encrypt"]
        );
    } finally {
        dek.fill(0);
    }

    const dataIv: Uint8Array<ArrayBuffer> = this.toBufferBytes(globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12))));
    const ciphertext: Uint8Array<ArrayBuffer> = this.toBufferBytes(new Uint8Array(await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: dataIv },
      dekKey,
      new TextEncoder().encode(data)
    )));

    return { 
      salt, 
      wrappedDek, 
      kekIv, 
      dataIv, 
      ciphertext,
      kdf: { ...this.config }
    };
  }

  async decrypt(blob: { salt: Uint8Array<ArrayBuffer>, wrappedDek: Uint8Array<ArrayBuffer>, kekIv: Uint8Array<ArrayBuffer>, dataIv: Uint8Array<ArrayBuffer>, ciphertext: Uint8Array<ArrayBuffer>, kdf?: KdfConfig }, password: string): Promise<string> {
    const configToUse = blob.kdf ?? this.config;
    const kekBytes = await this.deriveKek(password, blob.salt, configToUse);
    let kek: CryptoKey;
    try {
        kek = await globalThis.crypto.subtle.importKey(
          "raw",
          kekBytes,
          { name: "AES-GCM" },
          false,
          ["decrypt"]
        );
    } finally {
        kekBytes.fill(0);
    }

    const dek: Uint8Array<ArrayBuffer> = this.toBufferBytes(new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: blob.kekIv },
      kek,
      blob.wrappedDek
    )));

    let dekKey: CryptoKey;
    let decrypted: ArrayBuffer;
    try {
        dekKey = await globalThis.crypto.subtle.importKey(
          "raw",
          dek,
          { name: "AES-GCM" },
          false,
          ["decrypt"]
        );
        decrypted = await globalThis.crypto.subtle.decrypt(
          { name: "AES-GCM", iv: blob.dataIv },
          dekKey,
          blob.ciphertext
        );
    } finally {
        dek.fill(0);
    }
    
    return new TextDecoder().decode(decrypted);
  }

  async rotatePassword(blob: { salt: Uint8Array<ArrayBuffer>, wrappedDek: Uint8Array<ArrayBuffer>, kekIv: Uint8Array<ArrayBuffer>, dataIv: Uint8Array<ArrayBuffer>, ciphertext: Uint8Array<ArrayBuffer>, kdf?: KdfConfig }, oldPassword: string, newPassword: string) {
    const configToUse = blob.kdf ?? this.config;
    const oldKekBytes = await this.deriveKek(oldPassword, blob.salt, configToUse);
    let oldKek: CryptoKey;
    try {
        oldKek = await globalThis.crypto.subtle.importKey("raw", oldKekBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    } finally {
        oldKekBytes.fill(0);
    }

    const dek: Uint8Array<ArrayBuffer> = this.toBufferBytes(new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.kekIv }, oldKek, blob.wrappedDek)));

    const newSalt: Uint8Array<ArrayBuffer> = this.toBufferBytes(globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16))));
    const newKekBytes = await this.deriveKek(newPassword, newSalt, this.config);
    let newKek: CryptoKey;
    try {
        newKek = await globalThis.crypto.subtle.importKey("raw", newKekBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    } finally {
        newKekBytes.fill(0);
    }

    const newKekIv: Uint8Array<ArrayBuffer> = this.toBufferBytes(globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12))));
    const newWrappedDek: Uint8Array<ArrayBuffer> = this.toBufferBytes(new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: newKekIv }, newKek, dek)));
    dek.fill(0);

    return { ...blob, salt: newSalt, wrappedDek: newWrappedDek, kekIv: newKekIv, kdf: { ...this.config } };
  }
}
