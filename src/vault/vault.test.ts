import { it } from 'node:test';
import assert from 'node:assert';
import { Vault } from './vault.ts';
import type { KdfConfig } from './vault.ts';

const vault = new Vault();
const password = 'my-secret-password';
const data = 'some-sensitive-data';
let blob: Awaited<ReturnType<typeof vault.encrypt>>;

it('Round-trip', async () => {
  blob = await vault.encrypt(data, password);
  const decrypted = await vault.decrypt(blob, password);
  assert.strictEqual(decrypted, data);
});

it('Wrong password', async () => {
  try {
    await vault.decrypt(blob, 'wrong-password');
    assert.fail('Should have failed with wrong password');
  } catch (e) {
    // Expected
  }
});

it('Tampered ciphertext', async () => {
  const tampered = { ...blob, ciphertext: new Uint8Array(blob.ciphertext) };
  tampered.ciphertext[0] ^= 1;
  try {
    await vault.decrypt(tampered, password);
    assert.fail('Should have failed with tampered ciphertext');
  } catch (e) {
    // Expected
  }
});

it('Tampered wrapped DEK', async () => {
  const tampered = { ...blob, wrappedDek: new Uint8Array(blob.wrappedDek) };
  tampered.wrappedDek[0] ^= 1;
  try {
    await vault.decrypt(tampered, password);
    assert.fail('Should have failed with tampered wrapped DEK');
  } catch (e) {
    // Expected
  }
});

it('Password rotation changes salt + kekIv and still decrypts', async () => {
  const rotated = await vault.rotatePassword(blob, password, 'new-password');
  assert.notDeepEqual(rotated.salt, blob.salt);
  assert.notDeepEqual(rotated.kekIv, blob.kekIv);
  const decrypted = await vault.decrypt(rotated, 'new-password');
  assert.strictEqual(decrypted, data);
});

it('Stored KDF params survive default upgrades', async () => {
  // (a) Encrypt with Vault using config A (e.g. memorySize: 19456, iterations: 2)
  const vaultA = new Vault({ memorySize: 19456, iterations: 2 });
  const blobA = await vaultA.encrypt('survival-test', 'password-a');

  // (b) Instantiate a new Vault with a DIFFERENT default config B (e.g. memorySize: 32768, iterations: 3)
  const vaultB = new Vault({ memorySize: 32768, iterations: 3 });

  // (c) Actually call decrypt(blob, password) on that second instance and verify plaintext matches
  const decrypted = await vaultB.decrypt(blobA, 'password-a');
  assert.strictEqual(decrypted, 'survival-test');

  // (d) Verifies tampering with blob.kdf causes decryption to fail
  const tamperedBlob = { 
    ...blobA, 
    kdf: { ...blobA.kdf, memorySize: 65536 } 
  };
  await assert.rejects(async () => {
    await vaultB.decrypt(tamperedBlob, 'password-a');
  });
});


