import { argon2id } from "hash-wasm";

self.onmessage = async (event: MessageEvent) => {
  const { id, password, salt, kdf } = event.data;

  if (!id || !password || !salt || !kdf) {
    self.postMessage({ id, ok: false, error: 'Invalid message payload' });
    return;
  }

  try {
    const startTime = performance.now();
    const keyBytes = await argon2id({
      password,
      salt: new Uint8Array(salt),
      iterations: kdf.iterations,
      memorySize: kdf.memorySize,
      parallelism: kdf.parallelism,
      hashLength: kdf.hashLength,
      outputType: "binary",
    });
    const endTime = performance.now();

    self.postMessage({
      id,
      ok: true,
      keyBytes,
      elapsedMs: endTime - startTime,
      memoryKiB: kdf.memorySize,
      iterations: kdf.iterations,
      parallelism: kdf.parallelism
    });
  } catch (err: unknown) {
    self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : 'KDF failed' });
  }
};

