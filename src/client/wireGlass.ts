export type ExchangeSnapshot = {
  id: string;
  timestamp: number;
  method: string;
  path: string;
  status: number;
  requestBytes: number;
  responseBytes: number;
  requestPreview: string;
  responsePreview: string;
  leakedSecretsCount: number;
  forbiddenKeysFound: string[];
};

export class WireGlass {
  private buffer: ExchangeSnapshot[] = [];
  private secrets: Set<string> = new Set();
  private maxEntries: number;

  constructor(maxEntries: number = 25) {
    this.maxEntries = maxEntries;
  }

  registerSecret(secret: string) {
    if (secret && secret.length >= 4) {
      this.secrets.add(secret);
      this.secrets.add(secret.toLowerCase());
      this.secrets.add(secret.toUpperCase());
    }
  }

  clear() {
    this.buffer = [];
    this.secrets.clear();
  }

  inspectRequest(method: string, path: string, body: unknown): { leakedCount: number; forbiddenKeys: string[] } {
    const forbiddenKeys = ['plaintext', 'password', 'dek', 'privateKey', 'passphrase'];
    const foundForbidden: string[] = [];

    // Check for forbidden keys
    if (typeof body === 'object' && body !== null) {
      const keys = Object.keys(body);
      for (const key of forbiddenKeys) {
        if (keys.includes(key)) {
          foundForbidden.push(key);
        }
      }
    }

    // Check for leaked secrets
    let leakedCount = 0;
    const bodyStr = JSON.stringify(body);
    for (const secret of this.secrets) {
      if (bodyStr.includes(secret)) {
        leakedCount++;
      }
    }

    return { leakedCount, forbiddenKeys: foundForbidden };
  }

  record(snapshot: ExchangeSnapshot) {
    const sanitizedSnapshot = { ...snapshot };
    for (const secret of this.secrets) {
      if (sanitizedSnapshot.requestPreview.includes(secret)) {
        sanitizedSnapshot.requestPreview = sanitizedSnapshot.requestPreview.split(secret).join('[REDACTED]');
      }
    }
    this.buffer.unshift(sanitizedSnapshot);
    if (this.buffer.length > this.maxEntries) {
      this.buffer.pop();
    }
  }

  getHistory() {
    return [...this.buffer];
  }
}
