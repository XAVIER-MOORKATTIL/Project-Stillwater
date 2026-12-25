import type { IncomingMessage } from 'node:http';

export class RateLimiter {
  private requests = new Map<string, number[]>();
  private maxRequests: number;
  private windowMs: number;
  private maxKeys: number;

  constructor(options: { maxRequests: number; windowMs: number; maxKeys?: number }) {
    this.maxRequests = options.maxRequests;
    this.windowMs = options.windowMs;
    this.maxKeys = options.maxKeys ?? 10_000;
  }

  consume(key: string): { allowed: boolean; retryAfterSec: number; remaining: number } {
    const now = Date.now();
    const existing = this.requests.get(key);
    const timestamps = existing ? existing.filter((t) => now - t < this.windowMs) : [];

    if (timestamps.length >= this.maxRequests) {
      this.requests.delete(key);
      this.requests.set(key, timestamps);
      const oldest = timestamps[0];
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((this.windowMs - (now - oldest)) / 1000)),
        remaining: 0,
      };
    }

    if (!existing && this.requests.size >= this.maxKeys) {
      for (const [entryKey, entryValues] of this.requests) {
        const fresh = entryValues.filter((t) => now - t < this.windowMs);
        if (fresh.length === 0) {
          this.requests.delete(entryKey);
        } else {
          this.requests.set(entryKey, fresh);
        }
      }
      while (this.requests.size >= this.maxKeys) {
        const oldestKey = this.requests.keys().next().value;
        if (oldestKey === undefined) break;
        this.requests.delete(oldestKey);
      }
    }

    timestamps.push(now);
    this.requests.delete(key);
    this.requests.set(key, timestamps);

    return { allowed: true, retryAfterSec: 0, remaining: this.maxRequests - timestamps.length };
  }

  reset(key: string): void {
    this.requests.delete(key);
  }
}

export function getClientIp(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const raw = req.headers['x-forwarded-for'];
    const header = typeof raw === 'string' ? raw : Array.isArray(raw) ? raw[0] : undefined;
    const first = header?.split(',')[0]?.trim();
    if (first) return first;
  }
  return req.socket.remoteAddress || 'unknown';
}
