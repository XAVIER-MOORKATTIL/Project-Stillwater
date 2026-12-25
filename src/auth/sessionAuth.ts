import { Buffer } from 'node:buffer';
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import type { Collection, Db } from 'mongodb';
import type { IncomingMessage } from 'node:http';

export type UserDoc = {
  ownerId: string;
  salt: string;
  hash: string;
};

export type SessionDoc = {
  tokenHash: string;
  ownerId: string;
  createdAt: Date;
  expiresAt: Date;
};

const SESSION_COOKIE_NAME = 'stillwater_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24;
const SESSION_TOKEN_RE = /^[A-Za-z0-9_-]+$/;
const HEX_RE = /^[0-9a-f]+$/i;

function isDuplicateKeyError(err: unknown): boolean {
  return typeof err === 'object' && err !== null && 'code' in err && err.code === 11000;
}

function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function extractSessionToken(cookieHeader: string | undefined): string | null {
  if (!cookieHeader) return null;

  const segments = cookieHeader.split(';');
  for (const segment of segments) {
    const eqIndex = segment.indexOf('=');
    if (eqIndex === -1) continue;

    const key = segment.slice(0, eqIndex).trim();
    if (key !== SESSION_COOKIE_NAME) continue;

    const value = segment.slice(eqIndex + 1).trim();
    if (!value || !SESSION_TOKEN_RE.test(value)) return null;
    return value;
  }

  return null;
}

export class AuthService {
  private users: Collection<UserDoc>;
  private sessions: Collection<SessionDoc>;

  constructor(db: Db) {
    this.users = db.collection<UserDoc>('server_users');
    this.sessions = db.collection<SessionDoc>('server_sessions');
  }

  async ensureIndexes(): Promise<void> {
    await this.users.createIndex({ ownerId: 1 }, { unique: true });
    await this.sessions.createIndex({ tokenHash: 1 }, { unique: true });
    await this.sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  }

  async register(ownerId: string, authPassword: string): Promise<void> {
    const salt = randomBytes(16).toString('hex');
    const hash = await this.deriveKey(authPassword, salt);
    try {
      await this.users.insertOne({ ownerId, salt, hash: `${salt}:${hash}` });
    } catch (err: unknown) {
      if (isDuplicateKeyError(err)) {
        throw new Error('User already exists');
      }
      throw err;
    }
  }

  async login(ownerId: string, authPassword: string): Promise<string> {
    const user = await this.users.findOne({ ownerId });
    if (!user) {
      // Equalize timing to avoid revealing whether ownerId exists.
      await this.deriveKey(authPassword, randomBytes(16).toString('hex'));
      throw new Error('Invalid credentials');
    }

    const parts = user.hash.split(':');
    const salt = parts[0];
    const storedHash = parts[1];
    if (parts.length !== 2 || !salt || !storedHash || !HEX_RE.test(storedHash) || storedHash.length % 2 !== 0) {
      throw new Error('Invalid credentials');
    }

    const derivedKey = await this.deriveKey(authPassword, salt);
    const storedBuf = Buffer.from(storedHash, 'hex');
    const derivedBuf = Buffer.from(derivedKey, 'hex');

    if (storedBuf.length !== derivedBuf.length || !timingSafeEqual(storedBuf, derivedBuf)) {
      throw new Error('Invalid credentials');
    }

    const token = randomBytes(32).toString('base64url');
    const tokenHash = hashToken(token);
    const createdAt = new Date();
    const expiresAt = new Date(createdAt.getTime() + SESSION_TTL_MS);
    await this.sessions.insertOne({ tokenHash, ownerId, createdAt, expiresAt });

    return token;
  }

  async resolveSession(req: IncomingMessage): Promise<string | null> {
    const token = extractSessionToken(req.headers.cookie);
    if (!token) return null;

    const tokenHash = hashToken(token);
    const session = await this.sessions.findOne({ tokenHash, expiresAt: { $gt: new Date() } });
    return session ? session.ownerId : null;
  }

  async logout(req: IncomingMessage): Promise<void> {
    const token = extractSessionToken(req.headers.cookie);
    if (!token) return;

    const tokenHash = hashToken(token);
    await this.sessions.deleteOne({ tokenHash });
  }

  private deriveKey(password: string, salt: string): Promise<string> {
    return new Promise((resolve, reject) => {
      scrypt(password, salt, 64, (err, derivedKey) => {
        if (err) reject(err);
        else resolve(derivedKey.toString('hex'));
      });
    });
  }

  static serializeCookie(token: string, isProduction: boolean): string {
    const secure = isProduction ? '; Secure' : '';
    return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400${secure}`;
  }

  static serializeClearCookie(isProduction: boolean): string {
    const secure = isProduction ? '; Secure' : '';
    return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`;
  }
}