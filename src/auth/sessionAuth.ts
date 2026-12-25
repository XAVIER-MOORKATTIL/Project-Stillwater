import { Buffer } from 'node:buffer';
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import type { Collection, Db } from 'mongodb';
import type { IncomingMessage } from 'node:http';

export type ScryptParams = { N: number; r: number; p: number; keylen: number; maxmem: number };

export const DEFAULT_SCRYPT_PARAMS: ScryptParams = {
  N: 32768,
  r: 8,
  p: 3,
  keylen: 64,
  maxmem: 64 * 1024 * 1024,
};

const MAX_SCRYPT_MEM_BYTES = 256 * 1024 * 1024;
const LEGACY_SCRYPT_PARAMS: ScryptParams = {
  N: 16384,
  r: 8,
  p: 1,
  keylen: 64,
  maxmem: 32 * 1024 * 1024,
};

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

type ParsedStoredHash = {
  salt: string;
  storedHash: string;
  params: ScryptParams;
  isLegacy: boolean;
};

const SESSION_COOKIE_NAME = 'stillwater_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24;
const SESSION_TOKEN_RE = /^[A-Za-z0-9_-]+$/;
const HEX_RE = /^[0-9a-f]+$/i;
const SCRYPT_PARAM_RE = /^N=(\d+),r=(\d+),p=(\d+)$/;

function isDuplicateKeyError(err: unknown): boolean {
  return typeof err === 'object' && err !== null && 'code' in err && err.code === 11000;
}

function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function isValidHexBytes(val: string): boolean {
  return val.length > 0 && val.length % 2 === 0 && HEX_RE.test(val);
}

function parseStoredHash(rawHash: string): ParsedStoredHash | null {
  if (rawHash.startsWith('scrypt$')) {
    const parts = rawHash.split('$');
    if (parts.length !== 4 || parts[0] !== 'scrypt') return null;

    const paramMatch = SCRYPT_PARAM_RE.exec(parts[1]);
    if (!paramMatch) return null;

    const N = Number.parseInt(paramMatch[1], 10);
    const r = Number.parseInt(paramMatch[2], 10);
    const p = Number.parseInt(paramMatch[3], 10);
    if (
      !Number.isSafeInteger(N) || N < 1024 || N > 131072 || (N & (N - 1)) !== 0 ||
      !Number.isSafeInteger(r) || r < 1 || r > 32 ||
      !Number.isSafeInteger(p) || p < 1 || p > 16
    ) {
      return null;
    }

    const salt = parts[2];
    const storedHash = parts[3];
    if (!isValidHexBytes(salt) || !isValidHexBytes(storedHash)) return null;

    const keylen = storedHash.length / 2;
    if (keylen < 32 || keylen > 128) return null;

    const requiredMem = 128 * r * (N + p + 2);
    if (requiredMem > MAX_SCRYPT_MEM_BYTES) return null;

    const maxmem = Math.min(MAX_SCRYPT_MEM_BYTES, Math.max(32 * 1024 * 1024, requiredMem + 1024 * 1024));
    return { salt, storedHash, params: { N, r, p, keylen, maxmem }, isLegacy: false };
  }

  const parts = rawHash.split(':');
  if (parts.length !== 2) return null;

  const salt = parts[0];
  const storedHash = parts[1];
  if (!isValidHexBytes(salt) || !isValidHexBytes(storedHash)) return null;

  const keylen = storedHash.length / 2;
  if (keylen < 32 || keylen > 128) return null;

  return {
    salt,
    storedHash,
    params: { ...LEGACY_SCRYPT_PARAMS, keylen },
    isLegacy: true,
  };
}

function formatScryptHash(params: ScryptParams, salt: string, hashHex: string): string {
  return `scrypt$N=${params.N},r=${params.r},p=${params.p}$${salt}$${hashHex}`;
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
    if (!value || value.length > 256 || !SESSION_TOKEN_RE.test(value)) return null;
    return value;
  }

  return null;
}

export class AuthService {
  private users: Collection<UserDoc>;
  private sessions: Collection<SessionDoc>;
  private scryptParams: ScryptParams;

  constructor(db: Db, options?: { scryptParams?: ScryptParams }) {
    this.users = db.collection<UserDoc>('server_users');
    this.sessions = db.collection<SessionDoc>('server_sessions');
    this.scryptParams = options?.scryptParams ?? DEFAULT_SCRYPT_PARAMS;

    if (this.scryptParams.maxmem < 128 * this.scryptParams.r * (this.scryptParams.N + this.scryptParams.p + 2)) {
      throw new Error('Invalid scryptParams: maxmem too low for given N, r, p');
    }
  }

  static isSecureRequest(req: IncomingMessage, trustProxy: boolean): boolean {
    if ('encrypted' in req.socket && req.socket.encrypted === true) return true;
    if (trustProxy) {
      const raw = req.headers['x-forwarded-proto'];
      const header = typeof raw === 'string' ? raw : Array.isArray(raw) ? raw[0] : undefined;
      const proto = header?.split(',')[0]?.trim().toLowerCase();
      if (proto === 'https') return true;
    }
    return false;
  }

  async ensureIndexes(): Promise<void> {
    await this.users.createIndex({ ownerId: 1 }, { unique: true });
    await this.sessions.createIndex({ tokenHash: 1 }, { unique: true });
    await this.sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  }

  async register(ownerId: string, authPassword: string): Promise<void> {
    if (authPassword.length < 12 || authPassword.length > 256) {
      throw new Error('Password length must be between 12 and 256');
    }
    const salt = randomBytes(16).toString('hex');
    const hash = await this.deriveKey(authPassword, salt, this.scryptParams);
    try {
      await this.users.insertOne({
        ownerId,
        salt,
        hash: formatScryptHash(this.scryptParams, salt, hash),
      });
    } catch (err: unknown) {
      if (isDuplicateKeyError(err)) {
        throw new Error('User already exists');
      }
      throw err;
    }
  }

  async registerAndLogin(ownerId: string, authPassword: string): Promise<string> {
    await this.register(ownerId, authPassword);
    return await this.createSession(ownerId);
  }

  async login(ownerId: string, authPassword: string): Promise<string> {
    if (authPassword.length > 256) throw new Error('Password too long');
    const user = await this.users.findOne({ ownerId });
    if (!user) {
      await this.deriveKey(authPassword, randomBytes(16).toString('hex'), this.scryptParams);
      throw new Error('Invalid credentials');
    }

    const parsed = parseStoredHash(user.hash);
    if (!parsed) {
      throw new Error('Invalid credentials');
    }

    const derivedKey = await this.deriveKey(authPassword, parsed.salt, parsed.params);
    const storedBuf = Buffer.from(parsed.storedHash, 'hex');
    const derivedBuf = Buffer.from(derivedKey, 'hex');

    if (storedBuf.length === 0 || storedBuf.length !== derivedBuf.length || !timingSafeEqual(storedBuf, derivedBuf)) {
      throw new Error('Invalid credentials');
    }

    const needsUpgrade =
      parsed.isLegacy ||
      parsed.params.N !== this.scryptParams.N ||
      parsed.params.r !== this.scryptParams.r ||
      parsed.params.p !== this.scryptParams.p ||
      parsed.params.keylen !== this.scryptParams.keylen;

    if (needsUpgrade) {
      const newSalt = randomBytes(16).toString('hex');
      const newHash = await this.deriveKey(authPassword, newSalt, this.scryptParams);
      await this.users.updateOne(
        { ownerId },
        {
          $set: {
            salt: newSalt,
            hash: formatScryptHash(this.scryptParams, newSalt, newHash),
          },
        }
      );
    }

    return await this.createSession(ownerId);
  }

  private async createSession(ownerId: string): Promise<string> {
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

  private deriveKey(password: string, salt: string, params: ScryptParams): Promise<string> {
    return new Promise((resolve, reject) => {
      scrypt(
        password,
        salt,
        params.keylen,
        { N: params.N, r: params.r, p: params.p, maxmem: params.maxmem },
        (err, derivedKey) => {
          if (err) reject(err);
          else resolve(derivedKey.toString('hex'));
        }
      );
    });
  }

  static serializeCookie(token: string, secure: boolean): string {
    const secureAttr = secure ? '; Secure' : '';
    return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400${secureAttr}`;
  }

  static serializeClearCookie(secure: boolean): string {
    const secureAttr = secure ? '; Secure' : '';
    return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureAttr}`;
  }
}
