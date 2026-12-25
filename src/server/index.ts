import { MongoClient } from 'mongodb';
import { VaultRepo } from '../db/vaultRepo.ts';
import { LedgerRepo } from '../db/ledgerRepo.ts';
import { PolicyEngine } from '../policy/engine.ts';
import { AuthService } from '../auth/sessionAuth.ts';
import { createApp } from './app.ts';
import type { EncryptedEnvelopeDoc } from '../db/vaultRepo.ts';
import type { LedgerDoc } from '../db/ledgerRepo.ts';

try {
  process.loadEnvFile();
} catch (e: unknown) {
  const isEnoent = typeof e === 'object' && e !== null && 'code' in e && e.code === 'ENOENT';
  if (!isEnoent) throw e;
}

const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DB_NAME = process.env.MONGODB_DB_NAME || 'test_stillwater_server';
const isProduction = process.env.NODE_ENV === 'production';

async function main() {
  if (!MONGODB_URI) {
    if (isProduction) {
      console.error('MONGODB_URI is required in production.');
      process.exit(1);
    }
    console.log('MONGODB_URI is not set. Skipping server startup.');
    return;
  }

  const client = new MongoClient(MONGODB_URI);
  await client.connect();
  const db = client.db(MONGODB_DB_NAME);

  const vaultCollection = db.collection<EncryptedEnvelopeDoc>('server_vault');
  const ledgerCollection = db.collection<LedgerDoc>('server_ledger');

  const vaultRepo = new VaultRepo(vaultCollection);
  const ledgerRepo = new LedgerRepo(ledgerCollection);
  const authService = new AuthService(db);

  await vaultRepo.ensureIndexes();
  await ledgerRepo.ensureIndexes();
  await authService.ensureIndexes();

  const policyEngine = new PolicyEngine([
    { effect: 'allow', action: 'read', resource: '*' },
    { effect: 'allow', action: 'write', resource: '*' },
  ]);

  const app = createApp({
    vaultRepo,
    ledgerRepo,
    policyEngine,
    authService,
    resolveCaller: () => null,
    isProduction,
    trustProxy: process.env.TRUST_PROXY === 'true',
    allowedOrigins: process.env.ALLOWED_ORIGINS?.split(',').map((s) => s.trim()).filter(Boolean),
    healthCheck: async () => { await db.command({ ping: 1 }); return true; },
  });

  const host = process.env.HOST || (isProduction ? '0.0.0.0' : '127.0.0.1');
  const rawPort = process.env.PORT;
  const port = rawPort !== undefined ? (/^\d+$/.test(rawPort) ? Number.parseInt(rawPort, 10) : Number.NaN) : 3000;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error('Invalid PORT');
    process.exit(1);
  }

  app.requestTimeout = 30_000;
  app.headersTimeout = 15_000;
  app.keepAliveTimeout = 5_000;

  app.listen(port, host, () => {
    console.log(`Stillwater Thin Zero-Trust HTTP API running on http://${host}:${port}`);
  });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log('Shutting down server gracefully...');
    setTimeout(() => process.exit(1), 10_000).unref();
    
    if (typeof app.closeIdleConnections === 'function') app.closeIdleConnections();

    app.close(async () => {
      await client.close();
      console.log('MongoDB connection closed and server stopped.');
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err: unknown) => {
  console.error('Server startup failed:', err instanceof Error ? err.message : 'Unknown error');
  process.exit(1);
});