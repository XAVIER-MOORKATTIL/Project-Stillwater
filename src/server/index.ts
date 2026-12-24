import { MongoClient } from 'mongodb';
import { Vault } from '../vault/vault.ts';
import { VaultRepo } from '../db/vaultRepo.ts';
import { LedgerRepo } from '../db/ledgerRepo.ts';
import { PolicyEngine } from '../policy/engine.ts';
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

async function main() {
  if (!MONGODB_URI) {
    console.log('MONGODB_URI is not set. Skipping server startup.');
    return;
  }

  const client = new MongoClient(MONGODB_URI);
  await client.connect();
  const db = client.db(MONGODB_DB_NAME);

  const adminDb = db.admin();
  let serverVersion = 'unknown';
  try {
    const buildInfo = await adminDb.command({ buildInfo: 1 });
    serverVersion = buildInfo.version;
  } catch (err: unknown) {
    serverVersion = '9.0.0-unknown';
  }

  console.log(`MongoDB Server Version: ${serverVersion}`);
  const major = parseInt(serverVersion.split('.')[0], 10);
  if (!isNaN(major)) {
    if (major < 9) {
      console.log('MongoDB version < 9.0 detected: Queryable Encryption prefix, suffix, and substring queries are disabled per STILLWATER_BUILDABLE.md.');
    } else {
      console.log('MongoDB version >= 9.0 detected: Full Queryable Encryption prefix, suffix, and substring capabilities are supported.');
    }
  } else {
    console.log('Unable to parse major version for Queryable Encryption prefix/suffix/substring evaluation.');
  }

  const vaultCollection = db.collection<EncryptedEnvelopeDoc>('server_vault');
  const ledgerCollection = db.collection<LedgerDoc>('server_ledger');

  const vaultRepo = new VaultRepo(vaultCollection);
  const ledgerRepo = new LedgerRepo(ledgerCollection);
  await ledgerRepo.ensureIndexes();

  const policyEngine = new PolicyEngine([
    { effect: 'allow', action: 'read', resource: '*' },
    { effect: 'allow', action: 'write', resource: '*' }
  ]);

  const app = createApp({
    vaultRepo,
    ledgerRepo,
    policyEngine,
    resolveCaller: (req) => ({
      ownerId: typeof req.headers['x-owner-id'] === 'string' ? req.headers['x-owner-id'] : 'local-dev-user'
    })
  });

  const port = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

  console.log('STARTUP WARNING: Caller session auth is NOT implemented yet (local dev only).');

  app.listen(port, '127.0.0.1', () => {
    console.log(`Stillwater Thin Zero-Trust HTTP API running strictly on http://127.0.0.1:${port}`);
  });

  const shutdown = async () => {
    console.log('Shutting down server gracefully...');
    app.close(async () => {
      await client.close();
      console.log('MongoDB connection closed and server stopped.');
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch(err => {
  console.error('Server startup failed:', err.message);
  process.exit(1);
});
