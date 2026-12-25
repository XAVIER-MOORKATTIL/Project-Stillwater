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

async function main() {
  if (!MONGODB_URI) {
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
  });

  const port = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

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

main().catch((err: unknown) => {
  console.error('Server startup failed:', err instanceof Error ? err.message : 'Unknown error');
  process.exit(1);
});