import { MongoClient } from 'mongodb';

try {
  process.loadEnvFile();
} catch (e: unknown) {
  const isEnoent = typeof e === 'object' && e !== null && 'code' in e && e.code === 'ENOENT';
  if (!isEnoent) throw e;
}

async function probe() {
  const uri = process.env.MONGODB_URI;
  const dbName = process.env.MONGODB_DB_NAME || 'test';

  if (!uri) {
    console.log('MONGODB_URI is not set in environment. Skipping probe.');
    return;
  }

  const client = new MongoClient(uri);
  try {
    console.log('Connecting to MongoDB Atlas...');
    await client.connect();
    const adminDb = client.db(dbName).admin();
    
    let version = 'unknown';
    try {
      const buildInfo = await adminDb.command({ buildInfo: 1 });
      version = buildInfo.version;
      console.log(`MongoDB Server Version: ${version}`);
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : String(err);
      console.log('Could not fetch buildInfo (permission error or limited role):', errMsg);
      // Fallback: try db stats or simple ping
      const db = client.db(dbName);
      const pingRes = await db.command({ ping: 1 });
      console.log('MongoDB Ping response:', pingRes);
    }

    // Parse major version
    const major = parseInt(version.split('.')[0], 10);
    if (!isNaN(major)) {
      if (major < 9) {
        console.log('MongoDB version < 9.0 detected: Queryable Encryption prefix, suffix, and substring queries are disabled per STILLWATER_BUILDABLE.md.');
      } else {
        console.log('MongoDB version >= 9.0 detected: Full Queryable Encryption prefix, suffix, and substring capabilities are supported.');
      }
    } else {
      console.log('Unable to parse major version for Queryable Encryption prefix/suffix/substring evaluation.');
    }

  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    console.error('Probe failed:', msg);
  } finally {
    await client.close();
    console.log('MongoDB connection closed cleanly.');
  }
}

probe();
