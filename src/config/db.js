const dns = require('dns');
const { MongoClient, ObjectId } = require('mongodb');

// On Windows local dev, Node's c-ares SRV resolver occasionally hits ECONNREFUSED on default ISP DNS
if (process.platform === 'win32' && !process.env.VERCEL) {
  try {
    dns.setServers(['8.8.8.8', '1.1.1.1']);
  } catch {
    // Ignore DNS override failures on restricted networks
  }
}

const DB_NAME = (process.env.MONGODB_DB || 'HV-Travel').trim();

async function getMongoClient() {
  const uri = (process.env.MONGODB_URI || '').trim();
  if (!uri) {
    throw new Error('MONGODB_URI environment variable is missing.');
  }

  if (!global._hvTravelMongoClientPromise) {
    const client = new MongoClient(uri, {
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 15000,
      connectTimeoutMS: 15000
    });
    global._hvTravelMongoClientPromise = client.connect().catch((err) => {
      global._hvTravelMongoClientPromise = null;
      throw err;
    });
  }

  return global._hvTravelMongoClientPromise;
}

async function getDb() {
  const client = await getMongoClient();
  return client.db(DB_NAME);
}

function tryObjectId(value) {
  if (!value) return null;
  if (value instanceof ObjectId) return value;
  const str = String(value).trim();
  if (/^[0-9a-fA-F]{24}$/.test(str)) {
    return new ObjectId(str);
  }
  return null;
}

async function closeDb() {
  if (global._hvTravelMongoClientPromise) {
    try {
      const client = await global._hvTravelMongoClientPromise;
      await client.close();
    } catch {
      // Ignore cleanup errors
    } finally {
      global._hvTravelMongoClientPromise = null;
    }
  }
}

module.exports = {
  getDb,
  getMongoClient,
  closeDb,
  tryObjectId,
  ObjectId,
  DB_NAME
};
