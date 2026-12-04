// Database tables. The Worker creates them itself the first time it runs, so there is no
// separate "set up the database" step when the site is deployed.

export const SCHEMA = [
  // Residents' responses. Personal details (names, phone, ID number, owner's name, reason) and
  // the drawn signature are stored encrypted (AES-256-GCM); only what is needed for counting
  // and for the one-answer-per-apartment rule is kept in the clear.
  `CREATE TABLE IF NOT EXISTS responses (
    id         TEXT PRIMARY KEY,
    building   INTEGER NOT NULL,
    apt        INTEGER NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'tenant')),
    answer     TEXT NOT NULL CHECK (answer IN ('yes', 'no')),
    pii        TEXT NOT NULL,
    sig        TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (building, apt, role)
  )`,
  // Admin sessions. Only a SHA-256 hash of the session token is stored.
  `CREATE TABLE IF NOT EXISTS sessions (
    id_hash    TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`,
  // Counters for rate limiting. Keys contain a keyed hash of the address, never the address itself.
  `CREATE TABLE IF NOT EXISTS rate (
    k        TEXT PRIMARY KEY,
    n        INTEGER NOT NULL,
    reset_at INTEGER NOT NULL
  )`,
  // One-time codes that were already used, so a code cannot be replayed.
  `CREATE TABLE IF NOT EXISTS totp_used (
    username TEXT NOT NULL,
    counter  INTEGER NOT NULL,
    PRIMARY KEY (username, counter)
  )`,
  // The authenticator-app secret of each admin, stored encrypted. It is created at the admin's
  // first sign-in and counts only once a code from the app has been confirmed.
  `CREATE TABLE IF NOT EXISTS admin_totp (
    username     TEXT PRIMARY KEY,
    secret       TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    confirmed_at INTEGER
  )`,
  // Accounts for the management page that were added or changed on the site itself. A row here
  // replaces a built-in account of the same name (src/admins.js). The password hash is stored
  // encrypted, so a copy of this database alone gives nothing to guess passwords against.
  // A removed account stays as a row with active = 0, so that a built-in one does not come back.
  // pw_changed_at is empty while the password is one that was handed out (the user must choose
  // their own at the next sign-in); created_at is then the moment it was handed out.
  `CREATE TABLE IF NOT EXISTS admins (
    username      TEXT PRIMARY KEY,
    pw            TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    active        INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL,
    created_by    TEXT,
    pw_changed_at INTEGER
  )`,
  // What admins did and when: logins, failed logins, viewing full details, exports, deletions.
  // No personal details of residents are written here.
  `CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    actor  TEXT,
    action TEXT NOT NULL,
    detail TEXT,
    src    TEXT
  )`,
  'CREATE INDEX IF NOT EXISTS audit_at ON audit (at)',
];

const TABLES = ['responses', 'sessions', 'rate', 'totp_used', 'admin_totp', 'admins', 'audit'];

/** Creates whatever is missing. Safe to run any number of times, and from several places at once. */
export async function ensureSchema(db) {
  try {
    const { results } = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all();
    const have = new Set(results.map((r) => r.name));
    if (TABLES.every((t) => have.has(t))) return;
  } catch { /* if the list of tables cannot be read, fall through and create them */ }
  await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
}

// ---- the key vault ----------------------------------------------------------------------------
// The data-encryption key lives in a second database (binding VAULT), apart from the residents'
// data, so a copy of the data database on its own cannot be read. The key is created once, on
// first use, and is never replaced.

const VAULT_TABLE = `CREATE TABLE IF NOT EXISTS vault (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  data_key   TEXT NOT NULL,
  created_at INTEGER NOT NULL
)`;

async function readVault(vault) {
  try { return await vault.prepare('SELECT data_key FROM vault WHERE id = 1').first(); }
  catch (err) {
    if (!/no such table/i.test(String(err && err.message))) throw err;
    await vault.prepare(VAULT_TABLE).run();
    return null;
  }
}

/**
 * Returns the master key (base64). `makeKey` supplies a fresh one if none exists yet;
 * `hasData` says whether responses were already collected, in which case a missing key is an
 * error and no new key is created (a new key could never read the old data).
 */
export async function vaultKey(vault, makeKey, hasData, now) {
  let row = await readVault(vault);
  if (!row) {
    if (await hasData()) throw new Error('the key vault is empty but responses exist: refusing to create a new key');
    await vault.prepare('INSERT OR IGNORE INTO vault (id, data_key, created_at) VALUES (1, ?1, ?2)').bind(makeKey(), now).run();
    row = await vault.prepare('SELECT data_key FROM vault WHERE id = 1').first();
  }
  if (!row || typeof row.data_key !== 'string') throw new Error('the key vault could not be read');
  return row.data_key;
}
