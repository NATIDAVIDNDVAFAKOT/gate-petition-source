// Fixed-window counters kept in D1. Each call is a single atomic statement.

/** Adds one to the counter and returns its new state. */
export async function hit(db, key, windowSeconds, now) {
  const resetAt = now + windowSeconds;
  const row = await db.prepare(
    `INSERT INTO rate (k, n, reset_at) VALUES (?1, 1, ?2)
     ON CONFLICT (k) DO UPDATE SET
       n        = CASE WHEN rate.reset_at <= ?3 THEN 1  ELSE rate.n + 1    END,
       reset_at = CASE WHEN rate.reset_at <= ?3 THEN ?2 ELSE rate.reset_at END
     RETURNING n, reset_at`
  ).bind(key, resetAt, now).first();
  return { n: row.n, resetAt: row.reset_at };
}

/** Reads the counter without changing it. */
export async function peek(db, key, now) {
  const row = await db.prepare('SELECT n, reset_at FROM rate WHERE k = ?1').bind(key).first();
  if (!row || row.reset_at <= now) return { n: 0, resetAt: now };
  return { n: row.n, resetAt: row.reset_at };
}

export async function clear(db, key) {
  await db.prepare('DELETE FROM rate WHERE k = ?1').bind(key).run();
}
