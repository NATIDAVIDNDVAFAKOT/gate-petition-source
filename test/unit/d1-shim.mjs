// A small stand-in for Cloudflare D1, backed by Node's built-in SQLite, so the whole Worker
// can be exercised in-process with a controlled clock.
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../../src/schema.js';

export function makeD1({ empty = false } = {}) {
  const db = new DatabaseSync(':memory:');
  if (!empty) for (const sql of SCHEMA) db.exec(sql);
  // D1 runs a batch as one atomic unit on the server, so here a batch runs without yielding.
  const runNow = (sql, params) => { const info = db.prepare(sql).run(...params); return { success: true, meta: { changes: Number(info.changes) } }; };
  function stmt(sql, params) {
    return {
      sql, params,
      bind: (...p) => stmt(sql, p),
      async first() { const r = db.prepare(sql).get(...params); return r === undefined ? null : r; },
      async all() { return { results: db.prepare(sql).all(...params) }; },
      async run() { return runNow(sql, params); },
    };
  }
  return {
    raw: db,
    prepare: (sql) => stmt(sql, []),
    async batch(stmts) {
      db.exec('BEGIN');
      try { const out = stmts.map((s) => runNow(s.sql, s.params)); db.exec('COMMIT'); return out; }
      catch (e) { db.exec('ROLLBACK'); throw e; }
    },
  };
}
