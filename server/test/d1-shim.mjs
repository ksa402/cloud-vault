// The part of Cloudflare's D1 API the server uses, on Node's built-in SQLite. Tests only.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';

class Stmt {
  constructor(db, sql) {
    this.db = db;
    this.sql = sql;
    this.args = [];
  }
  bind(...args) {
    const s = new Stmt(this.db, this.sql);
    s.args = args;
    return s;
  }
  // D1 numbers ?1 ?2; node:sqlite takes the same positional values
  first() {
    return Promise.resolve(this.db.prepare(this.sql).get(...this.args) ?? null);
  }
  all() {
    return Promise.resolve({ results: this.db.prepare(this.sql).all(...this.args) });
  }
  run() {
    return Promise.resolve(this._run());
  }
  _run() {
    const r = this.db.prepare(this.sql).run(...this.args);
    return { meta: { changes: Number(r.changes) } };
  }
}

export function createD1(migrationFile) {
  const db = new DatabaseSync(':memory:');
  db.exec(fs.readFileSync(migrationFile, 'utf8'));
  return {
    prepare: (sql) => new Stmt(db, sql),
    async batch(stmts) {
      db.exec('BEGIN');
      try {
        const out = stmts.map((s) => s._run());
        db.exec('COMMIT');
        return out;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
    _raw: db,
  };
}
