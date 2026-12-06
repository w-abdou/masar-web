'use strict';
/**
 * Database driver.
 * Prefers SQLite built into Node (node:sqlite, Node 22.13+): no native module to
 * compile, so it cannot crash because of a bad build (e.g. conda / Rosetta setups).
 * Falls back to better-sqlite3 on older Node versions.
 * Both are exposed with the same small API: prepare/exec/pragma/transaction/close.
 */

// node:sqlite prints an "experimental" warning once on load; hide only that one.
const originalEmit = process.emitWarning;
process.emitWarning = function (warning, ...rest) {
  if (String(warning && warning.message ? warning.message : warning).includes('SQLite is an experimental')) return;
  return originalEmit.call(process, warning, ...rest);
};

function loadBuiltin() {
  try {
    const sqlite = require('node:sqlite');
    if (sqlite && sqlite.DatabaseSync && typeof sqlite.StatementSync?.prototype?.iterate === 'function') return sqlite;
  } catch { /* not available */ }
  return null;
}

/** Give node:sqlite errors the same "SQLITE_CONSTRAINT..." code better-sqlite3 uses. */
function normalise(err) {
  if (err && typeof err.errcode === 'number' && (err.errcode & 0xff) === 19) {
    try { Object.defineProperty(err, 'code', { value: 'SQLITE_CONSTRAINT', configurable: true }); } catch { /* ignore */ }
  }
  return err;
}

function wrapStatement(stmt) {
  const call = (fn) => (...args) => { try { return fn.apply(stmt, args); } catch (e) { throw normalise(e); } };
  return {
    run: call(stmt.run),
    get: call(stmt.get),
    all: call(stmt.all),
    iterate: call(stmt.iterate),
  };
}

function openBuiltin(sqlite, file) {
  const raw = new sqlite.DatabaseSync(file);
  let depth = 0;
  return {
    driver: 'node:sqlite',
    prepare: (sql) => wrapStatement(raw.prepare(sql)),
    exec: (sql) => { try { raw.exec(sql); } catch (e) { throw normalise(e); } },
    pragma: (p) => raw.exec(`PRAGMA ${p}`),
    close: () => raw.close(),
    transaction(fn) {
      return (...args) => {
        const sp = `sp_${depth}`;
        raw.exec(depth === 0 ? 'BEGIN IMMEDIATE' : `SAVEPOINT ${sp}`);
        depth++;
        try {
          const result = fn(...args);
          depth--;
          raw.exec(depth === 0 ? 'COMMIT' : `RELEASE ${sp}`);
          return result;
        } catch (e) {
          depth--;
          raw.exec(depth === 0 ? 'ROLLBACK' : `ROLLBACK TO ${sp}; RELEASE ${sp}`);
          throw normalise(e);
        }
      };
    },
  };
}

function openDatabase(file) {
  const builtin = loadBuiltin();
  if (builtin) return openBuiltin(builtin, file);
  let Better;
  try { Better = require('better-sqlite3'); } catch {
    throw new Error('No SQLite driver found. Use Node 22.13 or newer (recommended), or run "npm install better-sqlite3".');
  }
  const db = new Better(file);
  db.driver = 'better-sqlite3';
  return db;
}

module.exports = { openDatabase };
