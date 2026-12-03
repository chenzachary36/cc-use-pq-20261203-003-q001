import { DatabaseSync } from 'node:sqlite';
import { must } from '../policy/values.js';

const schema = `
CREATE TABLE workspace (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  identity TEXT NOT NULL,
  state TEXT NOT NULL
) STRICT;
CREATE TABLE snapshots (
  fingerprint TEXT PRIMARY KEY,
  document TEXT NOT NULL
) STRICT;
CREATE TABLE plans (
  id TEXT PRIMARY KEY,
  document TEXT NOT NULL,
  preflight TEXT NOT NULL,
  progress TEXT NOT NULL
) STRICT;
CREATE TABLE events (
  sequence INTEGER PRIMARY KEY,
  previous TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  body TEXT NOT NULL
) STRICT;
CREATE TABLE condition_sets (
  id TEXT PRIMARY KEY,
  document TEXT NOT NULL,
  preflight TEXT NOT NULL,
  author TEXT NOT NULL,
  created_at TEXT NOT NULL
) STRICT;
CREATE TABLE field_reports (
  id TEXT PRIMARY KEY,
  plan TEXT NOT NULL,
  actor TEXT NOT NULL,
  condition TEXT NOT NULL,
  step INTEGER,
  fingerprint TEXT NOT NULL,
  document TEXT NOT NULL,
  assessment TEXT NOT NULL,
  created_at TEXT NOT NULL
) STRICT;
`;

const migrationV2 = `
CREATE TABLE IF NOT EXISTS condition_sets (
  id TEXT PRIMARY KEY,
  document TEXT NOT NULL,
  preflight TEXT NOT NULL,
  author TEXT NOT NULL,
  created_at TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS field_reports (
  id TEXT PRIMARY KEY,
  plan TEXT NOT NULL,
  actor TEXT NOT NULL,
  condition TEXT NOT NULL,
  step INTEGER,
  fingerprint TEXT NOT NULL,
  document TEXT NOT NULL,
  assessment TEXT NOT NULL,
  created_at TEXT NOT NULL
) STRICT;
`;

export function database(file) {
  const sql = new DatabaseSync(file);
  try {
    sql.exec('PRAGMA busy_timeout=4000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;');
    const version = sql.prepare('PRAGMA user_version').get().user_version;
    must(version === 0 || version === 1 || version === 2, 'unsupported_database', '不支持的记录库版本');
    if (version === 0) {
      sql.exec(schema);
      sql.exec('PRAGMA user_version=2');
    } else if (version === 1) {
      sql.exec(migrationV2);
      sql.exec('PRAGMA user_version=2');
    }
    sql.exec('COMMIT');
  } catch (error) {
    sql.close();
    throw error;
  }

  const statements = new Map();
  function compiled(query) {
    if (!statements.has(query)) {
      statements.set(query, sql.prepare(query));
    }
    return statements.get(query);
  }

  function transact(mode, run) {
    sql.exec(mode);
    try {
      const value = run();
      sql.exec('COMMIT');
      return value;
    } catch (error) {
      sql.exec('ROLLBACK');
      throw error;
    }
  }

  return {
    first(query, ...parameters) {
      return compiled(query).get(...parameters);
    },
    all(query, ...parameters) {
      return compiled(query).all(...parameters);
    },
    execute(query, ...parameters) {
      return compiled(query).run(...parameters);
    },
    write(run) {
      return transact('BEGIN IMMEDIATE', run);
    },
    read(run) {
      return transact('BEGIN', run);
    },
    close() {
      sql.close();
    }
  };
}

function unpack(row) {
  if (!row) {
    return null;
  }
  return {
    document: JSON.parse(row.document),
    preflight: JSON.parse(row.preflight),
    progress: JSON.parse(row.progress)
  };
}

export function fetchPlan(db, name) {
  return unpack(db.first('SELECT document,preflight,progress FROM plans WHERE id=?', name));
}

export function insertPlan(db, plan) {
  db.execute('INSERT INTO plans VALUES (?,?,?,?)', plan.document.id,
    JSON.stringify(plan.document), JSON.stringify(plan.preflight), JSON.stringify(plan.progress));
}

export function updatePlan(db, plan) {
  db.execute('UPDATE plans SET progress=? WHERE id=?', JSON.stringify(plan.progress), plan.document.id);
}

export function workspace(db) {
  const row = db.first('SELECT identity,state FROM workspace WHERE singleton=1');
  must(row, 'uninitialized', '请先登记基线和通信承诺');
  return { identity: row.identity, ...JSON.parse(row.state) };
}

export function patchWorkspace(db, instance, updates) {
  const { identity, ...state } = { ...instance, ...updates };
  db.execute('UPDATE workspace SET state=? WHERE singleton=1', JSON.stringify(state));
}

export function snapshot(db, fingerprint) {
  const row = db.first('SELECT document FROM snapshots WHERE fingerprint=?', fingerprint);
  must(row, 'missing_snapshot', '对应拓扑快照已缺失');
  return JSON.parse(row.document);
}

export function unpackConditionSet(row) {
  if (!row) return null;
  return {
    id: row.id,
    document: JSON.parse(row.document),
    preflight: JSON.parse(row.preflight),
    author: row.author,
    createdAt: row.created_at
  };
}

export function fetchConditionSet(db, id) {
  return unpackConditionSet(db.first('SELECT id,document,preflight,author,created_at FROM condition_sets WHERE id=?', id));
}

export function listConditionSets(db) {
  return db.all('SELECT id,document,preflight,author,created_at FROM condition_sets ORDER BY id')
    .map(unpackConditionSet);
}

export function insertConditionSet(db, record) {
  db.execute('INSERT INTO condition_sets VALUES (?,?,?,?,?)',
    record.id, JSON.stringify(record.document), JSON.stringify(record.preflight),
    record.author, record.createdAt);
}

export function fetchFieldReport(db, id) {
  const row = db.first('SELECT id,plan,actor,condition,step,fingerprint,document,assessment,created_at FROM field_reports WHERE id=?', id);
  if (!row) return null;
  return { ...row, step: row.step ?? null, document: JSON.parse(row.document), assessment: JSON.parse(row.assessment) };
}

export function insertFieldReport(db, record) {
  db.execute('INSERT INTO field_reports VALUES (?,?,?,?,?,?,?,?,?)',
    record.id, record.plan, record.actor, record.condition, record.step ?? null,
    record.fingerprint, JSON.stringify(record.document), JSON.stringify(record.assessment), record.createdAt);
}
