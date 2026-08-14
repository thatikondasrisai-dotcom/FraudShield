// numberStore.js — persistent store for reported scam numbers.
//
// Two backends, selected automatically based on environment:
//
//  ┌─ Postgres (DATABASE_URL is set) ──────────────────────────────────────┐
//  │  Recommended for any real deployment. Railway has a free Postgres add- │
//  │  on; set DATABASE_URL to the connection string it provides. Reports    │
//  │  survive redeploys, across instances, and can be queried/backed up.    │
//  └────────────────────────────────────────────────────────────────────────┘
//  ┌─ JSON file (DATABASE_URL is not set) ──────────────────────────────────┐
//  │  Fine for local dev and testing. NOT fine for Railway — its filesystem │
//  │  is ephemeral, so reports are lost on every redeploy. The original     │
//  │  project plan called for PostgreSQL for exactly this reason.           │
//  └────────────────────────────────────────────────────────────────────────┘

const fs = require('fs');
const path = require('path');

// ─── Helpers ──────────────────────────────────────────────────────────────

function normalize(number) {
  return number.replace(/\D/g, '').slice(-10);
}

// ─── JSON file backend ────────────────────────────────────────────────────

const STORE_PATH = path.join(__dirname, 'scam-numbers.json');

// Simple async mutex: queues writes so concurrent requests don't race on the
// load→mutate→save cycle. The JSON store is intentionally sequential; the
// Postgres backend uses DB-level atomicity instead.
let writeLock = Promise.resolve();

function acquireLock(fn) {
  const next = writeLock.then(fn).catch((err) => {
    console.error('numberStore write error:', err.message);
  });
  writeLock = next.then(() => {}, () => {});
  return next;
}

function jsonLoad() {
  try {
    if (!fs.existsSync(STORE_PATH)) return {};
    const raw = fs.readFileSync(STORE_PATH, 'utf-8');
    return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to load number store, starting fresh:', e.message);
    return {};
  }
}

function jsonSave(data) {
  try {
    fs.writeFileSync(STORE_PATH, JSON.stringify(data, null, 2), 'utf-8');
  } catch (e) {
    console.error('Failed to persist number store:', e.message);
  }
}

const jsonStore = {
  async init() {
    // Nothing to initialise for the JSON backend.
  },

  async reportNumber(number, category) {
    const key = normalize(number);
    if (!key) return null;

    return acquireLock(() => {
      const data = jsonLoad();
      const existing = data[key] || { reportCount: 0, categories: {}, firstReported: Date.now() };

      existing.reportCount += 1;
      existing.lastReported = Date.now();
      if (category) {
        existing.categories[category] = (existing.categories[category] || 0) + 1;
      }

      data[key] = existing;
      jsonSave(data);
      return existing;
    });
  },

  async checkNumber(number) {
    const key = normalize(number);
    if (!key) return null;
    const data = jsonLoad();
    return data[key] || null;
  },

  async listAll(minReports = 1) {
    const data = jsonLoad();
    return Object.entries(data)
      .filter(([, v]) => v.reportCount >= minReports)
      .map(([number, v]) => ({ number, ...v }));
  },
};

// ─── PostgreSQL backend ───────────────────────────────────────────────────

function buildPgStore(connectionString) {
  const { Pool } = require('pg');
  const pool = new Pool({ connectionString, ssl: { rejectUnauthorized: false } });

  return {
    async init() {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS scam_numbers (
          number        TEXT PRIMARY KEY,
          report_count  INTEGER NOT NULL DEFAULT 0,
          categories    JSONB   NOT NULL DEFAULT '{}',
          first_reported BIGINT NOT NULL,
          last_reported  BIGINT NOT NULL
        )
      `);
      console.log('[numberStore] PostgreSQL table ready.');
    },

    async reportNumber(number, category) {
      const key = normalize(number);
      if (!key) return null;

      const now = Date.now();
      const safeCategory = category || null;
      // UPSERT with atomic increment for both total report count and per-category counts.
      const { rows } = await pool.query(
        `INSERT INTO scam_numbers (number, report_count, categories, first_reported, last_reported)
           VALUES ($1, 1, $2, $3, $3)
         ON CONFLICT (number) DO UPDATE SET
           report_count  = scam_numbers.report_count + 1,
           categories    = CASE
                             WHEN $4::text IS NOT NULL THEN
                               jsonb_set(
                                 scam_numbers.categories,
                                 ARRAY[$4::text],
                                 to_jsonb(COALESCE((scam_numbers.categories->>$4::text)::int, 0) + 1)
                               )
                             ELSE scam_numbers.categories
                           END,
           last_reported = $3
         RETURNING *`,
        [key, safeCategory ? JSON.stringify({ [safeCategory]: 1 }) : '{}', now, safeCategory]
      );
      const row = rows[0];
      return {
        reportCount: row.report_count,
        categories: row.categories,
        firstReported: row.first_reported,
        lastReported: row.last_reported,
      };
    },

    async checkNumber(number) {
      const key = normalize(number);
      if (!key) return null;

      const { rows } = await pool.query(
        'SELECT * FROM scam_numbers WHERE number = $1',
        [key]
      );
      if (rows.length === 0) return null;
      const row = rows[0];
      return {
        reportCount: row.report_count,
        categories: row.categories,
        firstReported: row.first_reported,
        lastReported: row.last_reported,
      };
    },

    async listAll(minReports = 1) {
      const { rows } = await pool.query(
        'SELECT * FROM scam_numbers WHERE report_count >= $1 ORDER BY report_count DESC',
        [minReports]
      );
      return rows.map((row) => ({
        number: row.number,
        reportCount: row.report_count,
        categories: row.categories,
        firstReported: row.first_reported,
        lastReported: row.last_reported,
      }));
    },
  };
}

// ─── Export: pick backend based on env ────────────────────────────────────

const store = process.env.DATABASE_URL ? buildPgStore(process.env.DATABASE_URL) : jsonStore;

module.exports = {
  init: () => store.init(),
  reportNumber: (number, category) => store.reportNumber(number, category),
  checkNumber: (number) => store.checkNumber(number),
  listAll: (minReports) => store.listAll(minReports),
  normalize,
  activeStoreName: process.env.DATABASE_URL ? 'postgresql' : 'json-file (local dev only)',
};
