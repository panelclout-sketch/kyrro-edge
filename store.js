const URL = process.env.DATABASE_URL || "";

let pg = null;
let pool = null;
let ready = false;
const mem = { bind: {}, events: [] };

if (URL) {
  try {
    pg = require("pg");
    pool = new pg.Pool({
      connectionString: URL,
      ssl: URL.includes("render.com") ? { rejectUnauthorized: false } : false,
      max: 4,
    });
    pool.on("error", (e) => console.error("pg pool error:", e.message));
  } catch (e) {
    console.error("pg unavailable, using memory store:", e.message);
    pool = null;
  }
}

async function q(text, params) {
  if (!pool) throw new Error("no pool");
  return pool.query(text, params);
}

async function init() {
  if (!pool) {
    console.log("store: in-memory (no DATABASE_URL)");
    return;
  }
  try {
    await q(
      "CREATE TABLE IF NOT EXISTS bindings (key text PRIMARY KEY, hwid text, bound_at bigint, blacklisted boolean DEFAULT false)"
    );
    await q(
      "CREATE TABLE IF NOT EXISTS events (id bigserial PRIMARY KEY, key text, hwid text, ip text, ts bigint)"
    );
    await q("CREATE INDEX IF NOT EXISTS events_key_ts ON events (key, ts)");
    ready = true;
    console.log("store: postgres ready");
  } catch (e) {
    console.error("store init failed, falling back to memory:", e.message);
    pool = null;
  }
}

async function getBinding(key) {
  if (pool) {
    try {
      const r = await q("SELECT hwid, bound_at, blacklisted FROM bindings WHERE key=$1", [key]);
      return r.rows[0] || null;
    } catch (e) {
      console.error("getBinding db error:", e.message);
    }
  }
  return mem.bind[key] || null;
}

async function bind(key, hwid) {
  const now = Math.floor(Date.now() / 1000);
  if (pool) {
    try {
      await q(
        "INSERT INTO bindings (key, hwid, bound_at, blacklisted) VALUES ($1,$2,$3,false) ON CONFLICT (key) DO UPDATE SET hwid=$2, bound_at=$3",
        [key, hwid, now]
      );
      return;
    } catch (e) {
      console.error("bind db error:", e.message);
    }
  }
  mem.bind[key] = { hwid, bound_at: now, blacklisted: false };
}

async function blacklist(key) {
  if (pool) {
    try {
      await q(
        "INSERT INTO bindings (key, blacklisted) VALUES ($1,true) ON CONFLICT (key) DO UPDATE SET blacklisted=true",
        [key]
      );
      return;
    } catch (e) {
      console.error("blacklist db error:", e.message);
    }
  }
  mem.bind[key] = Object.assign(mem.bind[key] || { hwid: null, bound_at: 0 }, { blacklisted: true });
}

async function resetKey(key) {
  if (pool) {
    try {
      await q("DELETE FROM bindings WHERE key=$1", [key]);
      await q("DELETE FROM events WHERE key=$1", [key]);
      return;
    } catch (e) {
      console.error("resetKey db error:", e.message);
    }
  }
  delete mem.bind[key];
  mem.events = mem.events.filter((e) => e.key !== key);
}

async function recordEvent(key, hwid, ip) {
  const now = Math.floor(Date.now() / 1000);
  if (pool) {
    try {
      await q("INSERT INTO events (key, hwid, ip, ts) VALUES ($1,$2,$3,$4)", [key, hwid, ip, now]);
      return;
    } catch (e) {
      console.error("recordEvent db error:", e.message);
    }
  }
  mem.events.push({ key, hwid, ip, ts: now });
  if (mem.events.length > 5000) mem.events.splice(0, 2000);
}

async function distinctCounts(key, windowSec) {
  const since = Math.floor(Date.now() / 1000) - windowSec;
  if (pool) {
    try {
      const r = await q(
        "SELECT COUNT(DISTINCT hwid) AS hwids, COUNT(DISTINCT ip) AS ips FROM events WHERE key=$1 AND ts>=$2",
        [key, since]
      );
      return { hwids: Number(r.rows[0].hwids), ips: Number(r.rows[0].ips) };
    } catch (e) {
      console.error("distinctCounts db error:", e.message);
    }
  }
  const evs = mem.events.filter((e) => e.key === key && e.ts >= since);
  return {
    hwids: new Set(evs.map((e) => e.hwid).filter(Boolean)).size,
    ips: new Set(evs.map((e) => e.ip).filter(Boolean)).size,
  };
}

async function listAll() {
  if (pool) {
    try {
      const r = await q("SELECT key, hwid, bound_at, blacklisted FROM bindings ORDER BY bound_at DESC LIMIT 500");
      return r.rows;
    } catch (e) {
      console.error("listAll db error:", e.message);
    }
  }
  return Object.keys(mem.bind).map((k) => Object.assign({ key: k }, mem.bind[k]));
}

module.exports = { init, getBinding, bind, blacklist, resetKey, recordEvent, distinctCounts, listAll, usingDb: () => !!pool };
