const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { wrap } = require("./wrap.js");

const PORT = process.env.PORT || 10000;
const PAYLOAD_KEY = process.env.KYRRO_PAYLOAD_KEY || "";
const ADMIN_TOKEN = process.env.KYRRO_ADMIN_TOKEN || "";
const REQUIRE_HWID = process.env.KYRRO_REQUIRE_HWID !== "0";

function parseKeys() {
  const out = {};
  try {
    const raw = JSON.parse(process.env.KYRRO_KEYS || "{}");
    for (const k of Object.keys(raw)) out[k.toUpperCase()] = raw[k] || {};
  } catch (e) {
    console.error("KYRRO_KEYS parse error:", e.message);
  }
  return out;
}

const KEYS = parseKeys();
const KEY_OVERLAY = {};
const HWID = {};
const HITS = {};

let INNER = null;
function getInner() {
  if (INNER) return INNER;
  const blob = fs.readFileSync(path.join(__dirname, "payload.enc"), "utf8").trim();
  const buf = Buffer.from(blob, "base64");
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const ct = buf.subarray(28);
  const d = crypto.createDecipheriv("aes-256-gcm", Buffer.from(PAYLOAD_KEY, "hex"), iv);
  d.setAuthTag(tag);
  INNER = Buffer.concat([d.update(ct), d.final()]).toString("utf8");
  return INNER;
}

function record(k) {
  return KEY_OVERLAY[k] || KEYS[k];
}

function throttle(ip) {
  const now = Date.now();
  const w = HITS[ip] || { n: 0, t: now };
  if (now - w.t > 60000) {
    w.n = 0;
    w.t = now;
  }
  w.n++;
  HITS[ip] = w;
  return w.n <= 30;
}

function luaMessage(msg) {
  const safe = String(msg).replace(/["\\\n\r]/g, "");
  return (
    'do local m="[Project Kyrro] ' +
    safe +
    '" warn(m) pcall(function() game:GetService("StarterGui"):SetCore("SendNotification",{Title="Project Kyrro",Text=m,Duration=10}) end) end'
  );
}

function send(res, code, body, type) {
  res.writeHead(code, {
    "content-type": type || "text/plain; charset=utf-8",
    "cache-control": "no-store, max-age=0",
    "x-content-type-options": "nosniff",
  });
  res.end(body);
}

function readJson(req, cb) {
  let data = "";
  req.on("data", (c) => {
    data += c;
    if (data.length > 1e5) req.destroy();
  });
  req.on("end", () => {
    try {
      cb(JSON.parse(data || "{}"));
    } catch (e) {
      cb(null);
    }
  });
}

function handleScript(req, res, url) {
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  if (!throttle(ip)) return send(res, 200, luaMessage("Slow down and try again"));
  const key = (url.searchParams.get("key") || "").trim().toUpperCase();
  const hwid = (url.searchParams.get("hwid") || req.headers["x-kyrro-hwid"] || "").trim();
  const rec = record(key);
  if (!key || !rec) return send(res, 200, luaMessage("Invalid key"));
  if (rec.blacklisted) return send(res, 200, luaMessage("Key blacklisted"));
  if (rec.expires && Date.now() / 1000 > rec.expires) return send(res, 200, luaMessage("Key expired"));
  if (REQUIRE_HWID && !hwid) return send(res, 200, luaMessage("No HWID from executor"));
  if (hwid) {
    const bound = HWID[key];
    if (!bound) HWID[key] = hwid;
    else if (bound !== hwid) return send(res, 200, luaMessage("Key locked to another device. Request a reset."));
  }
  let inner;
  try {
    inner = getInner();
  } catch (e) {
    console.error("payload error:", e.message);
    return send(res, 200, luaMessage("Server payload error"));
  }
  const body = wrap(inner, { keyLen: 32, hwid: hwid });
  console.log(JSON.stringify({ t: Date.now(), ev: "serve", key, hwid: hwid.slice(0, 10), ip }));
  return send(res, 200, body);
}

function requireAdmin(url, body) {
  const tok = (body && body.token) || url.searchParams.get("token") || "";
  return ADMIN_TOKEN && tok === ADMIN_TOKEN;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return send(res, 200, "ok");
  }
  if (req.method === "GET" && url.pathname === "/v1/script") {
    return handleScript(req, res, url);
  }
  if (url.pathname === "/admin/list" && req.method === "GET") {
    if (!requireAdmin(url, null)) return send(res, 403, "forbidden");
    const keys = {};
    for (const k of Object.keys({ ...KEYS, ...KEY_OVERLAY })) keys[k] = record(k);
    return send(res, 200, JSON.stringify({ keys, hwid: HWID }, null, 2), "application/json");
  }
  if (url.pathname === "/admin/resethwid" && req.method === "POST") {
    return readJson(req, (b) => {
      if (!requireAdmin(url, b)) return send(res, 403, "forbidden");
      if (b && b.key) delete HWID[b.key.toUpperCase()];
      return send(res, 200, JSON.stringify({ ok: true }), "application/json");
    });
  }
  if (url.pathname === "/admin/addkey" && req.method === "POST") {
    return readJson(req, (b) => {
      if (!requireAdmin(url, b)) return send(res, 403, "forbidden");
      if (!b || !b.key) return send(res, 400, JSON.stringify({ ok: false }), "application/json");
      KEY_OVERLAY[b.key.toUpperCase()] = { note: b.note || "runtime", expires: b.expires || 0 };
      return send(res, 200, JSON.stringify({ ok: true, key: b.key.toUpperCase() }), "application/json");
    });
  }
  if (url.pathname === "/admin/revoke" && req.method === "POST") {
    return readJson(req, (b) => {
      if (!requireAdmin(url, b)) return send(res, 403, "forbidden");
      if (b && b.key) KEY_OVERLAY[b.key.toUpperCase()] = { blacklisted: true };
      return send(res, 200, JSON.stringify({ ok: true }), "application/json");
    });
  }
  return send(res, 404, "not found");
});

server.listen(PORT, () => console.log("Kyrro edge listening on " + PORT));
