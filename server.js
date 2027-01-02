import express from "express";
import cors from "cors";
import multer from "multer";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import initSqlJs from "sql.js";

// ============================================================
// PeakPanel Web OS v3.0.0 — PeakSMP Lifesteal + Store Backend
// Exact owner-only unified command center:
//  - Hardened owner session auth (ADMIN_KEY -> HttpOnly cookie)
//  - Optional TOTP 2FA (set ADMIN_TOTP_SECRET env var to enable)
//  - Brute-force IP lockout (5 failed attempts -> 15 min lock)
//  - Live Pterodactyl status, ops.json, console & logs/latest.log
//  - Live sql.js reader for /plugins/PeakPanel/peekpanel.db
//    (pp_players, pp_backups, pp_homes, pp_audit, pp_server_events, pp_daily_joins)
//  - Preserves 100% of peaksmp.store webhook endpoints (v2.0.0 hardened)
// ============================================================

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VERSION = "9.0.0";
const PORT = Number(process.env.PORT || 3000);
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").replace(/\/$/, "");
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL || "";
const ACTION_SECRET = process.env.ACTION_SECRET || crypto.randomBytes(24).toString("hex");
const ADMIN_KEY = process.env.ADMIN_KEY || ACTION_SECRET;
const ADMIN_TOTP_SECRET = (process.env.ADMIN_TOTP_SECRET || "").trim().replace(/\s+/g, "").toUpperCase();
const STORE_SECRET = process.env.STORE_SECRET || "";
const SESSION_COOKIE = "pp_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

if (!process.env.ACTION_SECRET) {
  console.warn("[WARN] ACTION_SECRET not set in env — approve links & sessions will reset on restart!");
}

const TEST_MODE = (process.env.TEST_MODE || "false").toLowerCase() === "true";
const TEST_RANK = /^[a-z0-9_-]{1,24}$/.test(process.env.TEST_RANK || "test")
  ? (process.env.TEST_RANK || "test")
  : "test";

const PTERO_URL = (process.env.PTERO_URL || "https://panel.arvyds.cloud").replace(/\/$/, "");
const PTERO_SERVER_ID = process.env.PTERO_SERVER_ID || "91a39e53";
const PTERO_API_KEY = process.env.PTERO_API_KEY || "";

// Strict allowlist of deliverable LuckPerms groups
const RANK_MAP = Object.freeze({
  aurora: "aurora",
  blizzard: "blizzard",
  glacier: "glacier",
  snowflake: "snowflake",
  frostborn: "frostborn",
  r1: "aurora",
  r2: "blizzard",
  r3: "glacier",
  r4: "snowflake",
  r5: "frostborn",
  test: "test",
});
const ALLOWED_RANKS = new Set(Object.values(RANK_MAP));
const CRATE_KEY_HINTS = ["epic key", "mythic key", "spawner key", "legendary key", "peak key", "k1", "k2", "k3", "k4", "k5"];
const ALLOWED_ORIGINS = new Set([
  "https://peaksmp.store",
  "https://www.peaksmp.store",
  "https://mentallyhuzaifa.github.io",
  "https://peak-webhook-approve.onrender.com",
  ...(PUBLIC_BASE_URL ? [PUBLIC_BASE_URL] : []),
]);
const ALLOWED_MIME = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "image/gif"]);

// Bounded in-memory stores
const MAX_ORDERS = 30;
const orders = new Map();
const MAX_APPS = 30;
const applications = [];
const securityEvents = []; // Last 40 login/security events
const loginLocks = new Map(); // ip -> { count, lockedUntil }
const metricsHistory = []; // Rolling telemetry snapshots (up to 48 points)

function recordSecurityEvent(type, ip, detail) {
  securityEvents.unshift({
    type,
    ip,
    detail: String(detail || "").slice(0, 120),
    time: new Date().toLocaleString("en-IN", { timeZone: "Asia/Kolkata", hour12: true }),
    ts: Date.now(),
  });
  if (securityEvents.length > 40) securityEvents.length = 40;
}

function saveOrder(order) {
  orders.set(order.orderId, order);
  while (orders.size > MAX_ORDERS) {
    const oldestKey = orders.keys().next().value;
    orders.delete(oldestKey);
  }
}

function getClientIp(req) {
  return String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown").split(",")[0].trim();
}

// Lightweight per-IP rate limiter
const rateBuckets = new Map();
function makeLimiter(maxReq, windowMs) {
  return (req, res, next) => {
    const ip = getClientIp(req);
    const key = `${req.path}:${ip}`;
    const now = Date.now();
    const list = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
    if (list.length >= maxReq) {
      return res.status(429).json({ ok: false, error: "rate_limited" });
    }
    list.push(now);
    rateBuckets.set(key, list);
    if (rateBuckets.size > 5000) rateBuckets.clear();
    next();
  };
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 4 * 1024 * 1024, files: 3 },
  fileFilter: (_req, file, cb) => {
    const mime = String(file.mimetype || "").toLowerCase();
    if (!ALLOWED_MIME.has(mime)) return cb(null, false);
    cb(null, true);
  },
});

function safeEq(a, b) {
  const ba = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function sanitizeUsername(raw) {
  const s = String(raw || "").trim();
  return /^[a-zA-Z0-9_]{1,16}$|^\.[a-zA-Z0-9_]{1,16}$/.test(s) ? s : null;
}

function sanitizeDuration(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  return /^[1-9][0-9]{0,3}[smhdwMy]$/.test(s) ? s : "";
}

function sanitizeText(raw, maxLen = 120) {
  return String(raw || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, maxLen);
}

function isCrateKeyOrder(itemLabel) {
  const raw = String(itemLabel || "").toLowerCase();
  return CRATE_KEY_HINTS.some((k) => raw.includes(k));
}

function resolveTargetRank(boughtRank) {
  if (TEST_MODE) return TEST_RANK;
  const raw = String(boughtRank || "").toLowerCase().trim();
  if (RANK_MAP[raw]) return RANK_MAP[raw];
  for (const key of ["frostborn", "snowflake", "glacier", "blizzard", "aurora", "test"]) {
    if (raw.includes(key)) return RANK_MAP[key];
  }
  return null;
}

function signAction(orderId, action) {
  return crypto
    .createHmac("sha256", ACTION_SECRET)
    .update(`${orderId}:${action}`)
    .digest("hex")
    .slice(0, 32);
}

function verifySig(orderId, action, sig) {
  return safeEq(sig, signAction(orderId, action));
}

function escHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function setSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
}

// ============================================================
// Owner Session Cookie + Optional TOTP (RFC 6238)
// ============================================================
function parseCookies(req) {
  const out = {};
  const raw = String(req.headers.cookie || "");
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}

function makeSessionToken() {
  const exp = Date.now() + SESSION_TTL_MS;
  const nonce = crypto.randomBytes(12).toString("hex");
  const payload = `${exp}.${nonce}`;
  const sig = crypto.createHmac("sha256", `${ACTION_SECRET}:${ADMIN_KEY}`).update(payload).digest("hex");
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() > exp) return false;
  const expected = crypto.createHmac("sha256", `${ACTION_SECRET}:${ADMIN_KEY}`).update(`${expStr}.${nonce}`).digest("hex");
  return safeEq(sig, expected);
}

function setSessionCookie(res, token, req) {
  const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (isHttps) attrs.push("Secure");
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
}

function base32ToBuffer(base32) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32.replace(/=+$/, "")) {
    const val = alphabet.indexOf(ch);
    if (val === -1) continue;
    bits += val.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function verifyTotp(code, secret) {
  if (!secret) return true;
  const clean = String(code || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  const key = base32ToBuffer(secret);
  const counter = Math.floor(Date.now() / 30000);
  for (const delta of [-1, 0, 1]) {
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter + delta));
    const hmac = crypto.createHmac("sha1", key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const bin = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
    const otp = String(bin % 1000000).padStart(6, "0");
    if (safeEq(otp, clean)) return true;
  }
  return false;
}

function isAuthed(req) {
  const cookies = parseCookies(req);
  if (verifySessionToken(cookies[SESSION_COOKIE])) return true;
  const headerKey = req.get("X-Admin-Key");
  if (headerKey && safeEq(headerKey, ADMIN_KEY)) return true;
  return false;
}

function requirePanelAuth(req, res, next) {
  setSecurityHeaders(res);
  if (isAuthed(req)) return next();
  return res.status(401).json({ ok: false, error: "unauthorized" });
}

// ============================================================
// Discord Webhook & Store Delivery Helpers (unchanged core)
// ============================================================
function webhookCandidates(baseUrl) {
  if (!baseUrl) return [];
  const hosts = [
    baseUrl,
    baseUrl.replace("://discord.com/", "://canary.discord.com/"),
    baseUrl.replace("://discord.com/", "://ptb.discord.com/"),
  ];
  return [...new Set(hosts)];
}

async function sendDiscordPayload(payload, files = []) {
  if (!DISCORD_WEBHOOK_URL) throw new Error("DISCORD_WEBHOOK_URL is not configured");
  const safePayload = {
    ...structuredClone(payload),
    allowed_mentions: { parse: [] },
  };
  const candidates = webhookCandidates(DISCORD_WEBHOOK_URL);
  let lastErr = null;

  for (const url of candidates) {
    try {
      let res;
      if (files && files.length > 0) {
        const fd = new FormData();
        const attached = files.slice(0, 3).map((f, i) => {
          const mime = ALLOWED_MIME.has(String(f.mimetype || "").toLowerCase()) ? f.mimetype : "image/jpeg";
          const ext = mime.includes("png") ? "png" : mime.includes("webp") ? "webp" : mime.includes("gif") ? "gif" : "jpg";
          return { file: f, fname: `screenshot_${i + 1}.${ext}`, mime };
        });
        const p = structuredClone(safePayload);
        p.attachments = attached.map((item, i) => ({ id: i, filename: item.fname }));
        if (p.embeds && p.embeds[0]) {
          p.embeds[0].image = { url: `attachment://${attached[0].fname}` };
        }
        fd.append("payload_json", JSON.stringify(p));
        attached.forEach((item, i) => {
          fd.append(`files[${i}]`, new Blob([item.file.buffer], { type: item.mime }), item.fname);
        });
        res = await fetch(`${url}?wait=true`, {
          method: "POST",
          headers: { "User-Agent": `PeakSMP-Store/${VERSION} (+https://peaksmp.store)` },
          body: fd,
        });
      } else {
        res = await fetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": `PeakSMP-Store/${VERSION} (+https://peaksmp.store)`,
          },
          body: JSON.stringify(safePayload),
        });
      }
      if (res.ok) return { ok: true, endpoint: url };
      const txt = await res.text().catch(() => "");
      const brief = txt.includes("1015") ? "Cloudflare 1015 rate-limited" : txt.slice(0, 180);
      lastErr = new Error(`Discord ${res.status}: ${brief}`);
      if (res.status !== 429 && res.status < 500 && !txt.includes("1015")) break;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("Discord delivery failed");
}

async function pteroRequest(apiPath, opts = {}) {
  if (!PTERO_API_KEY) throw new Error("PTERO_API_KEY missing");
  const res = await fetch(`${PTERO_URL}/api/client/servers/${PTERO_SERVER_ID}${apiPath}`, {
    ...opts,
    headers: {
      Authorization: `Bearer ${PTERO_API_KEY}`,
      Accept: "application/json",
      ...(opts.body ? { "Content-Type": "application/json" } : {}),
      ...(opts.headers || {}),
    },
    signal: AbortSignal.timeout(15000),
  });
  return res;
}

async function sendConsoleCmd(cmd) {
  const clean = String(cmd || "").replace(/[\r\n]/g, "").trim();
  if (!clean || clean.length > 260) throw new Error("Invalid command");
  const res = await pteroRequest("/command", {
    method: "POST",
    body: JSON.stringify({ command: clean }),
  });
  if (!res.ok && res.status !== 204) {
    const errTxt = await res.text().catch(() => "");
    throw new Error(`Pterodactyl API error (${res.status}): ${errTxt.slice(0, 200)}`);
  }
  return clean;
}

async function deliverRank(order) {
  if (!PTERO_API_KEY) throw new Error("PTERO_API_KEY missing");
  if (isCrateKeyOrder(order.itemLabel)) {
    throw new Error("Crate Key order — deliver key manually in-game (no LuckPerms command executed).");
  }
  const targetRank = resolveTargetRank(order.itemLabel || order.rank);
  if (!targetRank || !ALLOWED_RANKS.has(targetRank)) {
    throw new Error(`Rank not in allowlist: ${order.itemLabel}`);
  }
  const safeName = sanitizeUsername(order.username);
  if (!safeName) throw new Error("Invalid Minecraft username");
  const cleanName = safeName.replace(/^\.+/, "");
  const targets = [cleanName, `.${cleanName}`];
  const playerName = safeName.startsWith(".") ? safeName : cleanName;
  const dur = sanitizeDuration(order.duration);

  for (const t of targets) {
    const cmd = dur
      ? `lp user ${t} parent addtemp ${targetRank} ${dur}`
      : `lp user ${t} parent add ${targetRank}`;
    await sendConsoleCmd(cmd);
  }

  const announceMsg = JSON.stringify([
    "",
    { text: "[PeakSMP Store] ", color: "gold", bold: true },
    { text: playerName, color: "white" },
    { text: " ko ", color: "gray" },
    { text: targetRank, color: "green", bold: true },
    { text: " rank mil gayi! (peaksmp.store)", color: "gray" },
  ]);
  await sendConsoleCmd(`tellraw @a ${announceMsg}`).catch(() => {});

  return { playerName, targetRank };
}

function htmlPage(title, color, heading, bodyText) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escHtml(title)}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#060907;color:#f2f7f4;font-family:system-ui,sans-serif;padding:20px}
.card{max-width:440px;width:100%;background:#0d1310;border:1px solid ${escHtml(color)};border-radius:16px;padding:28px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,.6)}
h1{margin:0 0 10px;color:${escHtml(color)};font-size:24px}p{margin:0;color:#9fb2a8;line-height:1.5}</style></head>
<body><div class="card"><h1>${escHtml(heading)}</h1><p>${bodyText}</p></div></body></html>`;
}

// ============================================================
// Live PeakPanel SQLite Reader (sql.js, cached 25s)
// ============================================================
let SQL = null;
let ppCache = { ts: 0, data: null, error: "" };
const PP_CACHE_MS = 25000;

async function getSqlEngine() {
  if (!SQL) {
    SQL = await initSqlJs();
  }
  return SQL;
}

function queryRows(db, sql, params = []) {
  try {
    const stmt = db.prepare(sql);
    stmt.bind(params);
    const rows = [];
    while (stmt.step()) rows.push(stmt.getAsObject());
    stmt.free();
    return rows;
  } catch {
    return [];
  }
}

function queryCount(db, table) {
  try {
    const res = db.exec(`SELECT COUNT(*) AS c FROM ${table}`);
    return res[0]?.values?.[0]?.[0] || 0;
  } catch {
    return 0;
  }
}

async function fetchPeakPanelDb(force = false) {
  const now = Date.now();
  if (!force && ppCache.data && now - ppCache.ts < PP_CACHE_MS) {
    return ppCache.data;
  }
  try {
    const dlRes = await pteroRequest(`/files/download?file=${encodeURIComponent("/plugins/PeakPanel/peekpanel.db")}`);
    if (!dlRes.ok) throw new Error(`Download URL error (${dlRes.status})`);
    const dlJson = await dlRes.json();
    const url = dlJson?.attributes?.url;
    if (!url) throw new Error("Missing download URL");

    const fileRes = await fetch(url, { signal: AbortSignal.timeout(25000) });
    if (!fileRes.ok) throw new Error(`DB fetch error (${fileRes.status})`);
    const buf = new Uint8Array(await fileRes.arrayBuffer());

    const SqlEngine = await getSqlEngine();
    const db = new SqlEngine.Database(buf);

    const players = queryRows(
      db,
      `SELECT uuid, name, first_join, last_join, last_logout, playtime_ms, last_world,
              ROUND(last_x, 1) AS last_x, ROUND(last_y, 1) AS last_y, ROUND(last_z, 1) AS last_z,
              kills, deaths, blocks_mined, mobs_killed, last_hearts, last_xp
       FROM pp_players ORDER BY last_join DESC LIMIT 120`
    );

    const audit = queryRows(
      db,
      `SELECT id, actor_name, is_op, category, target, details, timestamp_ms, ist_time
       FROM pp_audit ORDER BY timestamp_ms DESC LIMIT 200`
    );

    const backups = queryRows(
      db,
      `SELECT id, uuid, player_name, type, timestamp_ms, ist_time, reason, killer, world,
              ROUND(x, 1) AS x, ROUND(y, 1) AS y, ROUND(z, 1) AS z,
              xp_level, item_count, restored, restored_by, restored_at
       FROM pp_backups ORDER BY timestamp_ms DESC LIMIT 180`
    );

    const homes = queryRows(
      db,
      `SELECT h.uuid, h.name, h.world, ROUND(h.x, 1) AS x, ROUND(h.y, 1) AS y, ROUND(h.z, 1) AS z,
              p.name AS player_name
       FROM pp_homes h LEFT JOIN pp_players p ON p.uuid = h.uuid LIMIT 150`
    );

    const serverEvents = queryRows(
      db,
      `SELECT id, event_type, ist_time, uptime_ms, details FROM pp_server_events ORDER BY timestamp_ms DESC LIMIT 40`
    );

    const counts = {
      players: queryCount(db, "pp_players"),
      backups: queryCount(db, "pp_backups"),
      homes: queryCount(db, "pp_homes"),
      audit: queryCount(db, "pp_audit"),
      events: queryCount(db, "pp_server_events"),
      daily_joins: queryCount(db, "pp_daily_joins"),
    };

    const categories = {};
    for (const row of audit) {
      const cat = String(row.category || "OTHER");
      categories[cat] = (categories[cat] || 0) + 1;
    }

    db.close();

    const data = { ok: true, syncedAt: new Date().toISOString(), counts, categories, players, audit, backups, homes, serverEvents };
    ppCache = { ts: now, data, error: "" };
    return data;
  } catch (err) {
    ppCache.error = err.message;
    if (ppCache.data) return { ...ppCache.data, stale: true, error: err.message };
    return {
      ok: false,
      error: err.message,
      counts: { players: 0, backups: 0, homes: 0, audit: 0, events: 0, daily_joins: 0 },
      categories: {},
      players: [],
      audit: [],
      backups: [],
      homes: [],
      serverEvents: [],
    };
  }
}

async function fetchOpsList() {
  try {
    const res = await pteroRequest(`/files/contents?file=${encodeURIComponent("/ops.json")}`);
    if (!res.ok) return [];
    const text = await res.text();
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function fetchLatestLog(maxLines = 180) {
  try {
    const res = await pteroRequest(`/files/contents?file=${encodeURIComponent("/logs/latest.log")}`);
    if (!res.ok) return { lines: [], onlineEstimate: [] };
    const text = await res.text();
    const allLines = text.split(/\r?\n/).filter(Boolean);
    const tail = allLines.slice(-maxLines);

    // Estimate currently online players from join/leave log lines
    const online = new Set();
    for (const line of allLines) {
      const joinM = line.match(/]:\s+([a-zA-Z0-9_.]{1,18})\s+joined the game/i);
      if (joinM) online.add(joinM[1]);
      const leftM = line.match(/]:\s+([a-zA-Z0-9_.]{1,18})\s+left the game/i);
      if (leftM) online.delete(leftM[1]);
      const listM = line.match(/online:\s*(.*)$/i);
      if (listM && line.includes("There are")) {
        online.clear();
        const names = listM[1].split(",").map((s) => s.trim()).filter((s) => /^[a-zA-Z0-9_.]{1,18}$/.test(s));
        names.forEach((n) => online.add(n));
      }
    }
    return { lines: tail, onlineEstimate: [...online] };
  } catch {
    return { lines: [], onlineEstimate: [] };
  }
}

// ============================================================
// Express App
// ============================================================
const app = express();
app.disable("x-powered-by");
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.has(origin)) return cb(null, true);
    try {
      const host = new URL(origin).hostname;
      if (host.endsWith(".onrender.com") || host === "localhost" || host === "127.0.0.1") {
        return cb(null, true);
      }
    } catch {}
    return cb(null, false);
  },
  methods: ["GET", "POST", "PUT", "DELETE"],
  credentials: true,
}));
app.use(express.json({ limit: "2mb" }));

// Public health check
app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "PeakPanelWebOS",
    version: VERSION,
    test_mode: TEST_MODE,
    test_rank: TEST_RANK,
    ranks_allowlist: [...ALLOWED_RANKS],
    webhook_configured: Boolean(DISCORD_WEBHOOK_URL),
    ptero_configured: Boolean(PTERO_API_KEY),
    totp_enabled: Boolean(ADMIN_TOTP_SECRET),
    orders_stored: orders.size,
  });
});

// Serve the sleek owner dashboard at /, /admin, /panel
const indexHtmlPath = path.join(__dirname, "public", "index.html");
app.get("/manifest.json", (_req, res) => {
  res.setHeader("Content-Type", "application/manifest+json");
  res.json({
    name: "PKSMP Panel",
    short_name: "PKSMP Panel",
    description: "PeakSMP Lifesteal Owner Command Center",
    start_url: "/panel",
    scope: "/",
    display: "standalone",
    orientation: "any",
    background_color: "#040812",
    theme_color: "#0ea5e9",
    icons: [
      { src: "/logo.png?v=81", sizes: "256x256", type: "image/png", purpose: "any maskable" }
    ]
  });
});

app.get("/logo.png", (_req, res) => {
  res.setHeader("Cache-Control", "public, max-age=86400");
  res.sendFile(path.join(__dirname, "public", "logo.png"));
});

app.get("/icon.svg", (_req, res) => {
  res.setHeader("Content-Type", "image/svg+xml");
  res.setHeader("Cache-Control", "public, max-age=86400");
  res.send(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#34d399"/><stop offset="100%" stop-color="#059669"/></linearGradient></defs><rect width="512" height="512" rx="112" fill="#060907"/><rect x="44" y="44" width="424" height="424" rx="92" fill="url(#g)"/><text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" font-family="Arial,sans-serif" font-weight="800" font-size="250" fill="#04130c">P</text></svg>`);
});

app.get("/sw.js", (_req, res) => {
  res.setHeader("Content-Type", "application/javascript");
  res.setHeader("Cache-Control", "no-store");
  res.send(`
// PKSMP Panel SW v8.1.0
self.addEventListener("install", (e) => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.map((k) => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET" || e.request.url.includes("/api/")) return;
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const c of list) { if ("focus" in c) return c.focus(); }
      if (self.clients.openWindow) return self.clients.openWindow("/panel");
    })
  );
});
`);
});

for (const route of ["/", "/admin", "/panel"]) {
  app.get(route, (req, res) => {
    setSecurityHeaders(res);
    // Support legacy ?key= auto-login silently (then redirects cleanly to strip key from URL!)
    if (req.query.key && safeEq(req.query.key, ADMIN_KEY) && !ADMIN_TOTP_SECRET) {
      setSessionCookie(res, makeSessionToken(), req);
      recordSecurityEvent("login_key_link", getClientIp(req), "Auto-upgraded ?key= to HttpOnly cookie");
      return res.redirect(route === "/" ? "/panel" : route);
    }
    res.sendFile(indexHtmlPath);
  });
}

// Auth Endpoints
app.get("/api/panel/me", (req, res) => {
  setSecurityHeaders(res);
  res.json({
    ok: true,
    authenticated: isAuthed(req),
    totpRequired: Boolean(ADMIN_TOTP_SECRET),
    version: VERSION,
    serverId: PTERO_SERVER_ID,
    serverIp: "pksmp.lol:25579",
  });
});

app.post("/api/panel/login", makeLimiter(15, 15 * 60 * 1000), (req, res) => {
  setSecurityHeaders(res);
  const ip = getClientIp(req);
  const now = Date.now();
  const lock = loginLocks.get(ip);
  if (lock && lock.lockedUntil > now) {
    const mins = Math.ceil((lock.lockedUntil - now) / 60000);
    recordSecurityEvent("login_blocked", ip, `Locked out (${mins}m left)`);
    return res.status(429).json({ ok: false, error: `Locked for ${mins} minute(s) due to failed attempts.` });
  }

  const key = String(req.body?.key || "").trim();
  const totp = String(req.body?.totp || "").trim();

  if (!key || !safeEq(key, ADMIN_KEY)) {
    const count = (lock?.count || 0) + 1;
    const lockedUntil = count >= 5 ? now + 15 * 60 * 1000 : 0;
    loginLocks.set(ip, { count, lockedUntil });
    recordSecurityEvent("login_failed", ip, `Bad password (attempt ${count}/5)`);
    return res.status(403).json({ ok: false, error: count >= 5 ? "Too many attempts. IP locked 15 min." : `Wrong key (${count}/5 attempts).` });
  }

  if (ADMIN_TOTP_SECRET && !verifyTotp(totp, ADMIN_TOTP_SECRET)) {
    const count = (lock?.count || 0) + 1;
    const lockedUntil = count >= 5 ? now + 15 * 60 * 1000 : 0;
    loginLocks.set(ip, { count, lockedUntil });
    recordSecurityEvent("totp_failed", ip, `Invalid 2FA code (${count}/5)`);
    return res.status(403).json({ ok: false, error: "Invalid 6-digit 2FA code." });
  }

  loginLocks.delete(ip);
  setSessionCookie(res, makeSessionToken(), req);
  recordSecurityEvent("login_ok", ip, "Owner signed in");
  return res.json({ ok: true });
});

app.post("/api/panel/logout", (req, res) => {
  setSecurityHeaders(res);
  clearSessionCookie(res);
  recordSecurityEvent("logout", getClientIp(req), "Owner signed out");
  res.json({ ok: true });
});

// Protected Dashboard Telemetry Overview
app.get("/api/panel/overview", requirePanelAuth, async (_req, res) => {
  try {
    const [resApi, ops, logInfo, ppData] = await Promise.all([
      pteroRequest("/resources").then((r) => (r.ok ? r.json() : null)).catch(() => null),
      fetchOpsList(),
      fetchLatestLog(120),
      fetchPeakPanelDb(false),
    ]);

    const attr = resApi?.attributes || {};
    const resources = attr.resources || {};
    const state = attr.current_state || "unknown";
    const ramUsedGb = Number(((resources.memory_bytes || 0) / 1073741824).toFixed(2));
    const diskUsedGb = Number(((resources.disk_bytes || 0) / 1073741824).toFixed(2));
    const cpuPct = Number((resources.cpu_absolute || 0).toFixed(1));
    const uptimeSec = Math.floor((resources.uptime || 0) / 1000);

    // Record live metric point for sparkline
    const nowLabel = new Date().toLocaleTimeString("en-IN", { timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", hour12: false });
    metricsHistory.push({ label: nowLabel, cpu: cpuPct, ram: ramUsedGb, players: logInfo.onlineEstimate.length });
    if (metricsHistory.length > 36) metricsHistory.shift();

    const pendingOrders = [...orders.values()].filter((o) => o.status === "pending").length;

    res.json({
      ok: true,
      server: {
        name: "PeakSMP Lifesteal",
        id: PTERO_SERVER_ID,
        ip: "pksmp.lol:25579",
        node: "Quantum - AMD Ryzen 9 5900X",
        sftpHost: "sgryzen1.arvyds.cloud:2022",
        sftpUser: "huzaifaaxis.91a39e53",
        state,
        ramUsedGb,
        ramLimitGb: 16,
        cpuPct,
        cpuLimitPct: 500,
        diskUsedGb,
        diskLimitGb: 80,
        uptimeSec,
        netRxMb: Number(((resources.network_rx_bytes || 0) / 1048576).toFixed(1)),
        netTxMb: Number(((resources.network_tx_bytes || 0) / 1048576).toFixed(1)),
      },
      onlinePlayers: logInfo.onlineEstimate,
      ops,
      counts: ppData.counts,
      pendingOrders,
      totalOrders: orders.size,
      newApps: applications.filter((a) => a.status === "new").length,
      history: metricsHistory,
      recentAudit: (ppData.audit || []).slice(0, 8),
      recentEvents: (ppData.serverEvents || []).slice(0, 6),
      logsTail: logInfo.lines.slice(-60),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Full PeakPanel SQLite data (cached 25s, ?force=1 refreshes)
app.get("/api/panel/peakpanel", requirePanelAuth, async (req, res) => {
  const force = req.query.force === "1";
  const data = await fetchPeakPanelDb(force);
  res.json(data);
});

// Live Console Logs
app.get("/api/panel/logs", requirePanelAuth, async (req, res) => {
  const lines = Math.min(400, Math.max(40, Number(req.query.lines || 180)));
  const data = await fetchLatestLog(lines);
  res.json({ ok: true, ...data });
});

// Send Console Command
app.post("/api/panel/command", requirePanelAuth, makeLimiter(40, 60 * 1000), async (req, res) => {
  try {
    const cmd = await sendConsoleCmd(req.body?.command);
    recordSecurityEvent("console_cmd", getClientIp(req), `/${cmd.slice(0, 80)}`);
    res.json({ ok: true, command: cmd });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

// Power Signals (start, stop, restart)
app.post("/api/panel/power", requirePanelAuth, makeLimiter(10, 60 * 1000), async (req, res) => {
  const signal = String(req.body?.signal || "").toLowerCase();
  if (!["start", "stop", "restart", "kill"].includes(signal)) {
    return res.status(400).json({ ok: false, error: "Invalid signal" });
  }
  try {
    const r = await pteroRequest("/power", {
      method: "POST",
      body: JSON.stringify({ signal }),
    });
    if (!r.ok && r.status !== 204) throw new Error(`Power API error (${r.status})`);
    recordSecurityEvent("power_signal", getClientIp(req), signal.toUpperCase());
    res.json({ ok: true, signal });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Quick Player Action (kick, ban, unban, op, deop, heal, rank)
app.post("/api/panel/player-action", requirePanelAuth, makeLimiter(30, 60 * 1000), async (req, res) => {
  const player = sanitizeUsername(req.body?.player);
  const action = String(req.body?.action || "").toLowerCase();
  const value = sanitizeText(req.body?.value || "", 64);
  if (!player) return res.status(400).json({ ok: false, error: "Invalid player username" });

  let cmd = "";
  if (action === "kick") cmd = `kick ${player} ${value || "Removed by PeakSMP Owner"}`;
  else if (action === "ban") cmd = `ban ${player} ${value || "Banned by PeakSMP Owner"}`;
  else if (action === "unban") cmd = `pardon ${player}`;
  else if (action === "op") cmd = `op ${player}`;
  else if (action === "deop") cmd = `deop ${player}`;
  else if (action === "heal") cmd = `heal ${player}`;
  else if (action === "rank") {
    const r = RANK_MAP[String(value).toLowerCase()];
    if (!r) return res.status(400).json({ ok: false, error: "Invalid rank" });
    cmd = `lp user ${player} parent add ${r}`;
  } else if (action === "whitelist-add") {
    cmd = `whitelist add ${player}`;
  } else if (action === "whitelist-remove") {
    cmd = `whitelist remove ${player}`;
  } else if (action === "gm") {
    const mode = ["survival", "creative", "adventure", "spectator"].includes(String(value).toLowerCase())
      ? String(value).toLowerCase() : "survival";
    cmd = `gamemode ${mode} ${player}`;
  } else if (action === "tp-spawn") {
    cmd = `spawn ${player}`;
  } else {
    return res.status(400).json({ ok: false, error: "Unsupported action" });
  }

  try {
    await sendConsoleCmd(cmd);
    recordSecurityEvent("player_action", getClientIp(req), `${action} -> ${player}`);
    res.json({ ok: true, command: cmd });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Protected Store Orders list for the dashboard
app.get("/api/panel/orders", requirePanelAuth, (req, res) => {
  const list = [...orders.values()].reverse().map((o) => ({
    orderId: o.orderId,
    username: o.username,
    itemLabel: o.itemLabel,
    targetPreview: o.targetPreview,
    discord: o.discord,
    payTime: o.payTime,
    payerName: o.payerName,
    notes: o.notes,
    amount: o.amount,
    utr: o.utr,
    duration: o.duration,
    status: o.status,
    discordSent: o.discordSent,
    discordError: o.discordError,
    createdAt: o.createdAt,
    shotCount: (o.screenshots || []).length,
  }));
  res.json({
    ok: true,
    testMode: TEST_MODE,
    testRank: TEST_RANK,
    maxOrders: MAX_ORDERS,
    orders: list,
  });
});

// Direct Approve / Reject from Dashboard (cookie-authenticated)
app.post("/api/panel/orders/:id/:action", requirePanelAuth, async (req, res) => {
  const order = orders.get(req.params.id);
  const action = String(req.params.action || "").toLowerCase();
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });
  if (action !== "approve" && action !== "reject") return res.status(400).json({ ok: false, error: "Invalid action" });
  if (order.status !== "pending") return res.status(409).json({ ok: false, error: `Already ${order.status}` });

  if (action === "reject") {
    order.status = "rejected";
    recordSecurityEvent("order_reject", getClientIp(req), `${order.orderId} (${order.username})`);
    return res.json({ ok: true, status: "rejected" });
  }

  try {
    const result = await deliverRank(order);
    order.status = "approved";
    recordSecurityEvent("order_approve", getClientIp(req), `${order.orderId}: ${result.playerName} -> ${result.targetRank}`);
    return res.json({ ok: true, status: "approved", ...result });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

// ============================================================
// Full File Manager API (Pterodactyl Client API)
// ============================================================
function sanitizeRemotePath(p, fallback = "/") {
  let s = String(p || fallback).replace(/\\/g, "/").replace(/\0/g, "").trim();
  if (!s.startsWith("/")) s = "/" + s;
  s = s.replace(/\/+/g, "/");
  // Prevent simple traversal
  const parts = [];
  for (const seg of s.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") parts.pop();
    else parts.push(seg);
  }
  return "/" + parts.join("/");
}

app.get("/api/panel/files/list", requirePanelAuth, async (req, res) => {
  try {
    const dir = sanitizeRemotePath(req.query.dir || "/");
    const r = await pteroRequest(`/files/list?directory=${encodeURIComponent(dir)}`);
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `List failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    const json = await r.json();
    const items = (json.data || []).map((entry) => {
      const a = entry.attributes || {};
      return {
        name: a.name,
        mode: a.mode,
        size: a.size || 0,
        isFile: Boolean(a.is_file),
        isSymlink: Boolean(a.is_symlink),
        mimetype: a.mimetype || "",
        modifiedAt: a.modified_at || "",
      };
    });
    // Folders first, then alphabetical
    items.sort((x, y) => {
      if (x.isFile !== y.isFile) return x.isFile ? 1 : -1;
      return String(x.name || "").localeCompare(String(y.name || ""));
    });
    res.json({ ok: true, dir, items });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/panel/files/read", requirePanelAuth, async (req, res) => {
  try {
    const file = sanitizeRemotePath(req.query.file || "");
    if (file === "/") return res.status(400).json({ ok: false, error: "Invalid file path" });
    const r = await pteroRequest(`/files/contents?file=${encodeURIComponent(file)}`);
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Read failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    const content = await r.text();
    res.json({ ok: true, file, content });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/files/write", requirePanelAuth, makeLimiter(30, 60 * 1000), async (req, res) => {
  try {
    const file = sanitizeRemotePath(req.body?.file || "");
    const content = typeof req.body?.content === "string" ? req.body.content : "";
    if (file === "/") return res.status(400).json({ ok: false, error: "Invalid file path" });
    const r = await pteroRequest(`/files/write?file=${encodeURIComponent(file)}`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: content,
    });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Save failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("file_write", getClientIp(req), file);
    res.json({ ok: true, file });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/files/mkdir", requirePanelAuth, makeLimiter(20, 60 * 1000), async (req, res) => {
  try {
    const root = sanitizeRemotePath(req.body?.root || "/");
    const name = String(req.body?.name || "").replace(/[\/\0]/g, "").trim();
    if (!name) return res.status(400).json({ ok: false, error: "Folder name required" });
    const r = await pteroRequest("/files/create-folder", {
      method: "POST",
      body: JSON.stringify({ root, name }),
    });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Mkdir failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("file_mkdir", getClientIp(req), `${root}/${name}`);
    res.json({ ok: true, root, name });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/files/rename", requirePanelAuth, makeLimiter(20, 60 * 1000), async (req, res) => {
  try {
    const root = sanitizeRemotePath(req.body?.root || "/");
    const from = String(req.body?.from || "").trim();
    const to = String(req.body?.to || "").trim();
    if (!from || !to) return res.status(400).json({ ok: false, error: "Both from and to names required" });
    const r = await pteroRequest("/files/rename", {
      method: "PUT",
      body: JSON.stringify({ root, files: [{ from, to }] }),
    });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Rename failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("file_rename", getClientIp(req), `${root}: ${from} -> ${to}`);
    res.json({ ok: true, root, from, to });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/files/delete", requirePanelAuth, makeLimiter(20, 60 * 1000), async (req, res) => {
  try {
    const root = sanitizeRemotePath(req.body?.root || "/");
    const files = Array.isArray(req.body?.files) ? req.body.files.map((x) => String(x || "").trim()).filter(Boolean) : [];
    if (!files.length) return res.status(400).json({ ok: false, error: "No files specified" });
    const r = await pteroRequest("/files/delete", {
      method: "POST",
      body: JSON.stringify({ root, files }),
    });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Delete failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("file_delete", getClientIp(req), `${root}: ${files.join(", ").slice(0, 80)}`);
    res.json({ ok: true, root, files });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ============================================================
// Network Allocations / Ports Manager API
// ============================================================
app.get("/api/panel/allocations", requirePanelAuth, async (_req, res) => {
  try {
    const r = await pteroRequest("/network/allocations");
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Allocations error (${r.status}): ${txt.slice(0, 160)}` });
    }
    const json = await r.json();
    const list = (json.data || []).map((entry) => {
      const a = entry.attributes || {};
      return {
        id: a.id,
        ip: a.ip,
        ipAlias: a.ip_alias || "",
        port: a.port,
        notes: a.notes || "",
        isDefault: Boolean(a.is_default),
      };
    });
    res.json({ ok: true, allocations: list });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/allocations", requirePanelAuth, makeLimiter(10, 60 * 1000), async (req, res) => {
  try {
    const r = await pteroRequest("/network/allocations", { method: "POST" });
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Host denied/failed (${r.status}): ${txt.slice(0, 180)}` });
    }
    const json = await r.json().catch(() => ({}));
    recordSecurityEvent("alloc_create", getClientIp(req), "Created new port allocation");
    res.json({ ok: true, allocation: json.attributes || null });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/allocations/:id/primary", requirePanelAuth, async (req, res) => {
  try {
    const id = String(req.params.id || "").replace(/\D/g, "");
    if (!id) return res.status(400).json({ ok: false, error: "Invalid allocation id" });
    const r = await pteroRequest(`/network/allocations/${id}/primary`, { method: "POST" });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Primary set failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("alloc_primary", getClientIp(req), `Allocation #${id} set primary`);
    res.json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/allocations/:id/notes", requirePanelAuth, async (req, res) => {
  try {
    const id = String(req.params.id || "").replace(/\D/g, "");
    const notes = sanitizeText(req.body?.notes || "", 160);
    if (!id) return res.status(400).json({ ok: false, error: "Invalid allocation id" });
    const r = await pteroRequest(`/network/allocations/${id}`, {
      method: "POST",
      body: JSON.stringify({ notes }),
    });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Note update failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    res.json({ ok: true, id, notes });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.delete("/api/panel/allocations/:id", requirePanelAuth, async (req, res) => {
  try {
    const id = String(req.params.id || "").replace(/\D/g, "");
    if (!id) return res.status(400).json({ ok: false, error: "Invalid allocation id" });
    const r = await pteroRequest(`/network/allocations/${id}`, { method: "DELETE" });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Delete failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("alloc_delete", getClientIp(req), `Deleted allocation #${id}`);
    res.json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ============================================================
// A-to-Z Player Lists (Banned Players, Banned IPs, Whitelist, OPs, Usercache)
// ============================================================
async function readRemoteJson(remotePath, fallback = []) {
  try {
    const r = await pteroRequest(`/files/contents?file=${encodeURIComponent(remotePath)}`);
    if (!r.ok) return fallback;
    const text = await r.text();
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : fallback;
  } catch {
    return fallback;
  }
}

app.get("/api/panel/lists", requirePanelAuth, async (_req, res) => {
  try {
    const [ops, bannedPlayers, bannedIps, whitelist, usercache, logInfo] = await Promise.all([
      readRemoteJson("/ops.json", []),
      readRemoteJson("/banned-players.json", []),
      readRemoteJson("/banned-ips.json", []),
      readRemoteJson("/whitelist.json", []),
      readRemoteJson("/usercache.json", []),
      fetchLatestLog(120),
    ]);
    res.json({
      ok: true,
      online: logInfo.onlineEstimate || [],
      ops,
      bannedPlayers,
      bannedIps,
      whitelist,
      usercache: usercache.slice(0, 120),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/ip-action", requirePanelAuth, makeLimiter(20, 60 * 1000), async (req, res) => {
  const ip = String(req.body?.ip || "").trim();
  const action = String(req.body?.action || "").toLowerCase();
  if (!/^[0-9a-fA-F.:]{3,45}$/.test(ip)) {
    return res.status(400).json({ ok: false, error: "Invalid IP address" });
  }
  const cmd = action === "unban" ? `pardon-ip ${ip}` : action === "ban" ? `ban-ip ${ip}` : "";
  if (!cmd) return res.status(400).json({ ok: false, error: "Invalid IP action" });
  try {
    await sendConsoleCmd(cmd);
    recordSecurityEvent("ip_action", getClientIp(req), `${action} -> ${ip}`);
    res.json({ ok: true, command: cmd });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ============================================================
// Server Backups (Pterodactyl Client API)
// ============================================================
app.get("/api/panel/server-backups", requirePanelAuth, async (_req, res) => {
  try {
    const r = await pteroRequest("/backups");
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Backups error (${r.status}): ${txt.slice(0, 160)}` });
    }
    const json = await r.json();
    const backups = (json.data || []).map((b) => {
      const a = b.attributes || {};
      return {
        uuid: a.uuid,
        name: a.name,
        bytes: a.bytes || 0,
        isSuccessful: Boolean(a.is_successful),
        isLocked: Boolean(a.is_locked),
        createdAt: a.created_at || "",
        completedAt: a.completed_at || "",
      };
    });
    res.json({ ok: true, backups, limit: json.meta?.backup_count ?? null });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/server-backups", requirePanelAuth, makeLimiter(5, 5 * 60 * 1000), async (req, res) => {
  try {
    const name = sanitizeText(req.body?.name || `PeakPanel-${new Date().toISOString().slice(0,16).replace("T","-")}`, 64);
    const r = await pteroRequest("/backups", {
      method: "POST",
      body: JSON.stringify({ name, is_locked: false }),
    });
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Create backup failed (${r.status}): ${txt.slice(0, 180)}` });
    }
    const json = await r.json().catch(() => ({}));
    recordSecurityEvent("backup_create", getClientIp(req), name);
    res.json({ ok: true, backup: json.attributes || null });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Backup Download URL, Restore, Lock Toggle & Delete
app.get("/api/panel/server-backups/:uuid/download", requirePanelAuth, async (req, res) => {
  try {
    const uuid = String(req.params.uuid || "").replace(/[^a-zA-Z0-9-]/g, "");
    if (!uuid) return res.status(400).json({ ok: false, error: "Invalid backup UUID" });
    const r = await pteroRequest(`/backups/${uuid}/download`);
    if (!r.ok) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Download URL error (${r.status}): ${txt.slice(0, 160)}` });
    }
    const json = await r.json();
    const url = json?.attributes?.url;
    if (!url) return res.status(404).json({ ok: false, error: "Missing download URL" });
    recordSecurityEvent("backup_download", getClientIp(req), uuid);
    res.json({ ok: true, url });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/server-backups/:uuid/restore", requirePanelAuth, makeLimiter(5, 5 * 60 * 1000), async (req, res) => {
  try {
    const uuid = String(req.params.uuid || "").replace(/[^a-zA-Z0-9-]/g, "");
    const truncate = Boolean(req.body?.truncate);
    if (!uuid) return res.status(400).json({ ok: false, error: "Invalid backup UUID" });
    const r = await pteroRequest(`/backups/${uuid}/restore`, {
      method: "POST",
      body: JSON.stringify({ truncate }),
    });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Restore failed (${r.status}): ${txt.slice(0, 180)}` });
    }
    recordSecurityEvent("backup_restore", getClientIp(req), `${uuid} (truncate=${truncate})`);
    res.json({ ok: true, uuid, truncate });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/panel/server-backups/:uuid/lock", requirePanelAuth, async (req, res) => {
  try {
    const uuid = String(req.params.uuid || "").replace(/[^a-zA-Z0-9-]/g, "");
    if (!uuid) return res.status(400).json({ ok: false, error: "Invalid backup UUID" });
    const r = await pteroRequest(`/backups/${uuid}/lock`, { method: "POST" });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Lock toggle failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("backup_lock", getClientIp(req), uuid);
    res.json({ ok: true, uuid });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.delete("/api/panel/server-backups/:uuid", requirePanelAuth, async (req, res) => {
  try {
    const uuid = String(req.params.uuid || "").replace(/[^a-zA-Z0-9-]/g, "");
    if (!uuid) return res.status(400).json({ ok: false, error: "Invalid backup UUID" });
    const r = await pteroRequest(`/backups/${uuid}`, { method: "DELETE" });
    if (!r.ok && r.status !== 204) {
      const txt = await r.text().catch(() => "");
      return res.status(r.status).json({ ok: false, error: `Delete failed (${r.status}): ${txt.slice(0, 160)}` });
    }
    recordSecurityEvent("backup_delete", getClientIp(req), uuid);
    res.json({ ok: true, uuid });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ============================================================
// Real-Time Live Console Stream (SSE)
// ============================================================
app.get("/api/panel/console/stream", requirePanelAuth, async (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders?.();

  let closed = false;
  let lastSnapshot = "";
  let busy = false;

  const pushLines = async () => {
    if (closed || busy) return;
    busy = true;
    try {
      const info = await fetchLatestLog(220);
      const key = `${info.lines.length}|${info.lines[info.lines.length - 1] || ""}`;
      if (key !== lastSnapshot) {
        lastSnapshot = key;
        res.write(`data: ${JSON.stringify({ ok: true, lines: info.lines, online: info.onlineEstimate })}\n\n`);
      } else {
        res.write(": ping\n\n");
      }
    } catch {
      res.write(": err\n\n");
    } finally {
      busy = false;
    }
  };

  await pushLines();
  const timer = setInterval(pushLines, 500);
  req.on("close", () => {
    closed = true;
    clearInterval(timer);
  });
});

// ============================================================
// Staff Applications Inbox (peaksmp.store /api/apply)
// ============================================================
app.get("/api/panel/applications", requirePanelAuth, (_req, res) => {
  res.json({ ok: true, applications });
});

app.post("/api/panel/applications/:id/review", requirePanelAuth, (req, res) => {
  const item = applications.find((a) => a.id === req.params.id);
  if (!item) return res.status(404).json({ ok: false, error: "Application not found" });
  item.status = item.status === "reviewed" ? "new" : "reviewed";
  res.json({ ok: true, status: item.status });
});

app.delete("/api/panel/applications/:id", requirePanelAuth, (req, res) => {
  const idx = applications.findIndex((a) => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ ok: false, error: "Application not found" });
  applications.splice(idx, 1);
  res.json({ ok: true });
});

// Security audit log endpoint
app.get("/api/panel/security", requirePanelAuth, (_req, res) => {
  res.json({
    ok: true,
    version: VERSION,
    totpEnabled: Boolean(ADMIN_TOTP_SECRET),
    activeLocks: [...loginLocks.entries()].filter(([, v]) => v.lockedUntil > Date.now()).length,
    events: securityEvents,
  });
});

// Screenshot route (works with session cookie OR legacy ?key=)
app.get("/admin/shot/:id/:idx", (req, res) => {
  setSecurityHeaders(res);
  if (!isAuthed(req) && !safeEq(req.query.key, ADMIN_KEY)) return res.status(403).send("Forbidden");
  const order = orders.get(req.params.id);
  const idx = Number(req.params.idx);
  if (!order || !order.screenshots || !order.screenshots[idx]) return res.status(404).send("Not found");
  const s = order.screenshots[idx];
  res.setHeader("Content-Type", ALLOWED_MIME.has(s.mime) ? s.mime : "image/jpeg");
  res.send(s.buffer);
});

// ============================================================
// Public peaksmp.store Webhook Endpoints (100% preserved)
// ============================================================
app.post("/api/order", makeLimiter(6, 15 * 60 * 1000), upload.any(), async (req, res) => {
  try {
    if (STORE_SECRET && !safeEq(req.get("X-Store-Secret"), STORE_SECRET)) {
      return res.status(401).json({ ok: false, error: "unauthorized" });
    }

    const body = req.body || {};
    const username = sanitizeUsername(body.username || body.player || body.ign);
    const itemLabel = sanitizeText(body.item || body.rank || "Store Item", 120);
    if (!username) return res.status(400).json({ ok: false, error: "invalid_username" });

    const orderId = `PK-${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
    const files = (Array.isArray(req.files) ? req.files : []).slice(0, 3);
    const targetRank = isCrateKeyOrder(itemLabel) ? "crate_key_manual" : (resolveTargetRank(itemLabel) || "unknown_manual");

    const order = {
      orderId,
      username,
      itemLabel,
      rank: itemLabel,
      targetPreview: TEST_MODE ? `${TEST_RANK} (TEST MODE)` : targetRank,
      discord: sanitizeText(body.discord || "Not provided", 64),
      payTime: sanitizeText(body.pay_time || body.payTime || "Not provided", 64),
      payerName: sanitizeText(body.payer_name || body.payerName || "Not provided", 64),
      ip: getClientIp(req),
      notes: sanitizeText(body.notes || "None", 350),
      amount: sanitizeText(body.amount || "", 32),
      utr: sanitizeText(body.utr || "", 64),
      platform: sanitizeText(body.platform || "auto", 16).toLowerCase(),
      duration: sanitizeDuration(body.duration),
      screenshots: files.map((f) => ({ buffer: f.buffer, mime: String(f.mimetype || "image/jpeg").toLowerCase() })),
      status: "pending",
      discordSent: false,
      discordError: "",
      createdAt: new Date().toISOString(),
    };
    saveOrder(order);

    const base = PUBLIC_BASE_URL || `https://${req.get("host")}`;
    const approveUrl = `${base}/api/action?id=${encodeURIComponent(orderId)}&action=approve&sig=${signAction(orderId, "approve")}`;
    const rejectUrl = `${base}/api/action?id=${encodeURIComponent(orderId)}&action=reject&sig=${signAction(orderId, "reject")}`;

    const fields = [
      { name: "Item", value: order.itemLabel, inline: true },
      { name: "Minecraft IGN", value: `\`${order.username}\``, inline: true },
      { name: "Will Grant", value: `\`${order.targetPreview}\``, inline: true },
      { name: "Discord", value: order.discord, inline: true },
      { name: "Payment Time", value: order.payTime, inline: true },
      { name: "Payer Name", value: order.payerName, inline: true },
      { name: "Screenshots", value: files.length ? `${files.length} attached` : "None", inline: true },
    ];
    if (order.amount) fields.push({ name: "Amount", value: order.amount, inline: true });
    if (order.utr) fields.push({ name: "UTR / Ref", value: `\`${order.utr}\``, inline: true });
    fields.push({ name: "Notes", value: order.notes, inline: false });
    fields.push({
      name: "Quick Action (1-Click)",
      value: `[✅ APPROVE & DELIVER](${approveUrl})  •  [❌ REJECT](${rejectUrl})`,
      inline: false,
    });

    const payload = {
      username: "PeakSMP Store",
      embeds: [{
        title: `🛒 New UPI Order — ${orderId}`,
        color: 0x34d399,
        fields,
        footer: { text: `peaksmp.store • PeakSMP Lifesteal • v${VERSION}` },
        timestamp: order.createdAt,
      }],
    };

    try {
      await sendDiscordPayload(payload, files);
      order.discordSent = true;
    } catch (e) {
      order.discordError = e.message;
      console.error("Discord send failed (order saved in PeakPanel Web):", orderId, e.message);
    }

    res.json({
      ok: true,
      order_id: orderId,
      attachments: files.length,
      discord_sent: order.discordSent,
      status: order.discordSent ? "sent_to_discord" : "saved_in_admin_panel",
    });
  } catch (err) {
    console.error("Order error:", err);
    res.status(500).json({ ok: false, error: "order_failed" });
  }
});

app.post("/api/apply", makeLimiter(4, 30 * 60 * 1000), async (req, res) => {
  try {
    const body = req.body;
    if (!body || typeof body !== "object") {
      return res.status(400).json({ ok: false, error: "invalid_payload" });
    }
    const rawEmbed = Array.isArray(body.embeds) && body.embeds[0] ? body.embeds[0] : null;
    const safeFields = rawEmbed && Array.isArray(rawEmbed.fields)
      ? rawEmbed.fields.slice(0, 12).map((f) => ({
          name: sanitizeText(f?.name || "Field", 80),
          value: sanitizeText(f?.value || "—", 400),
          inline: Boolean(f?.inline),
        }))
      : [];

    const safePayload = {
      username: "PeakSMP Staff Applications",
      embeds: [{
        title: sanitizeText(rawEmbed?.title || "Staff Application", 120),
        color: 0x38bdf8,
        fields: safeFields,
        footer: { text: "peaksmp.store • Staff Apply" },
        timestamp: new Date().toISOString(),
      }],
    };

    const appEntry = {
      id: `APP-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
      title: sanitizeText(rawEmbed?.title || "Staff Application", 120),
      fields: safeFields,
      status: "new",
      discordSent: false,
      createdAt: new Date().toISOString(),
    };
    applications.unshift(appEntry);
    if (applications.length > MAX_APPS) applications.length = MAX_APPS;

    try {
      await sendDiscordPayload(safePayload, []);
      appEntry.discordSent = true;
    } catch (e) {
      appEntry.discordError = e.message;
    }
    res.json({ ok: true, id: appEntry.id });
  } catch (err) {
    console.error("Apply forward error:", err.message);
    res.status(500).json({ ok: false, error: "apply_failed" });
  }
});

app.get("/api/action", makeLimiter(30, 10 * 60 * 1000), async (req, res) => {
  setSecurityHeaders(res);
  const orderId = String(req.query.id || "");
  const action = String(req.query.action || "");
  const sig = String(req.query.sig || "");

  if ((action !== "approve" && action !== "reject") || !verifySig(orderId, action, sig)) {
    return res.status(403).send(htmlPage("Invalid Link", "#ef4444", "Invalid Action Link", "Yeh link galat ya tampered hai."));
  }

  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).send(htmlPage("Not Found", "#f59e0b", "Order Not Found", `Order <b>${escHtml(orderId)}</b> nahi mila (server restart hua hoga).`));
  }
  if (order.status !== "pending") {
    return res.send(htmlPage("Already Processed", "#38bdf8", "Already Done", `Order <b>${escHtml(orderId)}</b> pehle hi <b>${escHtml(order.status)}</b> ho chuka hai.`));
  }

  if (action === "reject") {
    order.status = "rejected";
    await sendDiscordPayload({
      username: "PeakSMP Store",
      embeds: [{
        title: `❌ Order Rejected — ${orderId}`,
        color: 0xef4444,
        description: `Player \`${order.username}\` (\`${order.itemLabel}\`) was rejected. No rank delivered.`,
        timestamp: new Date().toISOString(),
      }],
    }).catch(() => {});
    return res.send(htmlPage("Rejected", "#ef4444", "Order Rejected", `Order <b>${escHtml(orderId)}</b> (${escHtml(order.username)}) reject kar diya gaya hai.`));
  }

  try {
    const result = await deliverRank(order);
    order.status = "approved";
    await sendDiscordPayload({
      username: "PeakSMP Store",
      embeds: [{
        title: `✅ Rank Delivered — ${orderId}`,
        color: 0x22c55e,
        description: `Player \`${result.playerName}\` (and \`.\` variant) received rank \`${result.targetRank}\` on **PeakSMP Lifesteal**!`,
        timestamp: new Date().toISOString(),
      }],
    }).catch(() => {});
    return res.send(htmlPage("Delivered!", "#22c55e", "Rank Delivered ✅", `<b>${escHtml(result.playerName)}</b> (aur <b>.${escHtml(result.playerName.replace(/^\.+/, ""))}</b>) ko <b>${escHtml(result.targetRank)}</b> rank turant de di gayi hai!`));
  } catch (err) {
    return res.status(500).send(htmlPage("Error", "#f97316", "Delivery Failed", escHtml(err.message)));
  }
});
// ============================================================
// v9.0.0 — Player 360 Inspector API
// ============================================================
function parseSimpleYamlSection(text, sectionName) {
  const out = {};
  const lines = String(text || "").split(/\r?\n/);
  let inSec = false;
  for (const line of lines) {
    if (!inSec) {
      if (line.trim() === `${sectionName}:` && !/^\s/.test(line)) inSec = true;
      continue;
    }
    if (line.trim() === "" || line.trim().startsWith("#")) continue;
    if (!/^\s+/.test(line)) break;
    const m = line.match(/^\s+([a-zA-Z0-9_-]+):\s*(.*)$/);
    if (m) out[m[1]] = m[2].replace(/^['"]|['"]$/g, "").trim();
  }
  return out;
}

function parseEssentialsHomes(text) {
  const homes = [];
  const lines = String(text || "").split(/\r?\n/);
  let inHomes = false;
  let current = null;
  for (const line of lines) {
    if (!inHomes) {
      if (line.trim() === "homes:" && !/^\s/.test(line)) inHomes = true;
      continue;
    }
    if (line.trim() === "" || line.trim().startsWith("#")) continue;
    if (!/^\s+/.test(line)) break;
    const indent = (line.match(/^(\s+)/) || ["", ""])[1].length;
    const mHome = line.match(/^\s{2}([a-zA-Z0-9_.-]+):\s*$/);
    if (indent === 2 && mHome) {
      current = { name: mHome[1] };
      homes.push(current);
      continue;
    }
    const mField = line.match(/^\s{4,}([a-zA-Z0-9_-]+):\s*(.*)$/);
    if (current && mField) {
      current[mField[1]] = mField[2].replace(/^['"]|['"]$/g, "").trim();
    }
  }
  return homes;
}

function parseEssentialsUserdata(text) {
  const lines = String(text || "").split(/\r?\n/);
  const top = {};
  for (const line of lines) {
    if (/^\s/.test(line) || line.trim().startsWith("#") || !line.includes(":")) continue;
    const m = line.match(/^([a-zA-Z0-9_-]+):\s*(.+)$/);
    if (m) top[m[1]] = m[2].replace(/^['"]|['"]$/g, "").trim();
  }
  return {
    lastAccountName: top["last-account-name"] || null,
    nickname: top["nickname"] || null,
    money: top["money"] != null ? Number(top["money"]) : null,
    ipAddress: top["ip-address"] || null,
    godmode: top["godmode"] === "true",
    muted: top["muted"] === "true",
    jailed: top["jailed"] === "true",
    afk: top["afk"] === "true",
    flying: top["flying"] === "true",
    socialspy: top["socialspy"] === "true",
    timestamps: parseSimpleYamlSection(text, "timestamps"),
    logoutLocation: parseSimpleYamlSection(text, "logoutlocation"),
    lastLocation: parseSimpleYamlSection(text, "lastlocation"),
    homes: parseEssentialsHomes(text),
  };
}

app.get("/api/panel/player360", requirePanelAuth, async (req, res) => {
  try {
    const rawName = String(req.query.name || "").trim();
    const rawUuid = String(req.query.uuid || "").trim().toLowerCase();
    const nameLower = rawName.toLowerCase();
    if (!rawName && !rawUuid) {
      return res.status(400).json({ ok: false, error: "Player name or uuid required" });
    }

    const [ops, bannedPlayers, whitelist, usercache, logInfo, peakDb] = await Promise.all([
      readRemoteJson("/ops.json", []),
      readRemoteJson("/banned-players.json", []),
      readRemoteJson("/whitelist.json", []),
      readRemoteJson("/usercache.json", []),
      fetchLatestLog(120).catch(() => ({ onlineEstimate: [] })),
      fetchPeakPanelDb(false).catch(() => null),
    ]);

    const findMatch = (arr) => (Array.isArray(arr) ? arr : []).find((p) => {
      const u = String(p?.uuid || "").toLowerCase();
      const n = String(p?.name || "").toLowerCase();
      return (rawUuid && u === rawUuid) || (nameLower && n === nameLower);
    });

    const cached = findMatch(usercache);
    const opEntry = findMatch(ops);
    const banEntry = findMatch(bannedPlayers);
    const wlEntry = findMatch(whitelist);

    const uuid = (rawUuid || cached?.uuid || opEntry?.uuid || banEntry?.uuid || wlEntry?.uuid || "").toLowerCase();
    const name = rawName || cached?.name || opEntry?.name || banEntry?.name || wlEntry?.name || "Unknown";
    const onlineList = Array.isArray(logInfo?.onlineEstimate) ? logInfo.onlineEstimate : [];
    const isOnline = onlineList.some((n) => String(n).toLowerCase() === name.toLowerCase());

    let essentials = null;
    let essentialsFound = false;
    if (uuid && /^[0-9a-f-]{32,36}$/.test(uuid)) {
      try {
        const r = await pteroRequest(`/files/contents?file=${encodeURIComponent(`/plugins/Essentials/userdata/${uuid}.yml`)}`);
        if (r.ok) {
          const yml = await r.text();
          essentials = parseEssentialsUserdata(yml);
          essentialsFound = true;
        }
      } catch {}
    }

    const peakMatches = {};
    let totalPeakRecords = 0;
    if (peakDb && typeof peakDb === "object") {
      const needleName = name.toLowerCase();
      for (const [k, v] of Object.entries(peakDb)) {
        if (!Array.isArray(v)) continue;
        const hits = v.filter((row) => {
          try {
            const s = JSON.stringify(row).toLowerCase();
            return (uuid && s.includes(uuid)) || (needleName && s.includes(needleName));
          } catch {
            return false;
          }
        });
        if (hits.length > 0) {
          peakMatches[k] = hits.slice(0, 50);
          totalPeakRecords += hits.length;
        }
      }
    }

    res.json({
      ok: true,
      version: VERSION,
      player: {
        name,
        uuid: uuid || null,
        isOnline,
        isOp: Boolean(opEntry),
        opLevel: opEntry?.level ?? null,
        isBanned: Boolean(banEntry),
        banReason: banEntry?.reason || null,
        banExpires: banEntry?.expires || null,
        banSource: banEntry?.source || null,
        isWhitelisted: Boolean(wlEntry),
        usercacheExpires: cached?.expiresOn || null,
      },
      essentialsFound,
      essentials,
      peakpanel: {
        totalMatches: totalPeakRecords,
        tables: peakMatches,
      },
      storageNotes: {
        axVaults: {
          engine: "H2",
          path: "/plugins/AxVaults/data.mv.db",
          readableDirectly: false,
          note: "AxVaults uses H2 database; view player vaults via /axvaults view <player>.",
        },
        playerdata: {
          path: uuid ? `/world/playerdata/${uuid}.dat` : null,
          format: "NBT (binary)",
          note: "Use in-game /invsee or /ec, or inspect PeakPanel backup snapshots.",
        },
      },
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.listen(PORT, () => console.log(`PeakPanelWebOS v${VERSION} running on :${PORT}`));
