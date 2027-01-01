import express from "express";
import cors from "cors";
import multer from "multer";
import crypto from "node:crypto";

// ============================================================
// PeakWebhookApprove v2.0.0 (Hardened) — peaksmp.store
// Security & reliability fixes:
//  - Strict RANK allowlist + Season 3 mapping (aurora..frostborn)
//  - Command-injection proof duration & username validation
//  - Crate Key order guard (prevents wrong LuckPerms commands)
//  - Per-IP rate limiting (order + apply + action endpoints)
//  - Max-memory cap (FIFO eviction) + image MIME allowlist
//  - Timing-safe admin key comparison + no-referrer headers
//  - Locked CORS to peaksmp.store
//  - allowed_mentions: { parse: [] } on Discord payloads (no @everyone abuse)
//  - TEST_MODE defaults to false
//  - Java (<name>) + Bedrock (.<name>) dual delivery
// ============================================================

const VERSION = "2.0.0";
const PORT = Number(process.env.PORT || 3000);
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").replace(/\/$/, "");
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL || "";
const ACTION_SECRET = process.env.ACTION_SECRET || crypto.randomBytes(24).toString("hex");
const ADMIN_KEY = process.env.ADMIN_KEY || ACTION_SECRET;
const STORE_SECRET = process.env.STORE_SECRET || "";

if (!process.env.ACTION_SECRET) {
  console.warn("[WARN] ACTION_SECRET not set in env — approve links will reset on restart!");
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
]);
const ALLOWED_MIME = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "image/gif"]);

// Bounded in-memory order store (prevents RAM exhaustion DoS)
const MAX_ORDERS = 30;
const orders = new Map();

function saveOrder(order) {
  orders.set(order.orderId, order);
  while (orders.size > MAX_ORDERS) {
    const oldestKey = orders.keys().next().value;
    orders.delete(oldestKey);
  }
}

// Lightweight per-IP rate limiter
const rateBuckets = new Map();
function makeLimiter(maxReq, windowMs) {
  return (req, res, next) => {
    const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown").split(",")[0].trim();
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
  return null; // Reject unknown ranks safely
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
}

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
    allowed_mentions: { parse: [] }, // Blocks @everyone / @here / role ping abuse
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
    const res = await fetch(`${PTERO_URL}/api/client/servers/${PTERO_SERVER_ID}/command`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${PTERO_API_KEY}`,
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ command: cmd }),
    });
    if (!res.ok && res.status !== 204) {
      const errTxt = await res.text().catch(() => "");
      throw new Error(`Pterodactyl API error (${res.status}): ${errTxt.slice(0, 200)}`);
    }
  }

  const announceMsg = JSON.stringify([
    "",
    { text: "[PeakSMP Store] ", color: "gold", bold: true },
    { text: playerName, color: "white" },
    { text: " ko ", color: "gray" },
    { text: targetRank, color: "green", bold: true },
    { text: " rank mil gayi! (peaksmp.store)", color: "gray" },
  ]);
  await fetch(`${PTERO_URL}/api/client/servers/${PTERO_SERVER_ID}/command`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PTERO_API_KEY}`,
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ command: `tellraw @a ${announceMsg}` }),
  }).catch(() => {});

  return { playerName, targetRank };
}

function htmlPage(title, color, heading, bodyText) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escHtml(title)}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif;padding:20px}
.card{max-width:440px;width:100%;background:#1e293b;border:1px solid ${escHtml(color)};border-radius:16px;padding:28px;text-align:center;box-shadow:0 20px 40px rgba(0,0,0,.4)}
h1{margin:0 0 10px;color:${escHtml(color)};font-size:24px}p{margin:0;color:#cbd5e1;line-height:1.5}</style></head>
<body><div class="card"><h1>${escHtml(heading)}</h1><p>${bodyText}</p></div></body></html>`;
}

const app = express();
app.disable("x-powered-by");
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.has(origin)) return cb(null, true);
    return cb(new Error("CORS origin blocked"));
  },
  methods: ["GET", "POST"],
}));
app.use(express.json({ limit: "256kb" }));

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "PeakWebhookApprove",
    version: VERSION,
    test_mode: TEST_MODE,
    test_rank: TEST_RANK,
    ranks_allowlist: [...ALLOWED_RANKS],
    webhook_configured: Boolean(DISCORD_WEBHOOK_URL),
    ptero_configured: Boolean(PTERO_API_KEY),
    orders_stored: orders.size,
  });
});

app.get("/admin/shot/:id/:idx", (req, res) => {
  setSecurityHeaders(res);
  if (!safeEq(req.query.key, ADMIN_KEY)) return res.status(403).send("Forbidden");
  const order = orders.get(req.params.id);
  const idx = Number(req.params.idx);
  if (!order || !order.screenshots || !order.screenshots[idx]) return res.status(404).send("Not found");
  const s = order.screenshots[idx];
  res.setHeader("Content-Type", ALLOWED_MIME.has(s.mime) ? s.mime : "image/jpeg");
  res.send(s.buffer);
});

app.get("/admin", (req, res) => {
  setSecurityHeaders(res);
  if (!safeEq(req.query.key, ADMIN_KEY)) {
    return res.status(403).send(htmlPage("Forbidden", "#ef4444", "Access Denied", "Valid admin key required."));
  }
  const base = PUBLIC_BASE_URL || `https://${req.get("host")}`;
  const list = [...orders.values()].reverse();
  const cards = list.length
    ? list
        .map((o) => {
          const approveUrl = `${base}/api/action?id=${encodeURIComponent(o.orderId)}&action=approve&sig=${signAction(o.orderId, "approve")}`;
          const rejectUrl = `${base}/api/action?id=${encodeURIComponent(o.orderId)}&action=reject&sig=${signAction(o.orderId, "reject")}`;
          const statusColor = o.status === "approved" ? "#22c55e" : o.status === "rejected" ? "#ef4444" : "#f59e0b";
          const shotsHtml = (o.screenshots || [])
            .map((_, i) => `<a href="/admin/shot/${encodeURIComponent(o.orderId)}/${i}?key=${encodeURIComponent(ADMIN_KEY)}" target="_blank" rel="noopener noreferrer"><img src="/admin/shot/${encodeURIComponent(o.orderId)}/${i}?key=${encodeURIComponent(ADMIN_KEY)}" style="max-height:110px;border-radius:8px;margin:4px;border:1px solid #334155"></a>`)
            .join("");
          return `<div style="background:#1e293b;border:1px solid ${statusColor};border-radius:14px;padding:16px;margin-bottom:14px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
              <b>${escHtml(o.orderId)}</b>
              <span style="color:${statusColor};font-weight:700;text-transform:uppercase;font-size:12px">${escHtml(o.status)}</span>
            </div>
            <div style="font-size:14px;color:#e2e8f0;line-height:1.6">
              <b>IGN:</b> ${escHtml(o.username)} &nbsp;|&nbsp; <b>Item:</b> ${escHtml(o.itemLabel)}<br>
              <b>Target Rank:</b> ${escHtml(o.targetPreview)} &nbsp;|&nbsp; <b>Discord:</b> ${escHtml(o.discord)}<br>
              <b>Time:</b> ${escHtml(o.payTime)} &nbsp;|&nbsp; <b>Payer:</b> ${escHtml(o.payerName)}<br>
              <b>Discord Sent:</b> ${o.discordSent ? "✅" : "⚠️ Rate-limited"}<br>
              <b>Notes:</b> ${escHtml(o.notes)}
            </div>
            ${shotsHtml ? `<div style="margin-top:8px">${shotsHtml}</div>` : ""}
            ${o.status === "pending" ? `<div style="display:flex;gap:10px;margin-top:12px">
              <a href="${approveUrl}" style="flex:1;background:#22c55e;color:#052e16;text-align:center;padding:10px;border-radius:10px;font-weight:700;text-decoration:none">✅ Approve & Deliver</a>
              <a href="${rejectUrl}" style="flex:1;background:#ef4444;color:#fff;text-align:center;padding:10px;border-radius:10px;font-weight:700;text-decoration:none">❌ Reject</a>
            </div>` : ""}
          </div>`;
        })
        .join("")
    : `<p style="color:#94a3b8;text-align:center;margin-top:40px">Abhi koi order nahi aaya hai.</p>`;

  res.send(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PeakSMP Orders</title></head>
<body style="margin:0;background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif;padding:16px;max-width:640px;margin-inline:auto">
<h2 style="margin:6px 0 4px">🛒 PeakSMP Store Orders (v${VERSION})</h2>
<div style="color:#94a3b8;font-size:13px;margin-bottom:16px">Test Mode: <b>${TEST_MODE ? `ON (${escHtml(TEST_RANK)})` : "OFF"}</b> • Total: ${list.length}/${MAX_ORDERS}</div>
${cards}
</body></html>`);
});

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
      ip: sanitizeText(String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "Unknown").split(",")[0], 64),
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
        color: 0xf59e0b,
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
      console.error("Discord send failed (order saved in /admin):", orderId, e.message);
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

// Hardened staff-application endpoint (prevents open Discord relay abuse)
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

    await sendDiscordPayload(safePayload, []);
    res.json({ ok: true });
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

app.listen(PORT, () => console.log(`PeakWebhookApprove v${VERSION} running on :${PORT}`));
