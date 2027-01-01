import express from "express";
import cors from "cors";
import multer from "multer";
import crypto from "node:crypto";

// ============================================================
// PeakWebhookApprove v1.2.0 — peaksmp.store 1-Click Delivery
// - Handles Discord Cloudflare 1015/429 with retries + canary fallback
// - NEVER drops orders: stores recent orders + screenshots in memory
//   and serves a mobile-friendly /admin?key=... 1-Click dashboard!
// - Delivers rank to BOTH Java (<name>) and Bedrock (.<name>)
// ============================================================

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").replace(/\/$/, "");
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL || "";
const ACTION_SECRET = process.env.ACTION_SECRET || crypto.randomBytes(24).toString("hex");
const ADMIN_KEY = process.env.ADMIN_KEY || ACTION_SECRET;
const STORE_SECRET = process.env.STORE_SECRET || "";

const TEST_MODE = (process.env.TEST_MODE || "true").toLowerCase() === "true";
const TEST_RANK = process.env.TEST_RANK || "test";

const PTERO_URL = (process.env.PTERO_URL || "https://panel.arvyds.cloud").replace(/\/$/, "");
const PTERO_SERVER_ID = process.env.PTERO_SERVER_ID || "91a39e53";
const PTERO_API_KEY = process.env.PTERO_API_KEY || "";

const RANK_MAP = {
  celestial: "celestial",
  leviathan: "leviathan",
  kitsune: "kitsune",
  empyrean: "empyrean",
  cosmoborn: "cosmoborn",
  test: "test",
};

const orders = new Map();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 3 },
});

function sanitizeUsername(raw) {
  const s = String(raw || "").trim();
  return /^[a-zA-Z0-9_.]{1,32}$/.test(s) ? s : null;
}

function sanitizeRank(raw) {
  const s = String(raw || "store_item").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "_").slice(0, 32);
  return s || "store_item";
}

function resolveTargetRank(boughtRank) {
  if (TEST_MODE) return TEST_RANK;
  return RANK_MAP[boughtRank.toLowerCase()] || boughtRank.toLowerCase();
}

function signAction(orderId, action) {
  return crypto
    .createHmac("sha256", ACTION_SECRET)
    .update(`${orderId}:${action}`)
    .digest("hex")
    .slice(0, 32);
}

function verifySig(orderId, action, sig) {
  const expected = signAction(orderId, action);
  const a = Buffer.from(String(sig || ""));
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function escHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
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
  const candidates = webhookCandidates(DISCORD_WEBHOOK_URL);
  let lastErr = null;

  for (const url of candidates) {
    try {
      let res;
      if (files && files.length > 0) {
        const fd = new FormData();
        const attached = files.slice(0, 3).map((f, i) => {
          const mime = f.mimetype || "image/jpeg";
          const ext = mime.includes("png") ? "png" : mime.includes("webp") ? "webp" : mime.includes("gif") ? "gif" : "jpg";
          return { file: f, fname: `screenshot_${i + 1}.${ext}`, mime };
        });
        const p = structuredClone(payload);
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
          headers: { "User-Agent": "PeakSMP-Store/1.2 (+https://peaksmp.store)" },
          body: fd,
        });
      } else {
        res = await fetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "PeakSMP-Store/1.2 (+https://peaksmp.store)",
          },
          body: JSON.stringify(payload),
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
  const targetRank = resolveTargetRank(order.rank);
  const cleanName = order.username.replace(/^\.+/, "");
  const targets = [cleanName, `.${cleanName}`];
  const playerName = order.username.startsWith(".") ? order.username : cleanName;

  for (const t of targets) {
    const cmd = order.duration
      ? `lp user ${t} parent addtemp ${targetRank} ${order.duration}`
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
      throw new Error(`Pterodactyl API error (${res.status}): ${errTxt}`);
    }
  }

  const announce = `tellraw @a ["",{"text":"[PeakSMP Store] ","color":"gold","bold":true},{"text":"${playerName}","color":"white"},{"text":" ko ","color":"gray"},{"text":"${targetRank}","color":"green","bold":true},{"text":" rank mil gayi! (peaksmp.store)","color":"gray"}]`;
  await fetch(`${PTERO_URL}/api/client/servers/${PTERO_SERVER_ID}/command`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PTERO_API_KEY}`,
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ command: announce }),
  }).catch(() => {});

  return { playerName, targetRank };
}

function htmlPage(title, color, heading, bodyText) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif;padding:20px}
.card{max-width:440px;width:100%;background:#1e293b;border:1px solid ${color};border-radius:16px;padding:28px;text-align:center;box-shadow:0 20px 40px rgba(0,0,0,.4)}
h1{margin:0 0 10px;color:${color};font-size:24px}p{margin:0;color:#cbd5e1;line-height:1.5}</style></head>
<body><div class="card"><h1>${heading}</h1><p>${bodyText}</p></div></body></html>`;
}

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "PeakWebhookApprove",
    version: "1.2.0",
    test_mode: TEST_MODE,
    test_rank: TEST_RANK,
    webhook_configured: Boolean(DISCORD_WEBHOOK_URL),
    ptero_configured: Boolean(PTERO_API_KEY),
    orders_stored: orders.size,
  });
});

// Serve stored screenshots for /admin dashboard
app.get("/admin/shot/:id/:idx", (req, res) => {
  if (req.query.key !== ADMIN_KEY) return res.status(403).send("Forbidden");
  const order = orders.get(req.params.id);
  const idx = Number(req.params.idx);
  if (!order || !order.screenshots || !order.screenshots[idx]) return res.status(404).send("Not found");
  const s = order.screenshots[idx];
  res.setHeader("Content-Type", s.mime || "image/jpeg");
  res.send(s.buffer);
});

// Mobile-friendly 1-Click Admin Dashboard (100% immune to Discord rate limits!)
app.get("/admin", (req, res) => {
  if (req.query.key !== ADMIN_KEY) {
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
            .map((_, i) => `<a href="/admin/shot/${encodeURIComponent(o.orderId)}/${i}?key=${encodeURIComponent(ADMIN_KEY)}" target="_blank"><img src="/admin/shot/${encodeURIComponent(o.orderId)}/${i}?key=${encodeURIComponent(ADMIN_KEY)}" style="max-height:110px;border-radius:8px;margin:4px;border:1px solid #334155"></a>`)
            .join("");
          return `<div style="background:#1e293b;border:1px solid ${statusColor};border-radius:14px;padding:16px;margin-bottom:14px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
              <b>${escHtml(o.orderId)}</b>
              <span style="color:${statusColor};font-weight:700;text-transform:uppercase;font-size:12px">${escHtml(o.status)}</span>
            </div>
            <div style="font-size:14px;color:#e2e8f0;line-height:1.6">
              <b>IGN:</b> ${escHtml(o.username)} &nbsp;|&nbsp; <b>Item:</b> ${escHtml(o.itemLabel)}<br>
              <b>Discord:</b> ${escHtml(o.discord)} &nbsp;|&nbsp; <b>Time:</b> ${escHtml(o.payTime)}<br>
              <b>Payer:</b> ${escHtml(o.payerName)} &nbsp;|&nbsp; <b>Discord Sent:</b> ${o.discordSent ? "✅" : "⚠️ Rate-limited"}<br>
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
<h2 style="margin:6px 0 4px">🛒 PeakSMP Store Orders</h2>
<div style="color:#94a3b8;font-size:13px;margin-bottom:16px">Test Mode: <b>${TEST_MODE ? `ON (${TEST_RANK})` : "OFF"}</b> • Total: ${list.length}</div>
${cards}
</body></html>`);
});

app.post("/api/order", upload.any(), async (req, res) => {
  try {
    if (STORE_SECRET && req.get("X-Store-Secret") !== STORE_SECRET) {
      return res.status(401).json({ ok: false, error: "unauthorized" });
    }

    const body = req.body || {};
    const username = sanitizeUsername(body.username || body.player || body.ign);
    const itemLabel = String(body.item || body.rank || "Store Item").trim().slice(0, 120);
    const rank = sanitizeRank(body.rank || itemLabel);
    if (!username) return res.status(400).json({ ok: false, error: "invalid_username" });

    const orderId =
      String(body.order_id || "").trim() ||
      `PK-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

    if (orders.has(orderId)) {
      return res.json({ ok: true, duplicate: true, order_id: orderId });
    }

    const files = Array.isArray(req.files) ? req.files : [];
    const order = {
      orderId,
      username,
      itemLabel,
      rank,
      discord: String(body.discord || "Not provided").trim(),
      payTime: String(body.pay_time || body.payTime || "Not provided").trim(),
      payerName: String(body.payer_name || body.payerName || "Not provided").trim(),
      ip: String(body.ip || req.headers["x-forwarded-for"] || "Unknown").trim(),
      notes: String(body.notes || "None").trim(),
      amount: String(body.amount || "").trim(),
      utr: String(body.utr || "").trim(),
      platform: String(body.platform || "auto").trim().toLowerCase(),
      duration: String(body.duration || "").trim(),
      screenshots: files.slice(0, 3).map((f) => ({ buffer: f.buffer, mime: f.mimetype || "image/jpeg" })),
      status: "pending",
      discordSent: false,
      discordError: "",
      createdAt: new Date().toISOString(),
    };
    orders.set(orderId, order);

    const base = PUBLIC_BASE_URL || `https://${req.get("host")}`;
    const approveUrl = `${base}/api/action?id=${encodeURIComponent(orderId)}&action=approve&sig=${signAction(orderId, "approve")}`;
    const rejectUrl = `${base}/api/action?id=${encodeURIComponent(orderId)}&action=reject&sig=${signAction(orderId, "reject")}`;
    const targetRank = resolveTargetRank(order.rank);

    const fields = [
      { name: "Item", value: order.itemLabel, inline: true },
      { name: "Minecraft IGN", value: `\`${order.username}\``, inline: true },
      { name: "Will Grant", value: TEST_MODE ? `\`${targetRank}\` (TEST MODE)` : `\`${targetRank}\``, inline: true },
      { name: "Discord", value: order.discord, inline: true },
      { name: "Payment Time", value: order.payTime, inline: true },
      { name: "Payer Name", value: order.payerName, inline: true },
      { name: "IP Address", value: order.ip.slice(0, 64), inline: true },
      { name: "Screenshots", value: files.length ? `${files.length} attached` : "None", inline: true },
    ];
    if (order.amount) fields.push({ name: "Amount", value: order.amount, inline: true });
    if (order.utr) fields.push({ name: "UTR / Ref", value: `\`${order.utr}\``, inline: true });
    fields.push({ name: "Notes", value: order.notes.slice(0, 400), inline: false });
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
        footer: { text: "peaksmp.store • PeakSMP Lifesteal" },
        timestamp: order.createdAt,
      }],
    };

    try {
      await sendDiscordPayload(payload, files);
      order.discordSent = true;
    } catch (e) {
      order.discordError = e.message;
      console.error("Discord send failed (order STILL saved in /admin):", orderId, e.message);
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
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/apply", async (req, res) => {
  try {
    const payload = req.body;
    if (!payload || typeof payload !== "object") {
      return res.status(400).json({ ok: false, error: "invalid_payload" });
    }
    await sendDiscordPayload(payload, []);
    res.json({ ok: true });
  } catch (err) {
    console.error("Apply forward error:", err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/action", async (req, res) => {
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

app.listen(PORT, () => console.log(`PeakWebhookApprove v1.2.0 running on :${PORT}`));
