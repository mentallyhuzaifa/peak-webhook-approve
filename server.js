import express from "express";
import cors from "cors";
import crypto from "node:crypto";

// ============================================================
// PeakWebhookApprove v1.0.0 — peaksmp.store 1-Click Delivery
// Zero Discord Bot Token! Uses your Discord Webhook URL directly
// with HMAC-signed one-time Approve / Reject links.
// ============================================================

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").replace(/\/$/, "");
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL || "";
const ACTION_SECRET = process.env.ACTION_SECRET || crypto.randomBytes(24).toString("hex");
const STORE_SECRET = process.env.STORE_SECRET || "";

// Test Mode: true = ANY rank bought grants TEST_RANK ('test')
const TEST_MODE = (process.env.TEST_MODE || "true").toLowerCase() === "true";
const TEST_RANK = process.env.TEST_RANK || "test";

// Arvyds Cloud Pterodactyl Client API (PeakSMP Lifesteal)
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

function sanitizeUsername(raw) {
  const s = String(raw || "").trim();
  return /^[a-zA-Z0-9_.]{1,32}$/.test(s) ? s : null;
}

function sanitizeRank(raw) {
  const s = String(raw || "").trim().toLowerCase();
  return /^[a-z0-9_-]{1,32}$/.test(s) ? s : null;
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

async function sendDiscordWebhook(embed) {
  if (!DISCORD_WEBHOOK_URL) throw new Error("DISCORD_WEBHOOK_URL is not configured");
  const res = await fetch(DISCORD_WEBHOOK_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ embeds: [embed] }),
  });
  if (!res.ok) {
    const t = await res.text().catch(() => "");
    throw new Error(`Discord webhook failed (${res.status}): ${t}`);
  }
}

async function deliverRank(order) {
  if (!PTERO_API_KEY) throw new Error("PTERO_API_KEY missing");
  const targetRank = resolveTargetRank(order.rank);
  const playerName =
    order.platform === "bedrock" && !order.username.startsWith(".")
      ? `.${order.username}`
      : order.username;

  const cmd = order.duration
    ? `lp user ${playerName} parent addtemp ${targetRank} ${order.duration}`
    : `lp user ${playerName} parent add ${targetRank}`;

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
    const txt = await res.text().catch(() => "");
    throw new Error(`Pterodactyl API error (${res.status}): ${txt}`);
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
    test_mode: TEST_MODE,
    test_rank: TEST_RANK,
    webhook_configured: Boolean(DISCORD_WEBHOOK_URL),
    ptero_configured: Boolean(PTERO_API_KEY),
  });
});

app.post("/api/order", async (req, res) => {
  try {
    if (STORE_SECRET && req.get("X-Store-Secret") !== STORE_SECRET) {
      return res.status(401).json({ ok: false, error: "unauthorized" });
    }

    const username = sanitizeUsername(req.body?.username || req.body?.player);
    const rank = sanitizeRank(req.body?.rank);
    if (!username) return res.status(400).json({ ok: false, error: "invalid_username" });
    if (!rank) return res.status(400).json({ ok: false, error: "invalid_rank" });

    const orderId =
      String(req.body?.order_id || "").trim() ||
      `PK-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

    if (orders.has(orderId)) {
      return res.json({ ok: true, duplicate: true, order_id: orderId });
    }

    const order = {
      orderId,
      username,
      rank,
      amount: String(req.body?.amount || "").trim(),
      utr: String(req.body?.utr || "").trim(),
      screenshotUrl: String(req.body?.screenshot_url || "").trim(),
      platform: String(req.body?.platform || "auto").trim().toLowerCase(),
      duration: String(req.body?.duration || "").trim(),
      status: "pending",
      createdAt: new Date().toISOString(),
    };
    orders.set(orderId, order);

    const base = PUBLIC_BASE_URL || `${req.protocol}://${req.get("host")}`;
    const approveUrl = `${base}/api/action?id=${encodeURIComponent(orderId)}&action=approve&sig=${signAction(orderId, "approve")}`;
    const rejectUrl = `${base}/api/action?id=${encodeURIComponent(orderId)}&action=reject&sig=${signAction(orderId, "reject")}`;
    const targetRank = resolveTargetRank(order.rank);

    const embed = {
      title: `🛒 New Store Order — ${orderId}`,
      color: 0xf59e0b,
      fields: [
        { name: "Player", value: `\`${order.username}\` (${order.platform})`, inline: true },
        { name: "Rank Bought", value: `\`${order.rank}\``, inline: true },
        { name: "Will Grant", value: TEST_MODE ? `\`${targetRank}\` (TEST MODE)` : `\`${targetRank}\``, inline: true },
        { name: "Amount", value: order.amount ? `\`${order.amount}\`` : "`Not set`", inline: true },
        { name: "UTR / Ref", value: order.utr ? `\`${order.utr}\`` : "`No UTR`", inline: true },
        { name: "Quick Action (1-Click)", value: `[✅ APPROVE & DELIVER](${approveUrl})  •  [❌ REJECT](${rejectUrl})`, inline: false },
      ],
      footer: { text: "peaksmp.store • PeakSMP Lifesteal" },
      timestamp: order.createdAt,
    };

    if (order.screenshotUrl && /^https?:\/\//i.test(order.screenshotUrl)) {
      embed.image = { url: order.screenshotUrl };
    }

    await sendDiscordWebhook(embed);
    res.json({ ok: true, order_id: orderId, status: "sent_to_discord" });
  } catch (err) {
    console.error("Order error:", err);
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
    return res.status(404).send(htmlPage("Not Found", "#f59e0b", "Order Not Found", `Order <b>${orderId}</b> nahi mila (server restart hua hoga).`));
  }
  if (order.status !== "pending") {
    return res.send(htmlPage("Already Processed", "#38bdf8", "Already Done", `Order <b>${orderId}</b> pehle hi <b>${order.status}</b> ho chuka hai.`));
  }

  if (action === "reject") {
    order.status = "rejected";
    await sendDiscordWebhook({
      title: `❌ Order Rejected — ${orderId}`,
      color: 0xef4444,
      description: `Player \`${order.username}\` (\`${order.rank}\`) was rejected. No rank delivered.`,
      timestamp: new Date().toISOString(),
    }).catch(() => {});
    return res.send(htmlPage("Rejected", "#ef4444", "Order Rejected", `Order <b>${orderId}</b> (${order.username}) reject kar diya gaya hai.`));
  }

  try {
    const result = await deliverRank(order);
    order.status = "approved";
    await sendDiscordWebhook({
      title: `✅ Rank Delivered — ${orderId}`,
      color: 0x22c55e,
      description: `Player \`${result.playerName}\` received rank \`${result.targetRank}\` on **PeakSMP Lifesteal**!`,
      timestamp: new Date().toISOString(),
    }).catch(() => {});
    return res.send(htmlPage("Delivered!", "#22c55e", "Rank Delivered ✅", `<b>${result.playerName}</b> ko <b>${result.targetRank}</b> rank turant de di gayi hai!`));
  } catch (err) {
    return res.status(500).send(htmlPage("Error", "#f97316", "Delivery Failed", err.message));
  }
});

app.listen(PORT, () => console.log(`PeakWebhookApprove running on :${PORT}`));
