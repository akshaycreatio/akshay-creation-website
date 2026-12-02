const CORS_METHODS = "GET, POST, OPTIONS";
const CORS_HEADERS = "Content-Type, Authorization";
const encoder = new TextEncoder();
const nowISO = () => new Date().toISOString();
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
const safeArr = (v, fallback = []) => {
  if (Array.isArray(v)) return v;
  if (typeof v === "string") {
    try {
      const a = JSON.parse(v);
      if (Array.isArray(a)) return a;
    } catch {}
    return v
      .split(/\r?\n/)
      .map((x) => x.trim())
      .filter(Boolean);
  }
  return fallback;
};
const safeObj = (v, fallback = {}) => {
  if (v && typeof v === "object" && !Array.isArray(v)) return v;
  if (typeof v === "string") {
    try {
      const o = JSON.parse(v);
      if (o && typeof o === "object" && !Array.isArray(o)) return o;
    } catch {}
  }
  return fallback;
};
const getDb = (env) =>
  env.DB || env.AKSHAY_CREATION_DB || env.akshay_creation_db || null;
const clean = (v, max = 500) => String(v ?? "").trim().slice(0, max);
const validEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || ""));

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const requestOrigin = new URL(request.url).origin;
  const allowed = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  const permitted =
    !origin || origin === requestOrigin || allowed.includes(origin);
  const h = {
    Vary: "Origin",
    "Access-Control-Allow-Methods": CORS_METHODS,
    "Access-Control-Allow-Headers": CORS_HEADERS,
    "Access-Control-Max-Age": "86400",
  };
  if (origin && permitted) h["Access-Control-Allow-Origin"] = origin;
  return { headers: h, permitted };
}

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function hmac(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  return b64url(
    await crypto.subtle.sign("HMAC", key, encoder.encode(payload))
  );
}

async function makeToken(payloadObj, secret, ttlMs = 12 * 60 * 60 * 1000) {
  const payload = b64url(
    encoder.encode(
      JSON.stringify({ ...payloadObj, iat: Date.now(), exp: Date.now() + ttlMs })
    )
  );
  return payload + "." + (await hmac(payload, secret));
}

async function verifyToken(request, env) {
  const secret = env.JWT_SECRET;
  if (!secret || secret.length < 32) return null;
  const a = request.headers.get("Authorization") || "";
  if (!a.startsWith("Bearer ")) return null;
  const [p, s] = a.slice(7).trim().split(".");
  if (!p || !s) return null;
  const expected = await hmac(p, secret);
  if (expected.length !== s.length) return null;
  let same = 0;
  for (let i = 0; i < s.length; i++) same |= s.charCodeAt(i) ^ expected.charCodeAt(i);
  if (same) return null;
  try {
    const d = JSON.parse(new TextDecoder().decode(fromB64url(p)));
    return d.exp > Date.now() ? d : null;
  } catch {
    return null;
  }
}

async function pbkdf2(password, salt, iterations = 210000) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    key,
    256
  );
  return b64url(bits);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt);
  return `pbkdf2$210000$${b64url(salt)}$${hash}`;
}

async function checkPassword(password, stored) {
  if (String(stored).startsWith("pbkdf2$")) {
    const p = stored.split("$");
    if (p.length !== 4) return false;
    const n = Math.min(600000, Math.max(100000, +p[1] || 210000));
    const got = await pbkdf2(password, fromB64url(p[2]), n);
    return got === p[3];
  }
  const legacy = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(password)
  );
  const hex = [...new Uint8Array(legacy)]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
  return stored === hex || stored === password;
}

const DEFAULT_SETTINGS = {
  brand_name: "AKSHAY CREATION",
  tagline: "Create Connect Grow",
  hero_eyebrow: "CREATOR BRAND · KERALA, INDIA",
  hero_headline: "CREATE. CONNECT. GROW.",
  hero_subcopy:
    "Creative videos, entertainment, technology, and trending ideas built in Kerala for a global community.",
  portrait_url: "/akshay-portrait.jpg",
  banner_announcement: "",
  subscriber_milestone_label: "150K+",
  subscriber_milestone_note: "Manual creator milestone (not a live API count)",
  youtube_url: "https://youtube.com/@akshaycreationshorts",
  instagram_url: "https://www.instagram.com/akshaycreation_offl",
  personal_instagram_url: "https://www.instagram.com/its.akshay.here_",
  linktree_url: "https://linktr.ee/collab.akshaycreation",
  business_email: "collab.akshaycreation@gmail.com",
  sections: {
    about: true,
    content: true,
    live: true,
    community: true,
    store: true,
    polls: true,
    help: true,
    contact: true,
  },
};

const MOD_PERMISSIONS = [
  "creators",
  "content",
  "bookings",
  "campaigns",
  "polls",
  "support",
];

async function ensureSchema(db) {
  const sql = [
    `CREATE TABLE IF NOT EXISTS creators(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,platform TEXT,handle TEXT,profile_url TEXT,avatar_url TEXT,bio TEXT,status TEXT DEFAULT 'pending',created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS ads(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT,badge TEXT,media_url TEXT,target_url TEXT,sort INTEGER DEFAULT 0,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS charity_campaigns(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT,banner_url TEXT,target_amount REAL DEFAULT 0,raised_amount REAL DEFAULT 0,upi_id TEXT,upi_name TEXT,donate_link TEXT,description TEXT,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT,category TEXT,description TEXT,price_inr REAL DEFAULT 0,image_url TEXT,download_url TEXT,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY AUTOINCREMENT,order_id TEXT UNIQUE,product_id INTEGER,product_title TEXT,amount_inr REAL,customer_name TEXT,customer_email TEXT,utr TEXT,status TEXT DEFAULT 'PENDING',created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY AUTOINCREMENT,service_type TEXT,client_name TEXT,client_email TEXT,client_contact TEXT,details TEXT,status TEXT DEFAULT 'new',created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS care(id INTEGER PRIMARY KEY AUTOINCREMENT,applicant_name TEXT,contact_info TEXT,case_title TEXT,private_details TEXT,consent_granted INTEGER DEFAULT 1,status TEXT DEFAULT 'new',created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS polls(id INTEGER PRIMARY KEY AUTOINCREMENT,question TEXT,options_json TEXT,counts_json TEXT,priority_index INTEGER DEFAULT 0,duration_hours REAL DEFAULT 48,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS staff_users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE,password_hash TEXT,role TEXT DEFAULT 'moderator',permissions_json TEXT,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS live_stream(id INTEGER PRIMARY KEY CHECK(id=1),title TEXT,youtube_url TEXT,active INTEGER DEFAULT 0,updated_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS poll_votes(id INTEGER PRIMARY KEY AUTOINCREMENT,poll_id INTEGER NOT NULL,voter_hash TEXT NOT NULL,option_index INTEGER NOT NULL,created_at TEXT,UNIQUE(poll_id,voter_hash))`,
    `CREATE TABLE IF NOT EXISTS analytics_events(id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_hash TEXT NOT NULL,event_name TEXT NOT NULL,page TEXT,referrer TEXT,device TEXT,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS site_settings(id INTEGER PRIMARY KEY CHECK(id=1),settings_json TEXT NOT NULL,updated_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS content_items(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,format_type TEXT DEFAULT 'video',aspect_ratio TEXT DEFAULT '16:9',category TEXT DEFAULT 'Creative',media_url TEXT NOT NULL,thumbnail_url TEXT,summary TEXT,featured INTEGER DEFAULT 0,sort INTEGER DEFAULT 0,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS members(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,display_name TEXT,avatar_url TEXT,bio TEXT,coins INTEGER DEFAULT 0,status TEXT DEFAULT 'active',created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS coin_transactions(id INTEGER PRIMARY KEY AUTOINCREMENT,member_id INTEGER NOT NULL,delta INTEGER NOT NULL,balance_after INTEGER NOT NULL,reason TEXT NOT NULL,actor TEXT,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS rewards(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,description TEXT,cost_coins INTEGER NOT NULL,stock INTEGER DEFAULT -1,active INTEGER DEFAULT 1,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS reward_redemptions(id INTEGER PRIMARY KEY AUTOINCREMENT,member_id INTEGER NOT NULL,reward_id INTEGER NOT NULL,reward_title TEXT NOT NULL,coins_spent INTEGER NOT NULL,status TEXT DEFAULT 'pending',created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS member_notifications(id INTEGER PRIMARY KEY AUTOINCREMENT,member_id INTEGER NOT NULL,message TEXT NOT NULL,is_read INTEGER DEFAULT 0,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT NOT NULL,role TEXT NOT NULL,action TEXT NOT NULL,target TEXT,detail TEXT,created_at TEXT)`,
    `CREATE INDEX IF NOT EXISTS idx_analytics_created ON analytics_events(created_at)`,
    `CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at)`,
    `CREATE INDEX IF NOT EXISTS idx_coin_tx_member ON coin_transactions(member_id,id DESC)`,
  ];
  for (const q of sql) await db.prepare(q).run();
  const alters = [
    "ALTER TABLE polls ADD COLUMN options_json TEXT",
    "ALTER TABLE polls ADD COLUMN counts_json TEXT",
    "ALTER TABLE polls ADD COLUMN priority_index INTEGER DEFAULT 0",
    "ALTER TABLE polls ADD COLUMN duration_hours REAL DEFAULT 48",
    "ALTER TABLE polls ADD COLUMN created_at TEXT",
    "ALTER TABLE staff_users ADD COLUMN permissions_json TEXT",
    "ALTER TABLE staff_users ADD COLUMN active INTEGER DEFAULT 1",
    "ALTER TABLE orders ADD COLUMN member_id INTEGER",
    "ALTER TABLE bookings ADD COLUMN member_id INTEGER",
    "ALTER TABLE creators ADD COLUMN member_id INTEGER",
  ];
  for (const q of alters) await db.prepare(q).run().catch(() => {});
  await db
    .prepare(
      "INSERT OR IGNORE INTO site_settings(id,settings_json,updated_at) VALUES(1,?,?)"
    )
    .bind(JSON.stringify(DEFAULT_SETTINGS), nowISO())
    .run();
}

async function getSettings(db) {
  const row = await db
    .prepare("SELECT settings_json FROM site_settings WHERE id=1")
    .first()
    .catch(() => null);
  const saved = safeObj(row?.settings_json, {});
  return {
    ...DEFAULT_SETTINGS,
    ...saved,
    sections: { ...DEFAULT_SETTINGS.sections, ...safeObj(saved.sections, {}) },
  };
}

async function logAudit(db, actor, role, action, target = "", detail = "") {
  await db
    .prepare(
      "INSERT INTO audit_logs(actor,role,action,target,detail,created_at) VALUES(?,?,?,?,?,?)"
    )
    .bind(
      clean(actor, 100),
      clean(role, 30),
      clean(action, 80),
      clean(target, 120),
      clean(detail, 400),
      nowISO()
    )
    .run()
    .catch(() => {});
}

async function notifyMember(db, memberId, message) {
  if (!memberId) return;
  await db
    .prepare(
      "INSERT INTO member_notifications(member_id,message,is_read,created_at) VALUES(?,?,0,?)"
    )
    .bind(+memberId, clean(message, 300), nowISO())
    .run()
    .catch(() => {});
}

async function adjustMemberCoins(db, memberId, delta, reason, actor) {
  const amt = Math.trunc(+delta);
  if (!Number.isInteger(amt) || amt === 0) {
    return { error: "Non-zero integer coin amount required" };
  }
  const member = await db
    .prepare("SELECT id,coins FROM members WHERE id=?")
    .bind(+memberId)
    .first();
  if (!member) return { error: "Member not found" };
  const nextCoins = (+member.coins || 0) + amt;
  if (nextCoins < 0) return { error: "Insufficient coin balance" };
  const ts = nowISO();
  await db
    .prepare("UPDATE members SET coins=? WHERE id=?")
    .bind(nextCoins, +memberId)
    .run();
  await db
    .prepare(
      "INSERT INTO coin_transactions(member_id,delta,balance_after,reason,actor,created_at) VALUES(?,?,?,?,?,?)"
    )
    .bind(+memberId, amt, nextCoins, clean(reason, 200), clean(actor, 100), ts)
    .run();
  await notifyMember(
    db,
    +memberId,
    `${amt > 0 ? `+${amt}` : amt} coins: ${clean(reason, 160)} (Balance: ${nextCoins})`
  );
  return { ok: true, coins: nextCoins };
}

function normalizePoll(row) {
  const options = safeArr(row.options_json ?? row.options ?? row.choices, []);
  const countsRaw = safeArr(row.counts_json ?? row.counts, []);
  const counts = options.map((_, i) => Math.max(0, +countsRaw[i] || 0));
  return {
    id: row.id,
    question: row.question || "Community poll",
    options,
    counts,
    total_votes: counts.reduce((a, b) => a + b, 0),
    priority_index: +row.priority_index || 0,
    duration_hours: +row.duration_hours || 48,
    active: +row.active ? 1 : 0,
    created_at: row.created_at || nowISO(),
  };
}

function youtubeLink(v) {
  try {
    const u = new URL(String(v || ""));
    if (u.protocol !== "https:") return "";
    const h = u.hostname.toLowerCase().replace(/^www\./, "");
    let id = "";
    if (h === "youtu.be") id = u.pathname.slice(1).split("/")[0];
    else if (["youtube.com", "m.youtube.com"].includes(h))
      id =
        (u.pathname.match(/^\/(?:live|embed|shorts)\/([^/?]+)/) || [])[1] ||
        u.searchParams.get("v") ||
        "";
    return /^[\w-]{11}$/.test(id) ? u.toString().slice(0, 1000) : "";
  } catch {
    return "";
  }
}

function safeMediaUrl(v) {
  const s = clean(v, 1000);
  if (!s) return "";
  if (s.startsWith("/")) return s;
  try {
    const u = new URL(s);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : "";
  } catch {
    return "";
  }
}

async function auth(request, env) {
  return verifyToken(request, env);
}

function hasStaffPerm(u, perm) {
  if (!u) return false;
  if (u.role === "admin") return true;
  if (u.role !== "moderator") return false;
  const perms = Array.isArray(u.permissions) ? u.permissions : [];
  return perms.includes(perm);
}

async function login(request, env, db) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32)
    return json(
      { error: "JWT_SECRET must be configured (minimum 32 characters)" },
      503
    );
  const d = await request.json().catch(() => null);
  const username = clean(d?.username, 80);
  const password = String(d?.password || "");
  if (!username || !password)
    return json({ error: "Username and password required" }, 400);

  const ownerKey = env.OWNER_SETUP_KEY || env.ADMIN_PASSWORD || "";
  const ownerUser = env.ADMIN_USERNAME || "OWNER_SETUP_KEY";
  if (
    ownerKey &&
    password === ownerKey &&
    (username === "OWNER_SETUP_KEY" || username === ownerUser)
  ) {
    const token = await makeToken(
      { username: "Akshay (Owner)", role: "admin", permissions: ["*"] },
      env.JWT_SECRET
    );
    await logAudit(db, "Akshay (Owner)", "admin", "login", "owner_portal");
    return json({
      token,
      username: "Akshay (Owner)",
      role: "admin",
      permissions: ["*"],
    });
  }

  if (db) {
    const staff = await db
      .prepare(
        "SELECT id,username,role,password_hash,permissions_json,active FROM staff_users WHERE username=?"
      )
      .bind(username)
      .first();
    if (staff && (await checkPassword(password, staff.password_hash || ""))) {
      if (staff.active === 0)
        return json({ error: "Staff account suspended" }, 403);
      if (!String(staff.password_hash).startsWith("pbkdf2$")) {
        await db
          .prepare("UPDATE staff_users SET password_hash=? WHERE id=?")
          .bind(await hashPassword(password), staff.id)
          .run();
      }
      const role = staff.role === "admin" ? "admin" : "moderator";
      const permissions =
        role === "admin"
          ? ["*"]
          : safeArr(staff.permissions_json, MOD_PERMISSIONS).filter((p) =>
              MOD_PERMISSIONS.includes(p)
            );
      const token = await makeToken(
        {
          username: staff.username,
          role,
          staff_id: staff.id,
          permissions,
        },
        env.JWT_SECRET
      );
      await logAudit(db, staff.username, role, "login", "portal");
      return json({ token, username: staff.username, role, permissions });
    }
  }
  return json({ error: "Invalid username or password" }, 401);
}

async function memberRegister(request, env, db) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32)
    return json({ error: "Authentication unavailable" }, 503);
  const d = await request.json().catch(() => null);
  const username = clean(d?.username, 40).replace(/[^a-zA-Z0-9_.-]/g, "");
  const email = clean(d?.email, 160).toLowerCase();
  const password = String(d?.password || "");
  const displayName = clean(d?.display_name || username, 80);
  if (username.length < 3 || !validEmail(email) || password.length < 8)
    return json(
      {
        error:
          "Username (3+ chars), valid email, and password (8+ chars) required",
      },
      400
    );
  const exists = await db
    .prepare("SELECT id FROM members WHERE username=? OR email=?")
    .bind(username, email)
    .first();
  if (exists)
    return json({ error: "Username or email already registered" }, 409);
  const ts = nowISO();
  const res = await db
    .prepare(
      "INSERT INTO members(username,email,password_hash,display_name,avatar_url,bio,coins,status,created_at) VALUES(?,?,?,?,?,?,0,'active',?)"
    )
    .bind(
      username,
      email,
      await hashPassword(password),
      displayName,
      safeMediaUrl(d?.avatar_url),
      clean(d?.bio, 300),
      ts
    )
    .run();
  const memberId = res.meta?.last_row_id;
  await notifyMember(
    db,
    memberId,
    "Welcome to AKSHAY CREATION Member Portal."
  );
  const token = await makeToken(
    { member_id: memberId, username, email, role: "member" },
    env.JWT_SECRET,
    7 * 24 * 60 * 60 * 1000
  );
  return json({
    ok: true,
    token,
    member: {
      id: memberId,
      username,
      email,
      display_name: displayName,
      coins: 0,
      status: "active",
    },
  });
}

async function memberLogin(request, env, db) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32)
    return json({ error: "Authentication unavailable" }, 503);
  const d = await request.json().catch(() => null);
  const identifier = clean(d?.identifier || d?.username || d?.email, 160).toLowerCase();
  const password = String(d?.password || "");
  if (!identifier || !password)
    return json({ error: "Email/username and password required" }, 400);
  const m = await db
    .prepare("SELECT * FROM members WHERE lower(email)=? OR lower(username)=?")
    .bind(identifier, identifier)
    .first();
  if (!m || !(await checkPassword(password, m.password_hash || "")))
    return json({ error: "Invalid credentials" }, 401);
  if (m.status !== "active")
    return json({ error: "Member account is suspended" }, 403);
  const token = await makeToken(
    { member_id: m.id, username: m.username, email: m.email, role: "member" },
    env.JWT_SECRET,
    7 * 24 * 60 * 60 * 1000
  );
  return json({
    ok: true,
    token,
    member: {
      id: m.id,
      username: m.username,
      email: m.email,
      display_name: m.display_name || m.username,
      avatar_url: m.avatar_url || "",
      bio: m.bio || "",
      coins: +m.coins || 0,
      status: m.status,
    },
  });
}

async function memberDashboard(request, env, db) {
  const u = await auth(request, env);
  if (!u || u.role !== "member")
    return json({ error: "Member login required" }, 401);
  const m = await db
    .prepare(
      "SELECT id,username,email,display_name,avatar_url,bio,coins,status,created_at FROM members WHERE id=?"
    )
    .bind(+u.member_id)
    .first();
  if (!m || m.status !== "active")
    return json({ error: "Account inactive" }, 403);

  const [txRows, rewardsRows, redemptionsRows, notifRows, ordersRows, bookingsRows, appsRows] =
    await Promise.all([
      db
        .prepare(
          "SELECT id,delta,balance_after,reason,actor,created_at FROM coin_transactions WHERE member_id=? ORDER BY id DESC LIMIT 50"
        )
        .bind(m.id)
        .all(),
      db
        .prepare(
          "SELECT id,title,description,cost_coins,stock FROM rewards WHERE active=1 ORDER BY cost_coins ASC,id DESC"
        )
        .all(),
      db
        .prepare(
          "SELECT id,reward_id,reward_title,coins_spent,status,created_at FROM reward_redemptions WHERE member_id=? ORDER BY id DESC LIMIT 30"
        )
        .bind(m.id)
        .all(),
      db
        .prepare(
          "SELECT id,message,is_read,created_at FROM member_notifications WHERE member_id=? ORDER BY id DESC LIMIT 30"
        )
        .bind(m.id)
        .all(),
      db
        .prepare(
          "SELECT o.order_id,o.product_title,o.amount_inr,o.utr,o.status,o.created_at,CASE WHEN o.status='PAID' THEN p.download_url ELSE '' END AS download_url FROM orders o LEFT JOIN products p ON p.id=o.product_id WHERE o.member_id=? OR lower(o.customer_email)=lower(?) ORDER BY o.id DESC LIMIT 30"
        )
        .bind(m.id, m.email)
        .all(),
      db
        .prepare(
          "SELECT id,service_type,details,status,created_at FROM bookings WHERE member_id=? OR lower(client_email)=lower(?) ORDER BY id DESC LIMIT 30"
        )
        .bind(m.id, m.email)
        .all(),
      db
        .prepare(
          "SELECT id,name,platform,handle,status,created_at FROM creators WHERE member_id=? ORDER BY id DESC LIMIT 20"
        )
        .bind(m.id)
        .all(),
    ]);

  return json({
    member: { ...m, coins: +m.coins || 0 },
    transactions: txRows.results || [],
    rewards: rewardsRows.results || [],
    redemptions: redemptionsRows.results || [],
    notifications: notifRows.results || [],
    orders: ordersRows.results || [],
    bookings: bookingsRows.results || [],
    applications: appsRows.results || [],
  });
}

async function memberAction(request, env, db) {
  const u = await auth(request, env);
  if (!u || u.role !== "member")
    return json({ error: "Member login required" }, 401);
  const body = await request.json().catch(() => null);
  const action = clean(body?.action, 40);
  const mid = +u.member_id;

  if (action === "update_profile") {
    const displayName = clean(body?.display_name, 80);
    const bio = clean(body?.bio, 300);
    const avatarUrl = safeMediaUrl(body?.avatar_url);
    if (!displayName) return json({ error: "Display name required" }, 400);
    await db
      .prepare(
        "UPDATE members SET display_name=?,bio=?,avatar_url=? WHERE id=?"
      )
      .bind(displayName, bio, avatarUrl, mid)
      .run();
    return json({ ok: true });
  }

  if (action === "mark_notifications_read") {
    await db
      .prepare("UPDATE member_notifications SET is_read=1 WHERE member_id=?")
      .bind(mid)
      .run();
    return json({ ok: true });
  }

  if (action === "redeem_reward") {
    const rewardId = +body?.reward_id;
    const reward = await db
      .prepare("SELECT * FROM rewards WHERE id=? AND active=1")
      .bind(rewardId)
      .first();
    if (!reward) return json({ error: "Reward not available" }, 404);
    const cost = Math.max(1, Math.trunc(+reward.cost_coins || 0));
    if (reward.stock !== undefined && +reward.stock === 0)
      return json({ error: "Reward out of stock" }, 409);

    const adj = await adjustMemberCoins(
      db,
      mid,
      -cost,
      `Redeemed reward: ${reward.title}`,
      `member:${u.username}`
    );
    if (adj.error) return json({ error: adj.error }, 400);
    if (+reward.stock > 0) {
      await db
        .prepare("UPDATE rewards SET stock=stock-1 WHERE id=? AND stock>0")
        .bind(reward.id)
        .run();
    }
    await db
      .prepare(
        "INSERT INTO reward_redemptions(member_id,reward_id,reward_title,coins_spent,status,created_at) VALUES(?,?,?,?, 'pending', ?)"
      )
      .bind(mid, reward.id, reward.title, cost, nowISO())
      .run();
    return json({ ok: true, coins: adj.coins });
  }

  return json({ error: "Unsupported member action" }, 400);
}

async function buildAnalyticsSummary(db) {
  const [total30, recent5m, byDay, byDevice, byPage] = await Promise.all([
    db
      .prepare(
        "SELECT COUNT(*) views, COUNT(DISTINCT visitor_hash) visitors FROM analytics_events WHERE created_at >= datetime('now','-30 day')"
      )
      .first()
      .catch(() => ({ views: 0, visitors: 0 })),
    db
      .prepare(
        "SELECT COUNT(DISTINCT visitor_hash) active_5m FROM analytics_events WHERE created_at >= datetime('now','-5 minutes')"
      )
      .first()
      .catch(() => ({ active_5m: 0 })),
    db
      .prepare(
        "SELECT substr(created_at,1,10) day, COUNT(*) views, COUNT(DISTINCT visitor_hash) visitors FROM analytics_events WHERE created_at >= datetime('now','-30 day') GROUP BY substr(created_at,1,10) ORDER BY day DESC LIMIT 30"
      )
      .all()
      .catch(() => ({ results: [] })),
    db
      .prepare(
        "SELECT COALESCE(NULLIF(device,''),'unknown') device, COUNT(*) events FROM analytics_events WHERE created_at >= datetime('now','-30 day') GROUP BY device ORDER BY events DESC"
      )
      .all()
      .catch(() => ({ results: [] })),
    db
      .prepare(
        "SELECT COALESCE(NULLIF(page,''),'/') page, COUNT(*) views FROM analytics_events WHERE created_at >= datetime('now','-30 day') GROUP BY page ORDER BY views DESC LIMIT 15"
      )
      .all()
      .catch(() => ({ results: [] })),
  ]);

  const days = byDay.results || [];
  const last7 = days.slice(0, 7).reduce((acc, r) => acc + (+r.views || 0), 0);
  return {
    views_30d: +total30?.views || 0,
    visitors_30d: +total30?.visitors || 0,
    views_7d: last7,
    active_visitors_5m: +recent5m?.active_5m || 0,
    daily: days,
    devices: byDevice.results || [],
    pages: byPage.results || [],
  };
}

async function dashboard(request, env, db) {
  const u = await auth(request, env);
  if (!u) return json({ error: "Unauthorized" }, 401);
  const isOwner = u.role === "admin";
  const all = async (q, binds = []) => {
    const r = await db.prepare(q).bind(...binds).all();
    return r.results || [];
  };

  const [
    settings,
    creators,
    content_items,
    ads,
    charity_campaigns,
    pollsRows,
    bookings,
    analytics,
  ] = await Promise.all([
    getSettings(db),
    hasStaffPerm(u, "creators")
      ? all("SELECT * FROM creators ORDER BY id DESC")
      : Promise.resolve([]),
    hasStaffPerm(u, "content")
      ? all("SELECT * FROM content_items ORDER BY sort,id DESC")
      : Promise.resolve([]),
    hasStaffPerm(u, "content")
      ? all("SELECT * FROM ads ORDER BY sort,id DESC")
      : Promise.resolve([]),
    hasStaffPerm(u, "campaigns")
      ? all("SELECT * FROM charity_campaigns ORDER BY id DESC")
      : Promise.resolve([]),
    hasStaffPerm(u, "polls")
      ? all("SELECT * FROM polls ORDER BY id DESC")
      : Promise.resolve([]),
    hasStaffPerm(u, "bookings")
      ? all("SELECT * FROM bookings ORDER BY id DESC")
      : Promise.resolve([]),
    isOwner
      ? buildAnalyticsSummary(db)
      : Promise.resolve({
          views_30d: 0,
          visitors_30d: 0,
          views_7d: 0,
          active_visitors_5m: 0,
          daily: [],
          devices: [],
          pages: [],
        }),
  ]);

  let products = [],
    orders = [],
    care = [],
    staff_users = [],
    members = [],
    rewards = [],
    redemptions = [],
    audit_logs = [];

  if (isOwner) {
    [
      products,
      orders,
      care,
      staff_users,
      members,
      rewards,
      redemptions,
      audit_logs,
    ] = await Promise.all([
      all("SELECT * FROM products ORDER BY id DESC"),
      all("SELECT * FROM orders ORDER BY id DESC"),
      all("SELECT * FROM care ORDER BY id DESC"),
      all(
        "SELECT id,username,role,permissions_json,active,created_at FROM staff_users ORDER BY id DESC"
      ),
      all(
        "SELECT id,username,email,display_name,coins,status,created_at FROM members ORDER BY id DESC LIMIT 200"
      ),
      all("SELECT * FROM rewards ORDER BY id DESC"),
      all(
        "SELECT r.*, m.username FROM reward_redemptions r LEFT JOIN members m ON m.id=r.member_id ORDER BY r.id DESC LIMIT 100"
      ),
      all("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100"),
    ]);
  }

  const polls = pollsRows.map((r) => ({ ...r, ...normalizePoll(r) }));
  return json({
    username: u.username,
    role: u.role,
    permissions: u.permissions || [],
    settings,
    creators,
    content_items,
    ads,
    charity_campaigns,
    products,
    orders,
    bookings,
    care,
    polls,
    staff_users: staff_users.map((s) => ({
      ...s,
      permissions: safeArr(s.permissions_json, MOD_PERMISSIONS),
    })),
    members,
    rewards,
    redemptions,
    audit_logs,
    analytics,
  });
}

const MAP = {
  creators: {
    table: "creators",
    perm: "creators",
    cols: ["name", "platform", "handle", "profile_url", "avatar_url", "bio", "status"],
  },
  content: {
    table: "content_items",
    perm: "content",
    cols: [
      "title",
      "format_type",
      "aspect_ratio",
      "category",
      "media_url",
      "thumbnail_url",
      "summary",
      "featured",
      "sort",
      "active",
    ],
  },
  ads: {
    table: "ads",
    perm: "content",
    cols: ["title", "badge", "media_url", "target_url", "sort", "active"],
  },
  charity: {
    table: "charity_campaigns",
    perm: "campaigns",
    cols: [
      "title",
      "banner_url",
      "target_amount",
      "raised_amount",
      "upi_id",
      "upi_name",
      "donate_link",
      "description",
      "active",
    ],
  },
  products: {
    table: "products",
    perm: null,
    cols: [
      "title",
      "category",
      "description",
      "price_inr",
      "image_url",
      "download_url",
      "active",
    ],
  },
  orders: { table: "orders", perm: null, cols: ["status"] },
  bookings: { table: "bookings", perm: "bookings", cols: ["status"] },
  care: { table: "care", perm: null, cols: ["status"] },
  rewards: {
    table: "rewards",
    perm: null,
    cols: ["title", "description", "cost_coins", "stock", "active"],
  },
};

async function adminResource(name, request, env, db) {
  const u = await auth(request, env);
  if (!u) return json({ error: "Unauthorized" }, 401);
  const body = await request.json().catch(() => null);
  if (!body?.action) return json({ error: "Invalid request" }, 400);

  if (
    ["care", "staff", "products", "orders", "members", "coins", "settings", "rewards", "redemptions"].includes(
      name
    ) &&
    u.role !== "admin"
  ) {
    return json({ error: "Owner access required" }, 403);
  }

  if (name === "settings") {
    const current = await getSettings(db);
    const d = body.data || {};
    const next = {
      ...current,
      ...d,
      portrait_url:
        d.portrait_url !== undefined
          ? safeMediaUrl(d.portrait_url) || current.portrait_url
          : current.portrait_url,
      sections: {
        ...current.sections,
        ...safeObj(d.sections, {}),
      },
    };
    await db
      .prepare(
        "INSERT INTO site_settings(id,settings_json,updated_at) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET settings_json=excluded.settings_json,updated_at=excluded.updated_at"
      )
      .bind(JSON.stringify(next), nowISO())
      .run();
    await logAudit(db, u.username, u.role, "settings_update", "site_settings");
    return json({ ok: true, settings: next });
  }

  if (name === "members") {
    const id = +body.id;
    if (body.action === "status") {
      const st = ["active", "suspended"].includes(body.status)
        ? body.status
        : "active";
      await db.prepare("UPDATE members SET status=? WHERE id=?").bind(st, id).run();
      await logAudit(db, u.username, u.role, "member_status", `member:${id}`, st);
      return json({ ok: true });
    }
    if (body.action === "adjust_coins") {
      const res = await adjustMemberCoins(
        db,
        id,
        body.delta,
        body.reason || "Owner coin adjustment",
        u.username
      );
      if (res.error) return json({ error: res.error }, 400);
      await logAudit(
        db,
        u.username,
        u.role,
        "member_coins",
        `member:${id}`,
        `delta=${body.delta} reason=${body.reason || ""}`
      );
      return json({ ok: true, coins: res.coins });
    }
    return json({ error: "Unsupported member action" }, 400);
  }

  if (name === "redemptions") {
    const id = +body.id;
    const st = ["pending", "fulfilled", "rejected"].includes(body.status)
      ? body.status
      : "fulfilled";
    await db
      .prepare("UPDATE reward_redemptions SET status=? WHERE id=?")
      .bind(st, id)
      .run();
    await logAudit(db, u.username, u.role, "redemption_status", `redemption:${id}`, st);
    return json({ ok: true });
  }

  if (name === "staff") {
    if (body.action === "create") {
      const username = clean(body.data?.username, 80);
      const password = String(body.data?.password || "");
      if (!username || password.length < 10)
        return json(
          { error: "Username and password (10+ characters) required" },
          400
        );
      const role = body.data?.role === "admin" ? "admin" : "moderator";
      const perms =
        role === "admin"
          ? ["*"]
          : safeArr(body.data?.permissions, MOD_PERMISSIONS).filter((p) =>
              MOD_PERMISSIONS.includes(p)
            );
      await db
        .prepare(
          "INSERT INTO staff_users(username,password_hash,role,permissions_json,active,created_at) VALUES(?,?,?,?,1,?)"
        )
        .bind(
          username,
          await hashPassword(password),
          role,
          JSON.stringify(perms),
          nowISO()
        )
        .run();
      await logAudit(db, u.username, u.role, "staff_create", username, role);
      return json({ ok: true });
    }
    if (body.action === "update") {
      const id = +body.id;
      const d = body.data || {};
      const sets = [],
        vals = [];
      if (d.permissions !== undefined) {
        const perms = safeArr(d.permissions, []).filter((p) =>
          MOD_PERMISSIONS.includes(p)
        );
        sets.push("permissions_json=?");
        vals.push(JSON.stringify(perms));
      }
      if (d.active !== undefined) {
        sets.push("active=?");
        vals.push(+d.active ? 1 : 0);
      }
      if (sets.length) {
        vals.push(id);
        await db
          .prepare(`UPDATE staff_users SET ${sets.join(",")} WHERE id=?`)
          .bind(...vals)
          .run();
        await logAudit(db, u.username, u.role, "staff_update", `staff:${id}`);
      }
      return json({ ok: true });
    }
    if (body.action === "delete") {
      await db.prepare("DELETE FROM staff_users WHERE id=?").bind(+body.id).run();
      await logAudit(db, u.username, u.role, "staff_delete", `staff:${+body.id}`);
      return json({ ok: true });
    }
    return json({ error: "Unsupported staff action" }, 400);
  }

  if (name === "polls") {
    if (!hasStaffPerm(u, "polls"))
      return json({ error: "Permission denied" }, 403);
    if (body.action === "create") {
      const q = clean(body.data?.question, 300);
      const opts = safeArr(body.data?.options, [])
        .map((x) => clean(x, 120))
        .filter(Boolean);
      if (!q || opts.length < 2 || opts.length > 8)
        return json({ error: "Question and 2–8 options required" }, 400);
      await db
        .prepare(
          "INSERT INTO polls(question,options_json,counts_json,priority_index,duration_hours,active,created_at) VALUES(?,?,?,?,?,1,?)"
        )
        .bind(
          q,
          JSON.stringify(opts),
          JSON.stringify(opts.map(() => 0)),
          Math.max(0, +body.data?.priority_index || 0),
          Math.min(720, Math.max(1, +body.data?.duration_hours || 48)),
          nowISO()
        )
        .run();
      await logAudit(db, u.username, u.role, "poll_create", q);
      return json({ ok: true });
    }
    if (body.action === "update") {
      const id = +body.id,
        d = body.data || {},
        sets = [],
        vals = [];
      if (d.question !== undefined) {
        sets.push("question=?");
        vals.push(clean(d.question, 300));
      }
      if (d.options !== undefined) {
        const o = safeArr(d.options, [])
          .map((x) => clean(x, 120))
          .filter(Boolean);
        if (o.length < 2 || o.length > 8)
          return json({ error: "2–8 options required" }, 400);
        sets.push("options_json=?");
        vals.push(JSON.stringify(o));
        sets.push("counts_json=?");
        vals.push(JSON.stringify(o.map(() => 0)));
      }
      for (const k of ["priority_index", "duration_hours", "active"]) {
        if (d[k] !== undefined) {
          sets.push(`${k}=?`);
          vals.push(
            k === "active" ? (+d[k] ? 1 : 0) : Math.max(0, +d[k] || 0)
          );
        }
      }
      if (sets.length) {
        vals.push(id);
        await db
          .prepare(`UPDATE polls SET ${sets.join(",")} WHERE id=?`)
          .bind(...vals)
          .run();
        await logAudit(db, u.username, u.role, "poll_update", `poll:${id}`);
      }
      return json({ ok: true });
    }
    if (body.action === "delete") {
      await db.prepare("DELETE FROM polls WHERE id=?").bind(+body.id).run();
      await logAudit(db, u.username, u.role, "poll_delete", `poll:${+body.id}`);
      return json({ ok: true });
    }
  }

  const m = MAP[name];
  if (!m) return json({ error: "Unknown resource" }, 404);
  if (m.perm && !hasStaffPerm(u, m.perm))
    return json({ error: "Permission denied" }, 403);

  if (body.action === "delete") {
    await db.prepare(`DELETE FROM ${m.table} WHERE id=?`).bind(+body.id).run();
    await logAudit(db, u.username, u.role, `${name}_delete`, `${name}:${+body.id}`);
    return json({ ok: true });
  }

  if (body.action === "status") {
    const allowed =
      name === "orders"
        ? ["PENDING", "PAID", "REJECTED"]
        : ["new", "reviewing", "approved", "rejected", "completed"];
    const status = clean(body.status, 20);
    if (!allowed.includes(status))
      return json({ error: "Invalid status" }, 400);
    await db
      .prepare(`UPDATE ${m.table} SET status=? WHERE id=?`)
      .bind(status, +body.id)
      .run();
    await logAudit(
      db,
      u.username,
      u.role,
      `${name}_status`,
      `${name}:${+body.id}`,
      status
    );
    return json({ ok: true });
  }

  if (body.action === "create") {
    const d = body.data || {};
    if (name === "creators" && !d.status) d.status = "approved";
    const cols = m.cols.filter((c) => d[c] !== undefined && d[c] !== "");
    const vals = cols.map((c) => d[c]);
    cols.push("created_at");
    vals.push(nowISO());
    await db
      .prepare(
        `INSERT INTO ${m.table}(${cols.join(",")}) VALUES(${cols
          .map(() => "?")
          .join(",")})`
      )
      .bind(...vals)
      .run();
    await logAudit(
      db,
      u.username,
      u.role,
      `${name}_create`,
      clean(d.title || d.name || name, 100)
    );
    return json({ ok: true });
  }

  if (body.action === "update") {
    const d = body.data || {},
      cols = m.cols.filter((c) => d[c] !== undefined);
    if (!cols.length) return json({ ok: true });
    await db
      .prepare(
        `UPDATE ${m.table} SET ${cols.map((c) => c + "=?").join(",")} WHERE id=?`
      )
      .bind(...cols.map((c) => d[c]), +body.id)
      .run();
    await logAudit(db, u.username, u.role, `${name}_update`, `${name}:${+body.id}`);
    return json({ ok: true });
  }

  return json({ error: "Unsupported action" }, 400);
}

async function overview(db) {
  const [settings, creators, contentItems, ads, charities, products, pollsRows] =
    await Promise.all([
      getSettings(db),
      db
        .prepare(
          "SELECT id,name,platform,handle,profile_url,avatar_url,bio FROM creators WHERE status='approved' ORDER BY id DESC LIMIT 24"
        )
        .all(),
      db
        .prepare(
          "SELECT id,title,format_type,aspect_ratio,category,media_url,thumbnail_url,summary,featured,sort FROM content_items WHERE active=1 ORDER BY featured DESC,sort ASC,id DESC LIMIT 36"
        )
        .all()
        .catch(() => ({ results: [] })),
      db
        .prepare(
          "SELECT id,title,badge,media_url,target_url,sort FROM ads WHERE active=1 ORDER BY sort,id DESC"
        )
        .all(),
      db
        .prepare(
          "SELECT id,title,banner_url,target_amount,raised_amount,description,donate_link FROM charity_campaigns WHERE active=1 ORDER BY id DESC"
        )
        .all(),
      db
        .prepare(
          "SELECT id,title,category,description,price_inr,image_url FROM products WHERE active=1 ORDER BY id DESC"
        )
        .all(),
      db
        .prepare("SELECT * FROM polls WHERE active=1 ORDER BY priority_index,id DESC")
        .all(),
    ]);

  return json({
    settings,
    creators: creators.results || [],
    content_items: contentItems.results || [],
    ads: ads.results || [],
    charities: charities.results || [],
    products: products.results || [],
    polls: (pollsRows.results || []).map(normalizePoll),
  });
}

async function vote(request, env, db) {
  const d = await request.json().catch(() => null),
    id = +d?.poll_id,
    idx = +d?.option_index;
  if (!Number.isInteger(id) || !Number.isInteger(idx) || idx < 0)
    return json({ error: "Invalid vote" }, 400);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const salt = env.ANALYTICS_SALT || env.JWT_SECRET || "";
  if (!salt) return json({ error: "Voting temporarily unavailable" }, 503);
  const voterHash = await hmac(
    b64url(
      encoder.encode(ip + "|" + (request.headers.get("User-Agent") || "").slice(0, 120))
    ),
    salt
  );
  const row = await db
    .prepare("SELECT * FROM polls WHERE id=? AND active=1")
    .bind(id)
    .first();
  if (!row) return json({ error: "Poll not found" }, 404);
  const p = normalizePoll(row);
  if (idx >= p.options.length) return json({ error: "Invalid option" }, 400);
  try {
    await db
      .prepare(
        "INSERT INTO poll_votes(poll_id,voter_hash,option_index,created_at) VALUES(?,?,?,?)"
      )
      .bind(id, voterHash, idx, nowISO())
      .run();
    p.counts[idx]++;
    await db
      .prepare("UPDATE polls SET counts_json=? WHERE id=?")
      .bind(JSON.stringify(p.counts), id)
      .run();
    return json({ ok: true, poll: { ...p, total_votes: p.total_votes + 1 } });
  } catch {
    return json(
      { error: "A vote from this connection has already been recorded" },
      409
    );
  }
}

async function analytics(request, env, db) {
  const d = await request.json().catch(() => null);
  const visitor = clean(d?.visitor_id, 100);
  const event = clean(d?.event_name || "page_view", 40);
  const page = clean(d?.page || "/", 300);
  if (
    !/^[a-zA-Z0-9_-]{12,100}$/.test(visitor) ||
    !/^[a-z0-9_-]{2,40}$/i.test(event)
  )
    return json({ error: "Invalid analytics event" }, 400);
  const salt = env.ANALYTICS_SALT || env.JWT_SECRET;
  if (!salt) return json({ ok: false }, 503);
  const visitorHash = await hmac(visitor, salt);
  const device = clean(d?.device || "unknown", 20);
  const referrer = clean(d?.referrer || "", 300);
  await db
    .prepare(
      "INSERT INTO analytics_events(visitor_hash,event_name,page,referrer,device,created_at) VALUES(?,?,?,?,?,?)"
    )
    .bind(visitorHash, event, page, referrer, device, nowISO())
    .run();
  return json({ ok: true });
}

async function liveAdmin(request, env, db) {
  const u = await auth(request, env);
  if (!u) return json({ error: "Unauthorized" }, 401);
  if (!hasStaffPerm(u, "content"))
    return json({ error: "Permission denied" }, 403);
  if (request.method === "GET") {
    const row = await db
      .prepare("SELECT title,youtube_url,active FROM live_stream WHERE id=1")
      .first();
    return json({ live: row || { title: "", youtube_url: "", active: 0 } });
  }
  const d = await request.json().catch(() => ({})),
    active = d.active ? 1 : 0,
    url = youtubeLink(d.youtube_url);
  if (active && !url)
    return json({ error: "Valid YouTube URL required" }, 400);
  await db
    .prepare(
      "INSERT INTO live_stream(id,title,youtube_url,active,updated_at) VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,youtube_url=excluded.youtube_url,active=excluded.active,updated_at=excluded.updated_at"
    )
    .bind(clean(d.title, 180), url, active, nowISO())
    .run();
  await logAudit(
    db,
    u.username,
    u.role,
    "live_stream",
    "live:1",
    `active=${active} title=${clean(d.title, 80)}`
  );
  return json({ ok: true });
}

async function handle(request, env) {
  const originInfo = corsHeaders(request, env);
  if (!originInfo.permitted)
    return json({ error: "Origin not allowed" }, 403, originInfo.headers);
  if (request.method === "OPTIONS")
    return new Response(null, { status: 204, headers: originInfo.headers });

  const url = new URL(request.url),
    path = url.pathname,
    db = getDb(env);
  const reply = async (r) => {
    const h = new Headers(r.headers);
    for (const [k, v] of Object.entries(originInfo.headers)) h.set(k, v);
    return new Response(r.body, { status: r.status, headers: h });
  };

  if (!path.startsWith("/api/")) {
    if (env.ASSETS?.fetch) return env.ASSETS.fetch(request);
    return new Response("Not found", { status: 404 });
  }
  if (!db) return reply(json({ error: "D1 database binding not found" }, 500));

  try {
    await ensureSchema(db);
    const maybeUser = await auth(request, env);
    let r;

    if (path === "/api/auth/login" && request.method === "POST")
      r = await login(request, env, db);
    else if (path === "/api/member/register" && request.method === "POST")
      r = await memberRegister(request, env, db);
    else if (path === "/api/member/login" && request.method === "POST")
      r = await memberLogin(request, env, db);
    else if (path === "/api/member/dashboard" && request.method === "GET")
      r = await memberDashboard(request, env, db);
    else if (path === "/api/member/action" && request.method === "POST")
      r = await memberAction(request, env, db);
    else if (path === "/api/admin/dashboard" && request.method === "GET")
      r = await dashboard(request, env, db);
    else if (path === "/api/admin/live-set") r = await liveAdmin(request, env, db);
    else if (path === "/api/admin/upload" && request.method === "POST") {
      const u = await auth(request, env);
      if (!u) return reply(json({ error: "Unauthorized" }, 401));
      if (!env.MEDIA_BUCKET)
        return reply(
          json(
            { error: "R2 bucket binding MEDIA_BUCKET is not configured" },
            503
          )
        );
      const d = await request.json().catch(() => null);
      const data = String(d?.data || "");
      const m = data.match(
        /^data:(image\/(?:png|jpeg|webp|gif)|video\/mp4);base64,([A-Za-z0-9+/=]+)$/
      );
      if (!m)
        return reply(
          json(
            {
              error:
                "Only PNG, JPEG, WEBP, GIF and MP4 data URLs are accepted",
            },
            400
          )
        );
      const bytes = Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0));
      const max = m[1].startsWith("video/")
        ? 50 * 1024 * 1024
        : 8 * 1024 * 1024;
      if (bytes.byteLength > max)
        return reply(json({ error: "File too large" }, 413));
      const ext = m[1].split("/")[1].replace("jpeg", "jpg");
      const key = `uploads/${new Date().toISOString().slice(0, 10)}/${crypto.randomUUID()}.${ext}`;
      await env.MEDIA_BUCKET.put(key, bytes, {
        httpMetadata: { contentType: m[1] },
      });
      const base = (env.MEDIA_PUBLIC_URL || "").replace(/\/$/, "");
      await logAudit(db, u.username, u.role, "media_upload", key);
      r = json({ ok: true, key, url: base ? `${base}/${key}` : "" });
    } else if (path.startsWith("/api/admin/") && request.method === "POST")
      r = await adminResource(
        path.slice("/api/admin/".length),
        request,
        env,
        db
      );
    else if (path === "/api/public/overview" && request.method === "GET")
      r = await overview(db);
    else if (path === "/api/public/live" && request.method === "GET") {
      const live = await db
        .prepare("SELECT title,youtube_url,active FROM live_stream WHERE id=1")
        .first();
      r = json({ live: live && +live.active ? live : null });
    } else if (path === "/api/public/presence" && request.method === "POST")
      r = await analytics(request, env, db);
    else if (path === "/api/polls/vote" && request.method === "POST")
      r = await vote(request, env, db);
    else if (path === "/api/creators/apply" && request.method === "POST") {
      const d = await request.json().catch(() => null);
      if (!d || !clean(d.name, 100) || !clean(d.handle, 100))
        r = json({ error: "Name and handle required" }, 400);
      else {
        const mid = maybeUser?.role === "member" ? +maybeUser.member_id : null;
        await db
          .prepare(
            "INSERT INTO creators(name,platform,handle,profile_url,avatar_url,bio,status,member_id,created_at) VALUES(?,?,?,?,?,?,'pending',?,?)"
          )
          .bind(
            clean(d.name, 100),
            clean(d.platform, 40),
            clean(d.handle, 100),
            safeMediaUrl(d.profile_url),
            safeMediaUrl(d.avatar_url),
            clean(d.bio, 1000),
            mid,
            nowISO()
          )
          .run();
        if (mid)
          await notifyMember(
            db,
            mid,
            `Creator application submitted for ${clean(d.name, 80)} (Status: pending).`
          );
        r = json({ ok: true, status: "pending" });
      }
    } else if (path === "/api/services/book" && request.method === "POST") {
      const d = await request.json().catch(() => null);
      if (
        !d ||
        !clean(d.client_name, 100) ||
        !validEmail(d.client_email) ||
        !clean(d.details, 3000)
      )
        r = json(
          { error: "Please provide name, valid email and details" },
          400
        );
      else {
        const mid = maybeUser?.role === "member" ? +maybeUser.member_id : null;
        await db
          .prepare(
            "INSERT INTO bookings(service_type,client_name,client_email,client_contact,details,status,member_id,created_at) VALUES(?,?,?,?,?,'new',?,?)"
          )
          .bind(
            clean(d.service_type, 80) || "Collaboration / Service",
            clean(d.client_name, 100),
            clean(d.client_email, 160),
            clean(d.client_contact, 80),
            clean(d.details, 3000),
            mid,
            nowISO()
          )
          .run();
        if (mid)
          await notifyMember(
            db,
            mid,
            `Booking request received (${clean(d.service_type, 60) || "Collaboration"}).`
          );
        r = json({ ok: true });
      }
    } else if (path === "/api/care/submit" && request.method === "POST") {
      const d = await request.json().catch(() => null);
      if (
        !d ||
        !d.consent ||
        !clean(d.applicant_name, 100) ||
        !clean(d.private_details, 5000)
      )
        r = json({ error: "Consent, name and details are required" }, 400);
      else {
        await db
          .prepare(
            "INSERT INTO care(applicant_name,contact_info,case_title,private_details,consent_granted,status,created_at) VALUES(?,?,?,?,1,'new',?)"
          )
          .bind(
            clean(d.applicant_name, 100),
            clean(d.contact_info, 200),
            clean(d.case_title, 180),
            clean(d.private_details, 5000),
            nowISO()
          )
          .run();
        r = json({ ok: true });
      }
    } else if (path === "/api/checkout/upi-submit" && request.method === "POST") {
      const d = await request.json().catch(() => null),
        product = await db
          .prepare("SELECT id,title,price_inr FROM products WHERE id=? AND active=1")
          .bind(+d?.product_id)
          .first();
      if (
        !product ||
        !clean(d?.customer_name, 100) ||
        !validEmail(d?.customer_email) ||
        !/^\w{8,30}$/.test(clean(d?.utr, 30))
      )
        r = json(
          { error: "Valid product, customer details and UTR are required" },
          400
        );
      else {
        const orderId =
          "AKC_" + crypto.randomUUID().replace(/-/g, "").toUpperCase();
        const mid = maybeUser?.role === "member" ? +maybeUser.member_id : null;
        await db
          .prepare(
            "INSERT INTO orders(order_id,product_id,product_title,amount_inr,customer_name,customer_email,utr,status,member_id,created_at) VALUES(?,?,?,?,?,?,?,'PENDING',?,?)"
          )
          .bind(
            orderId,
            product.id,
            product.title,
            product.price_inr,
            clean(d.customer_name, 100),
            clean(d.customer_email, 160),
            clean(d.utr, 30),
            mid,
            nowISO()
          )
          .run();
        if (mid)
          await notifyMember(
            db,
            mid,
            `Order ${orderId} created with PENDING status for ${product.title}.`
          );
        r = json({ ok: true, order_id: orderId, status: "PENDING" });
      }
    } else if (path === "/api/checkout/verify" && request.method === "GET") {
      const id = clean(url.searchParams.get("order_id"), 80);
      const o = await db
        .prepare(
          "SELECT o.status,p.download_url FROM orders o LEFT JOIN products p ON p.id=o.product_id WHERE o.order_id=?"
        )
        .bind(id)
        .first();
      r = o
        ? json({
            status: o.status,
            download_url: o.status === "PAID" ? o.download_url || "" : "",
          })
        : json({ status: "NOT_FOUND" }, 404);
    } else r = json({ error: "API route not found" }, 404);

    return reply(r);
  } catch (e) {
    return reply(
      json(
        {
          error: "Server error",
          detail:
            env.ENVIRONMENT === "development"
              ? String(e?.message || e)
              : undefined,
        },
        500
      )
    );
  }
}

export default { fetch: handle };
