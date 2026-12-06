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

// Token signing secret: JWT_SECRET (recommended), else the owner password. No hard-coded fallback.
const getSecret = (env) =>
  env.JWT_SECRET || env.ADMIN_PASSWORD || env.OWNER_SETUP_KEY || "";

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
  const secret = getSecret(env);
  if (!secret) return null;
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
  portrait_url: "",
  teaser_video_url: "https://www.instagram.com/reel/DdFscaYtigm/",
  featured_reel_url: "https://www.instagram.com/reel/DdFscaYtigm/",
  resolved_mp4_url: "",
  youtube_media_url: "",
  instagram_media_url: "",
  media_sync_status: "done",
  media_synced_at: "",
  teaser_badge: "2027 CHAPTER LOADING · SIGNAL",
  teaser_headline: "A new journey begins — keep building your quiet momentum.",
  teaser_quote:
    "You don’t need noise to prove your direction. Keep showing up, stay sharp, and let the work speak when the next chapter opens.",
  banner_announcement: "",
  subscriber_milestone_label: "158K+",
  subscriber_milestone_note: "Manual creator milestone (not a live API count)",
  youtube_url: "https://youtube.com/@akshaycreationshorts",
  instagram_url: "https://www.instagram.com/akshaycreation_offl",
  personal_instagram_url: "https://www.instagram.com/its.akshay.here_",
  linktree_url: "https://linktr.ee/collab.akshaycreation",
  business_email: "collab.akshaycreation@gmail.com",
  sections: {
    teaser: true,
    about: true,
    content: true,
    live: true,
    community: true,
    store: true,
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

let schemaReady = false;

async function ensureSchema(db) {
  if (!db || schemaReady) return;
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
    `CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT NOT NULL,role TEXT NOT NULL,action TEXT NOT NULL,target TEXT,detail TEXT,created_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS media_assets(id TEXT PRIMARY KEY,mime TEXT NOT NULL,data_b64 TEXT NOT NULL,created_at TEXT)`,
  ];
  for (const q of sql) {
    await db.prepare(q).run().catch(() => {});
  }

  const alters = [
    "ALTER TABLE polls ADD COLUMN options_json TEXT",
    "ALTER TABLE polls ADD COLUMN counts_json TEXT",
    "ALTER TABLE polls ADD COLUMN priority_index INTEGER DEFAULT 0",
    "ALTER TABLE polls ADD COLUMN duration_hours REAL DEFAULT 48",
    "ALTER TABLE polls ADD COLUMN created_at TEXT",
    "ALTER TABLE staff_users ADD COLUMN permissions_json TEXT",
    "ALTER TABLE staff_users ADD COLUMN active INTEGER DEFAULT 1",
  ];
  for (const q of alters) {
    await db.prepare(q).run().catch(() => {});
  }

  await db
    .prepare(
      "INSERT OR IGNORE INTO site_settings(id,settings_json,updated_at) VALUES(1,?,?)"
    )
    .bind(JSON.stringify(DEFAULT_SETTINGS), nowISO())
    .run()
    .catch(() => {});

  schemaReady = true;
}

async function getSettings(db) {
  if (!db) return DEFAULT_SETTINGS;
  const row = await db
    .prepare("SELECT settings_json FROM site_settings WHERE id=1")
    .first()
    .catch(() => null);
  const saved = safeObj(row?.settings_json, {});
  const reelUrl =
    saved.featured_reel_url !== undefined
      ? safeMediaUrl(saved.featured_reel_url)
      : saved.teaser_video_url !== undefined
      ? safeMediaUrl(saved.teaser_video_url)
      : DEFAULT_SETTINGS.featured_reel_url;
  return {
    ...DEFAULT_SETTINGS,
    ...saved,
    featured_reel_url: reelUrl,
    teaser_video_url:
      saved.teaser_video_url !== undefined
        ? safeMediaUrl(saved.teaser_video_url) || reelUrl
        : reelUrl,
    sections: { ...DEFAULT_SETTINGS.sections, ...safeObj(saved.sections, {}) },
  };
}

async function logAudit(db, actor, role, action, target = "", detail = "") {
  if (!db) return;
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
  const s = clean(v, 3000000);
  if (!s) return "";
  if (s.startsWith("/")) return s;
  if (/^data:(?:image\/(?:png|jpeg|webp|gif)|video\/(?:mp4|webm));base64,/i.test(s))
    return s;
  try {
    const u = new URL(s);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : "";
  } catch {
    return "";
  }
}

async function resolveInstagramDirectVideo(reelUrl) {
  try {
    const u = new URL(String(reelUrl || "").trim());
    if (!u.hostname.toLowerCase().includes("instagram.com")) return "";
    const m = u.pathname.match(/\/(?:reel|p|tv)\/([A-Za-z0-9_-]+)/);
    if (!m || !m[1]) return "";
    const cleanPage = `https://www.instagram.com/reel/${m[1]}/`;
    const res = await fetch(cleanPage, {
      headers: {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml",
      },
    });
    if (!res.ok) return "";
    const html = await res.text();
    const ogVid =
      html.match(/<meta[^>]+property=["']og:video(?::secure_url)?["'][^>]+content=["']([^"']+)["']/i)?.[1] ||
      html.match(/"video_url"\s*:\s*"([^"]+)"/i)?.[1] ||
      "";
    if (!ogVid) return "";
    return ogVid
      .replace(/&amp;/g, "&")
      .replace(/\\u0026/g, "&")
      .replace(/\\\//g, "/");
  } catch {
    return "";
  }
}

async function login(request, env, db) {
  const secret = getSecret(env);
  if (!secret)
    return json(
      { error: "Server not configured: set ADMIN_PASSWORD in Cloudflare variables" },
      500
    );
  const d = await request.json().catch(() => null);
  const username = clean(d?.username, 80);
  const password = String(d?.password || "");
  if (!username || !password) {
    return json({ error: "Username and password required" }, 400);
  }

  const ownerUsers = [
    env.ADMIN_USERNAME,
    "OWNER_SETUP_KRY",
    "OWNER_SETUP_KEY",
  ]
    .map((x) => String(x || "").trim())
    .filter(Boolean);
  const ownerPasswords = [env.OWNER_SETUP_KEY, env.ADMIN_PASSWORD]
    .map((x) => String(x || ""))
    .filter(Boolean);

  if (ownerUsers.includes(username) && ownerPasswords.includes(password)) {
    const token = await makeToken(
      { username: "Akshay (Owner)", role: "admin", permissions: ["*"] },
      secret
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
      .first()
      .catch(() => null);
    if (staff && (await checkPassword(password, staff.password_hash || ""))) {
      if (staff.active === 0) {
        return json({ error: "Staff account suspended" }, 403);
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
        secret
      );
      await logAudit(db, staff.username, role, "login", "portal");
      return json({ token, username: staff.username, role, permissions });
    }
  }
  return json({ error: "Invalid username or password" }, 401);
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

async function buildAnalyticsSummary(db) {
  if (!db) {
    return {
      views_30d: 0,
      visitors_30d: 0,
      views_7d: 0,
      active_visitors_5m: 0,
      daily: [],
      devices: [],
      pages: [],
    };
  }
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
    if (!db) return [];
    const r = await db
      .prepare(q)
      .bind(...binds)
      .all()
      .catch(() => ({ results: [] }));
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
    audit_logs = [];

  if (isOwner) {
    [products, orders, care, staff_users, audit_logs] = await Promise.all([
      all("SELECT * FROM products ORDER BY id DESC"),
      all("SELECT * FROM orders ORDER BY id DESC"),
      all("SELECT * FROM care ORDER BY id DESC"),
      all(
        "SELECT id,username,role,permissions_json,active,created_at FROM staff_users ORDER BY id DESC"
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
};

async function adminResource(name, request, env, db) {
  const u = await auth(request, env);
  if (!u) return json({ error: "Unauthorized" }, 401);
  const body = await request.json().catch(() => null);
  if (!body?.action) return json({ error: "Invalid request" }, 400);

  if (
    ["care", "staff", "products", "orders", "settings"].includes(name) &&
    u.role !== "admin"
  ) {
    return json({ error: "Owner access required" }, 403);
  }

  if (name === "settings") {
    const current = await getSettings(db);
    const d = body.data || {};
    const nextReel =
      d.featured_reel_url !== undefined
        ? safeMediaUrl(d.featured_reel_url)
        : d.teaser_video_url !== undefined
        ? safeMediaUrl(d.teaser_video_url)
        : current.featured_reel_url;

    let resolvedMp4 = "";
    if (nextReel && nextReel.includes("instagram.com")) {
      resolvedMp4 = await resolveInstagramDirectVideo(nextReel);
    }

    const next = {
      ...current,
      ...d,
      portrait_url:
        d.portrait_url !== undefined
          ? safeMediaUrl(d.portrait_url)
          : current.portrait_url,
      teaser_video_url:
        d.teaser_video_url !== undefined
          ? safeMediaUrl(d.teaser_video_url) || nextReel
          : nextReel,
      featured_reel_url: nextReel,
      resolved_mp4_url: resolvedMp4,
      youtube_media_url:
        d.youtube_media_url !== undefined
          ? safeMediaUrl(d.youtube_media_url)
          : current.youtube_media_url,
      instagram_media_url:
        d.instagram_media_url !== undefined
          ? safeMediaUrl(d.instagram_media_url)
          : current.instagram_media_url,
      media_sync_status: "done",
      media_synced_at: nowISO(),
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

  if (name === "staff") {
    if (body.action === "create") {
      const username = clean(body.data?.username, 80);
      const password = String(body.data?.password || "");
      if (!username || password.length < 8)
        return json(
          { error: "Username and password (8+ characters) required" },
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
  const settings = await getSettings(db);
  if (!db) {
    return json({
      settings,
      creators: [],
      content_items: [],
      ads: [],
      charities: [],
      products: [],
      polls: [],
    });
  }
  const qAll = (sql) => db.prepare(sql).all().catch(() => ({ results: [] }));
  const [creators, contentItems, ads, charities, products, pollsRows] =
    await Promise.all([
      qAll(
        "SELECT id,name,platform,handle,profile_url,avatar_url,bio FROM creators WHERE status='approved' ORDER BY id DESC LIMIT 24"
      ),
      qAll(
        "SELECT id,title,format_type,aspect_ratio,category,media_url,thumbnail_url,summary,featured,sort FROM content_items WHERE active=1 ORDER BY featured DESC,sort ASC,id DESC LIMIT 36"
      ),
      qAll(
        "SELECT id,title,badge,media_url,target_url,sort FROM ads WHERE active=1 ORDER BY sort,id DESC"
      ),
      qAll(
        "SELECT id,title,banner_url,target_amount,raised_amount,description,donate_link FROM charity_campaigns WHERE active=1 ORDER BY id DESC"
      ),
      qAll(
        "SELECT id,title,category,description,price_inr,image_url FROM products WHERE active=1 ORDER BY id DESC"
      ),
      qAll("SELECT * FROM polls WHERE active=1 ORDER BY priority_index,id DESC"),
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
  const salt = env.ANALYTICS_SALT || env.JWT_SECRET || "akc-vote-salt-2026";
  const voterHash = await hmac(
    b64url(
      encoder.encode(
        ip + "|" + (request.headers.get("User-Agent") || "").slice(0, 120)
      )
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
  if (!db) return json({ ok: true });
  const d = await request.json().catch(() => null);
  const visitor = clean(d?.visitor_id, 100);
  const event = clean(d?.event_name || "page_view", 40);
  const page = clean(d?.page || "/", 300);
  if (
    !/^[a-zA-Z0-9_-]{12,100}$/.test(visitor) ||
    !/^[a-z0-9_-]{2,40}$/i.test(event)
  )
    return json({ error: "Invalid analytics event" }, 400);
  const salt =
    env.ANALYTICS_SALT || env.JWT_SECRET || "akc-analytics-salt-2026";
  const visitorHash = await hmac(visitor, salt);
  const device = clean(d?.device || "unknown", 20);
  const referrer = clean(d?.referrer || "", 300);
  await db
    .prepare(
      "INSERT INTO analytics_events(visitor_hash,event_name,page,referrer,device,created_at) VALUES(?,?,?,?,?,?)"
    )
    .bind(visitorHash, event, page, referrer, device, nowISO())
    .run()
    .catch(() => {});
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

  if (path.startsWith("/media/") && request.method === "GET") {
    const id = path.slice("/media/".length).trim();
    if (!db || !id) return new Response("Not found", { status: 404 });
    await ensureSchema(db);
    const row = await db
      .prepare("SELECT mime,data_b64 FROM media_assets WHERE id=?")
      .bind(id)
      .first()
      .catch(() => null);
    if (!row) return new Response("Not found", { status: 404 });
    const bytes = Uint8Array.from(atob(row.data_b64), (c) => c.charCodeAt(0));
    return new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": row.mime,
        "Cache-Control": "public, max-age=86400",
        "Accept-Ranges": "bytes",
      },
    });
  }

  if (!path.startsWith("/api/")) {
    if (!env.ASSETS?.fetch) return new Response("Not found", { status: 404 });
    const res = await env.ASSETS.fetch(request);
    if (!(res.headers.get("Content-Type") || "").includes("text/html")) return res;
    // Auto-load /premium.js on every HTML page (skipped if index.html already has it)
    let hasPz = false;
    return new HTMLRewriter()
      .on('script[src$="premium.js"]', {
        element() {
          hasPz = true;
        },
      })
      .on("head", {
        element(e) {
          e.onEndTag((t) => {
            if (!hasPz) t.before('<script src="/premium.js"></script>', { html: true });
          });
        },
      })
      .transform(res);
  }

  try {
    await ensureSchema(db);
    let r;

    if (path === "/api/auth/login" && request.method === "POST")
      r = await login(request, env, db);
    else if (path === "/api/admin/dashboard" && request.method === "GET")
      r = await dashboard(request, env, db);
    else if (path === "/api/admin/live-set") r = await liveAdmin(request, env, db);
    else if (path === "/api/admin/upload" && request.method === "POST") {
      const u = await auth(request, env);
      if (!u) return reply(json({ error: "Unauthorized" }, 401));
      const d = await request.json().catch(() => null);
      const data = String(d?.data || "");
      const m = data.match(
        /^data:(image\/(?:png|jpeg|webp|gif)|video\/(?:mp4|webm));base64,([A-Za-z0-9+/=]+)$/
      );
      if (!m)
        return reply(
          json(
            {
              error:
                "Only PNG, JPEG, WEBP, GIF, MP4 and WEBM files are accepted",
            },
            400
          )
        );
      const bytes = Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0));
      const max = m[1].startsWith("video/")
        ? 25 * 1024 * 1024
        : 4 * 1024 * 1024;
      if (bytes.byteLength > max)
        return reply(json({ error: "File too large (max 25MB video / 4MB image)" }, 413));
      const ext = m[1].split("/")[1].replace("jpeg", "jpg");
      const assetId = `${crypto.randomUUID()}.${ext}`;
      const key = `uploads/${new Date().toISOString().slice(0, 10)}/${assetId}`;

      if (env.MEDIA_BUCKET) {
        await env.MEDIA_BUCKET.put(key, bytes, {
          httpMetadata: { contentType: m[1] },
        });
        const base = (env.MEDIA_PUBLIC_URL || "").replace(/\/$/, "");
        await logAudit(db, u.username, u.role, "media_upload", key);
        r = json({
          ok: true,
          status: "done",
          key,
          url: base ? `${base}/${key}` : `/media/${assetId}`,
        });
      } else if (db && bytes.byteLength <= 1800000) {
        await db
          .prepare(
            "INSERT OR REPLACE INTO media_assets(id,mime,data_b64,created_at) VALUES(?,?,?,?)"
          )
          .bind(assetId, m[1], m[2], nowISO())
          .run();
        await logAudit(db, u.username, u.role, "media_db_upload", assetId);
        r = json({
          ok: true,
          status: "done",
          key: assetId,
          url: `/media/${assetId}`,
        });
      } else {
        r = json({
          ok: true,
          status: "local_only",
          key: assetId,
          url: data,
        });
      }
    } else if (path.startsWith("/api/admin/") && request.method === "POST") {
      if (!db)
        return reply(json({ error: "D1 database binding not found" }, 500));
      r = await adminResource(
        path.slice("/api/admin/".length),
        request,
        env,
        db
      );
    } else if (path === "/api/public/overview" && request.method === "GET")
      r = await overview(db);
    else if (path === "/api/public/live" && request.method === "GET") {
      const live = db
        ? await db
            .prepare("SELECT title,youtube_url,active FROM live_stream WHERE id=1")
            .first()
            .catch(() => null)
        : null;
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
        await db
          .prepare(
            "INSERT INTO creators(name,platform,handle,profile_url,avatar_url,bio,status,created_at) VALUES(?,?,?,?,?,?,'pending',?)"
          )
          .bind(
            clean(d.name, 100),
            clean(d.platform, 40),
            clean(d.handle, 100),
            safeMediaUrl(d.profile_url),
            safeMediaUrl(d.avatar_url),
            clean(d.bio, 1000),
            nowISO()
          )
          .run();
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
        await db
          .prepare(
            "INSERT INTO bookings(service_type,client_name,client_email,client_contact,details,status,created_at) VALUES(?,?,?,?,?,'new',?)"
          )
          .bind(
            clean(d.service_type, 80) || "Collaboration / Service",
            clean(d.client_name, 100),
            clean(d.client_email, 160),
            clean(d.client_contact, 80),
            clean(d.details, 3000),
            nowISO()
          )
          .run();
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
          .prepare(
            "SELECT id,title,price_inr FROM products WHERE id=? AND active=1"
          )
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
        await db
          .prepare(
            "INSERT INTO orders(order_id,product_id,product_title,amount_inr,customer_name,customer_email,utr,status,created_at) VALUES(?,?,?,?,?,?,?,'PENDING',?)"
          )
          .bind(
            orderId,
            product.id,
            product.title,
            product.price_inr,
            clean(d.customer_name, 100),
            clean(d.customer_email, 160),
            clean(d.utr, 30),
            nowISO()
          )
          .run();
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
          detail: String(e?.message || e),
        },
        500
      )
    );
  }
}

export default { fetch: handle };
