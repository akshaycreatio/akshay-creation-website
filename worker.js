// Owner portal backend. Credentials are Cloudflare secrets (ADMIN_USER, ADMIN_PASS), never stored in code.
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const H = async (s) => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
async function authed(req, env) {
  const a = req.headers.get("Authorization") || "";
  if (!a.startsWith("Basic ") || !env.ADMIN_USER || !env.ADMIN_PASS) return false;
  let u = "";
  try { u = atob(a.slice(6)); } catch { return false; }
  const x = await H(u), y = await H(env.ADMIN_USER + ":" + env.ADMIN_PASS);
  let d = 0;
  for (let i = 0; i < 32; i++) d |= x[i] ^ y[i];
  return d === 0;
}
export default {
  async fetch(req, env) {
    if (new URL(req.url).pathname === "/api/content") {
      if (req.method === "GET") {
        const v = await env.KV.get("content");
        return J(v ? JSON.parse(v) : {});
      }
      if (req.method === "POST") {
        if (!(await authed(req, env))) {
          await new Promise((r) => setTimeout(r, 800));
          return J({ error: "Unauthorized" }, 401);
        }
        const b = await req.json().catch(() => null);
        if (!b) return J({ error: "Bad request" }, 400);
        if (b.check) return J({ ok: 1 });
        if (JSON.stringify(b.data || {}).length > 20000) return J({ error: "Too large" }, 400);
        await env.KV.put("content", JSON.stringify(b.data || {}));
        return J({ ok: 1 });
      }
    }
    return env.ASSETS.fetch(req);
  },
};
