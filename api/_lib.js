const crypto = require("crypto");

const COOKIE = "__Host-sui";
const MAX_AGE = 60 * 60 * 24 * 30; // 30 dias

const need = (k) => {
  const v = process.env[k];
  if (!v) throw new Error("env " + k + " ausente");
  return v;
};

const b64 = (b) => Buffer.from(b).toString("base64url");
const mac = (data) => crypto.createHmac("sha256", need("SESSION_SECRET")).update(data).digest();

function sign(payload) {
  const p = b64(JSON.stringify(payload));
  return p + "." + b64(mac(p));
}

function verify(token) {
  if (typeof token !== "string") return null;
  const [p, s] = token.split(".");
  if (!p || !s) return null;
  const good = mac(p);
  let got;
  try { got = Buffer.from(s, "base64url"); } catch { return null; }
  if (got.length !== good.length || !crypto.timingSafeEqual(got, good)) return null;
  try {
    const d = JSON.parse(Buffer.from(p, "base64url").toString());
    return d && d.exp > Date.now() ? d : null;
  } catch { return null; }
}

function cookies(req) {
  const o = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) o[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return o;
}

const setSession = (res) =>
  res.setHeader("Set-Cookie", `${COOKIE}=${sign({ exp: Date.now() + MAX_AGE * 1000 })}; Path=/; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Strict`);
const clearSession = (res) =>
  res.setHeader("Set-Cookie", `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`);

const authed = (req) => !!verify(cookies(req)[COOKIE]);

// Só aceita chamadas feitas pela própria página (anti-CSRF, além do SameSite=Strict).
function sameOrigin(req) {
  if (req.headers["x-sui"] !== "1") return false;
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}

function ip(req) {
  const v = req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "").split(",")[0] || "desconhecido";
  return String(v).trim().slice(0, 64);
}

function json(res, code, obj) {
  res.statusCode = code;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(obj));
}

// Cria as tabelas privadas no banco da integração Vercel ↔ Supabase (uma vez por instância).
const DDL = `
create table if not exists public.calc_docs (
  kind text not null, id text not null, data jsonb not null,
  updated_at timestamptz not null default now(), primary key (kind, id));
create table if not exists public.calc_attempts (
  key text primary key, fails integer not null default 0,
  window_start timestamptz not null default now(), locked_until timestamptz);
alter table public.calc_docs enable row level security;
alter table public.calc_attempts enable row level security;
revoke all on public.calc_docs, public.calc_attempts from anon, authenticated;
grant all on public.calc_docs, public.calc_attempts to service_role;
notify pgrst, 'reload schema';`;
let ready = null;
function ensureSchema() {
  if (!ready) ready = (async () => {
    const urls = [process.env.POSTGRES_URL_NON_POOLING, process.env.POSTGRES_URL].filter(Boolean);
    if (!urls.length) return false;
    const postgres = require("postgres");
    for (const u of urls) {
      const sql = postgres(u, { ssl: "require", prepare: false, max: 1, connect_timeout: 8, idle_timeout: 2 });
      try { await sql.unsafe(DDL); await sql.end({ timeout: 2 }); return true; }
      catch (e) { console.error("SCHEMA falhou", e && e.message); try { await sql.end({ timeout: 1 }); } catch {} }
    }
    return false;
  })().catch(() => false);
  return ready;
}

async function sb(path, { method = "GET", body, prefer } = {}) {
  // tenta as chaves de servidor da integração (a nova "secret" e a service_role)
  const keys = ["SUPABASE_SECRET_KEY", "SUPABASE_SERVICE_ROLE_KEY"]
    .map((n) => [n, process.env[n]]).filter(([, v]) => v);
  if (!keys.length) throw new Error("falta chave do Supabase");
  if (await ensureSchema()) await new Promise((r) => setTimeout(r, 0));
  const base = (process.env.NEXT_PUBLIC_SUPABASE_URL || need("SUPABASE_URL")).replace(/\/$/, "");
  let last = 0;
  for (const [name, key] of keys) {
    const headers = { apikey: key, "Content-Type": "application/json" };
    if (key.startsWith("eyJ")) headers.Authorization = "Bearer " + key;
    if (prefer) headers.Prefer = prefer;
    const go = () => fetch(base + "/rest/v1/" + path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    });
    let r = await go();
    for (let i = 0; i < 3 && r.status === 404; i++) {   // cache do PostgREST ainda sem as tabelas novas
      await new Promise((ok) => setTimeout(ok, 1200));
      r = await go();
    }
    if (r.ok) {
      const t = await r.text();
      return t ? JSON.parse(t) : null;
    }
    last = r.status;
    console.error("SB falhou", name, "prefixo=" + key.slice(0, 7), "status=" + r.status, "host=" + base.replace("https://", ""));
    if (r.status !== 401 && r.status !== 403) break;
  }
  throw new Error("supabase " + last);
}

const same = (a, b) => {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};

module.exports = { sb, json, authed, sameOrigin, setSession, clearSession, ip, same, need };
