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

async function sb(path, { method = "GET", body, prefer } = {}) {
  const key = need("SUPABASE_SERVICE_ROLE_KEY");
  const headers = { apikey: key, "Content-Type": "application/json" };
  if (key.startsWith("eyJ")) headers.Authorization = "Bearer " + key;
  if (prefer) headers.Prefer = prefer;
  const r = await fetch(need("SUPABASE_URL").replace(/\/$/, "") + "/rest/v1/" + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) throw new Error("supabase " + r.status);
  const t = await r.text();
  return t ? JSON.parse(t) : null;
}

const same = (a, b) => {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};

module.exports = { sb, json, authed, sameOrigin, setSession, clearSession, ip, same, need };
