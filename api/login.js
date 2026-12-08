const { sb, json, sameOrigin, setSession, ip, same, need } = require("./_lib");

const LIMIT = 5;                 // erros seguidos permitidos por aparelho/rede
const WINDOW = 15 * 60 * 1000;   // janela de contagem
const LOCK = 30 * 60 * 1000;     // tempo de bloqueio

const enc = encodeURIComponent;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = async (req, res) => {
  if (req.method !== "POST") return json(res, 405, { erro: "método" });
  if (!sameOrigin(req)) return json(res, 403, { erro: "origem" });
  try {
    const key = "ip:" + ip(req);
    const now = Date.now();
    const rows = await sb(`calc_attempts?key=eq.${enc(key)}&select=*`);
    let row = rows && rows[0];
    if (row && row.locked_until && new Date(row.locked_until).getTime() > now) {
      const min = Math.ceil((new Date(row.locked_until).getTime() - now) / 60000);
      return json(res, 429, { erro: "bloqueado", minutos: min });
    }
    const pin = String((req.body && req.body.pin) || "").slice(0, 64);
    if (pin && same(pin, need("CALC_PIN"))) {
      if (row) await sb(`calc_attempts?key=eq.${enc(key)}`, { method: "DELETE" });
      setSession(res);
      return json(res, 200, { ok: true });
    }
    // errou: conta a tentativa
    let fails = 1, start = new Date(now).toISOString();
    if (row && now - new Date(row.window_start).getTime() < WINDOW) {
      fails = row.fails + 1; start = row.window_start;
    }
    const locked = fails >= LIMIT ? new Date(now + LOCK).toISOString() : null;
    await sb("calc_attempts?on_conflict=key", {
      method: "POST", prefer: "resolution=merge-duplicates,return=minimal",
      body: { key, fails: locked ? 0 : fails, window_start: locked ? new Date(now).toISOString() : start, locked_until: locked },
    });
    await wait(700);
    return json(res, locked ? 429 : 401, locked ? { erro: "bloqueado", minutos: 30 } : { erro: "senha", restam: LIMIT - fails });
  } catch (e) {
    console.error("ERRO", "api/login.js", e && e.message);
    return json(res, 500, { erro: "servidor" });
  }
};
