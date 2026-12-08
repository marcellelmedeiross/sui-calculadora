const { sb, json, authed, sameOrigin } = require("./_lib");

const KINDS = new Set(["insumos", "fichas", "config"]);
const ID = /^[A-Za-z0-9_-]{1,40}$/;
const enc = encodeURIComponent;

module.exports = async (req, res) => {
  if (!authed(req)) return json(res, 401, { erro: "entrar" });
  try {
    if (req.method === "GET") {
      const rows = await sb("calc_docs?select=kind,id,data&limit=5000");
      const out = { insumos: {}, fichas: {}, config: null };
      for (const r of rows || []) {
        if (r.kind === "config") out.config = r.data;
        else out[r.kind][r.id] = { ...r.data, id: r.id };
      }
      return json(res, 200, out);
    }
    if (!sameOrigin(req)) return json(res, 403, { erro: "origem" });
    if (req.method === "PUT") {
      const { kind, id, data } = req.body || {};
      if (!KINDS.has(kind) || !ID.test(String(id)) || !data || typeof data !== "object" || Array.isArray(data)) return json(res, 400, { erro: "dados" });
      if (JSON.stringify(data).length > 100000) return json(res, 413, { erro: "grande" });
      await sb("calc_docs?on_conflict=kind,id", {
        method: "POST", prefer: "resolution=merge-duplicates,return=minimal",
        body: { kind, id: String(id), data, updated_at: new Date().toISOString() },
      });
      return json(res, 200, { ok: true });
    }
    if (req.method === "DELETE") {
      const { kind, id } = req.query || {};
      if (!KINDS.has(kind) || !ID.test(String(id))) return json(res, 400, { erro: "dados" });
      await sb(`calc_docs?kind=eq.${enc(kind)}&id=eq.${enc(id)}`, { method: "DELETE" });
      return json(res, 200, { ok: true });
    }
    return json(res, 405, { erro: "método" });
  } catch (e) {
    console.error("ERRO", "api/data.js", e && e.message);
    return json(res, 500, { erro: "servidor" });
  }
};
