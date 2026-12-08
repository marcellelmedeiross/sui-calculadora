const { json, sameOrigin, clearSession } = require("./_lib");
module.exports = (req, res) => {
  if (req.method !== "POST" || !sameOrigin(req)) return json(res, 405, { erro: "método" });
  clearSession(res);
  return json(res, 200, { ok: true });
};
