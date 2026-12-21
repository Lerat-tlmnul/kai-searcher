// Proxy Kai-Searcher — contourne l'absence de CORS de l'API upstream.
const BASE = (process.env.KAI_API_BASE || "https://api.catsint.ink").replace(/\/+$/, "");
const KEY = process.env.KAI_API_KEY || "ck_052793599e324743f24d0c02";
const ENDPOINTS = ["/search", "/api/search", "/lookup", "/person", "/query", "/v1/search", "/api/v1/search", "/"];
const PER_TRY = 6000;
const DEADLINE = 9000;

function cors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,Accept");
  res.setHeader("Cache-Control", "no-store");
}

async function hit(url, init) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), PER_TRY);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(t);
  }
}

function parse(txt) {
  const s = (txt || "").trim();
  if (!s) return {};
  try { return JSON.parse(s); } catch { return { raw: s.slice(0, 8000) }; }
}

function send(res, code, payload) {
  res.status(code).setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(payload));
}

module.exports = async (req, res) => {
  cors(res);
  if (req.method === "OPTIONS") return res.status(204).end();

  const url = new URL(req.url, "http://localhost");
  const params = url.searchParams;

  // Sonde de connectivité
  if (params.get("probe") === "1") {
    try {
      const r = await hit(BASE + "/", { headers: { "x-api-key": KEY, Accept: "application/json" } });
      const txt = await r.text();
      return send(res, 200, { ok: r.ok, status: r.status, body: txt.slice(0, 400) });
    } catch (e) {
      return send(res, 200, { ok: false, status: 0, error: e.name + ": " + e.message });
    }
  }

  const forced = params.get("_ep");
  params.delete("_ep");
  const qs = params.toString();
  const bodyObj = {};
  params.forEach((v, k) => { bodyObj[k] = v; });

  const tried = [];
  const start = Date.now();
  const list = forced ? [forced] : ENDPOINTS;

  for (const ep of list) {
    if (Date.now() - start > DEADLINE) break;

    let r;
    try {
      r = await hit(BASE + ep + (qs ? "?" + qs : ""), {
        headers: { "x-api-key": KEY, Accept: "application/json" }
      });
    } catch (e) {
      tried.push({ ep, m: "GET", s: 0, e: e.name });
      continue;
    }
    const txt = await r.text();
    tried.push({ ep, m: "GET", s: r.status });

    if (r.ok) return send(res, 200, { ok: true, endpoint: ep, status: r.status, data: parse(txt) });

    if (r.status === 401 || r.status === 403) {
      return send(res, 200, { ok: false, status: r.status, error: "Clé API refusée", tried });
    }

    if (r.status === 400 || r.status === 422 || r.status === 404 || r.status === 405) {
      // Nouvelle tentative en POST (corps JSON)
      try {
        const r2 = await hit(BASE + ep, {
          method: "POST",
          headers: { "x-api-key": KEY, Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify(bodyObj)
        });
        const t2 = await r2.text();
        tried.push({ ep, m: "POST", s: r2.status });
        if (r2.ok) return send(res, 200, { ok: true, endpoint: ep, status: r2.status, data: parse(t2) });
      } catch (e) {
        tried.push({ ep, m: "POST", s: 0, e: e.name });
      }
      continue;
    }

    return send(res, 200, { ok: false, status: r.status, error: "Réponse " + r.status + " sur " + ep, tried });
  }

  return send(res, 200, { ok: false, status: 0, error: "Aucun endpoint exploitable", tried });
};

module.exports.config = { maxDuration: 30 };
