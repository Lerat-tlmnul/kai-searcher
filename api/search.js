// Proxy Kai-Searcher — contourne l'absence de CORS + diagnostic d'auth.
const BASE = (process.env.KAI_API_BASE || "https://api.catsint.ink").replace(/\/+$/, "");

function cleanKey(raw) {
  let k = (raw || "").trim();
  k = k.replace(/^["']|["']$/g, "").trim();
  k = k.replace(/^Bearer\s+/i, "");
  return k;
}

const KEY = cleanKey(process.env.KAI_API_KEY || "ck_052793599e324743f24d0c02");
const STYLE = (process.env.KAI_AUTH_STYLE || "x-api-key").trim();
const ENDPOINTS = ["/search", "/api/search", "/lookup", "/person", "/query", "/v1/search", "/api/v1/search", "/"];
const PER_TRY = 6000;
const DEADLINE = 9000;

function authHeaders() {
  switch (STYLE) {
    case "bearer-header": return { "x-api-key": "Bearer " + KEY };
    case "authorization": return { Authorization: "Bearer " + KEY };
    case "authorization-raw": return { Authorization: KEY };
    case "apikey": return { apikey: KEY };
    case "no-prefix": return { "x-api-key": KEY.replace(/^ck_/, "") };
    default: return { "x-api-key": KEY };
  }
}

function cors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,Accept");
  res.setHeader("Cache-Control", "no-store");
}

async function hit(url, init) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), PER_TRY);
  try { return await fetch(url, { ...init, signal: ctrl.signal }); }
  finally { clearTimeout(t); }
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
  const rawEnv = process.env.KAI_API_KEY || "";

  const fingerprint = {
    source: rawEnv ? "env" : "fallback",
    style: STYLE,
    length: KEY.length,
    expectedLength: 27,
    head: KEY.slice(0, 6),
    tail: KEY.slice(-4),
    headOk: KEY.slice(0, 6) === "ck_052",
    tailOk: KEY.slice(-4) === "c02",
    quoted: /^["']/.test(rawEnv.trim()),
    spaces: /\s/.test(rawEnv.trim())
  };

  // ---- diagnostic complet ----
  if (params.get("diag") === "1") {
    const variants = [
      { id: "x-api-key brut", h: { "x-api-key": KEY } },
      { id: "x-api-key: Bearer", h: { "x-api-key": "Bearer " + KEY } },
      { id: "Authorization: Bearer", h: { Authorization: "Bearer " + KEY } },
      { id: "Authorization brut", h: { Authorization: KEY } },
      { id: "apikey", h: { apikey: KEY } },
      { id: "x-api-key + UA/Origin", h: { "x-api-key": KEY, "User-Agent": "Mozilla/5.0 (compatible; KaiSearcher/1.0)", Origin: "https://catsint.fun", Referer: "https://catsint.fun/" } },
      { id: "x-api-key sans préfixe ck_", h: { "x-api-key": KEY.replace(/^ck_/, "") } },
      { id: "x-api-key + ?key=", h: { "x-api-key": KEY }, q: "?key=" + encodeURIComponent(KEY) },
      { id: "query ?key=", h: {}, q: "?key=" + encodeURIComponent(KEY) },
      { id: "query ?api_key=", h: {}, q: "?api_key=" + encodeURIComponent(KEY) }
    ];

    const results = [];
    for (const v of variants) {
      try {
        const r = await hit(BASE + "/" + (v.q || ""), { headers: { Accept: "application/json", ...v.h } });
        const body = (await r.text()).slice(0, 160);
        results.push({ id: v.id, status: r.status, body });
      } catch (e) {
        results.push({ id: v.id, status: 0, body: e.name });
      }
    }

    const win = results.find(x => x.status >= 200 && x.status < 300);
    const rejected = results.filter(x => /invalid api key/i.test(x.body)).length;
    const missing = results.filter(x => /missing x-api-key/i.test(x.body)).length;

    let verdict;
    if (win) {
      verdict = "Schéma accepté : « " + win.id + " » → règle KAI_AUTH_STYLE sur la valeur correspondante.";
    } else if (!fingerprint.headOk || !fingerprint.tailOk || fingerprint.length !== 27) {
      verdict = "La clé reçue ne correspond pas à la clé attendue (27 car., ck_052…c02) : variable d'environnement corrompue, à ressaisir.";
    } else if (rejected === results.length) {
      verdict = "La clé est bien transmise mais refusée partout : elle est révoquée ou expirée côté serveur. Génère une nouvelle clé.";
    } else if (missing === results.length) {
      verdict = "L'API ne voit aucune clé : le nom d'en-tête est refusé. Essaie les schémas Authorization.";
    } else {
      verdict = "Réponses hétérogènes, regarde les statuts un par un.";
    }

    return send(res, 200, { fingerprint, results, verdict });
  }

  // ---- sonde simple ----
  if (params.get("probe") === "1") {
    try {
      const r = await hit(BASE + "/", { headers: { Accept: "application/json", ...authHeaders() } });
      const txt = await r.text();
      return send(res, 200, { ok: r.ok, status: r.status, body: txt.slice(0, 400), fingerprint });
    } catch (e) {
      return send(res, 200, { ok: false, status: 0, error: e.name + ": " + e.message, fingerprint });
    }
  }

  // ---- recherche ----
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
        headers: { Accept: "application/json", ...authHeaders() }
      });
    } catch (e) {
      tried.push({ ep, m: "GET", s: 0, e: e.name });
      continue;
    }
    const txt = await r.text();
    tried.push({ ep, m: "GET", s: r.status });

    if (r.ok) return send(res, 200, { ok: true, endpoint: ep, status: r.status, data: parse(txt) });

    if (r.status === 401 || r.status === 403) {
      return send(res, 200, { ok: false, status: r.status, error: "Clé API refusée (style " + STYLE + ")", tried, fingerprint });
    }

    if (r.status === 400 || r.status === 422 || r.status === 404 || r.status === 405) {
      try {
        const r2 = await hit(BASE + ep, {
          method: "POST",
          headers: { Accept: "application/json", "Content-Type": "application/json", ...authHeaders() },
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
