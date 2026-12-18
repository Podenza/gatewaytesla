// GATEWAY DE SESIONES — mantiene vivas las sesiones de Visagi, InfoCert y FinOps, y expone un
// proxy protegido para que los agentes consuman sin conocer las credenciales.
//
// Diseño:
//   - Guarda el estado de sesión de cada app en memoria + disco (SESSIONS_FILE).
//   - Refresca en background: InfoCert (re-login al 80% de vida), Visagi (heartbeat).
//     FinOps NO se auto-refresca aquí (captcha) → se le INYECTA la cookie vía /admin/finops.
//   - Proxy: /visagi/*, /infocert/*, /finops/*  → reenvía a la app real con credenciales frescas.
//   - Todo protegido con GATEWAY_TOKEN (Bearer). /status es público (sin secretos).
//
// Secretos (env vars en Render; NUNCA en el código):
//   GATEWAY_TOKEN           token que los agentes usan para consumir el gateway
//   INFOCERT_USER / INFOCERT_PASS   para re-login de InfoCert
//   INFOCERT_COOKIE         cookie INGRESSCOOKIE (se inyecta al inicio)
//   VISAGI_COOKIE / VISAGI_XSRF     sesión inicial de Visagi (se inyecta; se mantiene con heartbeat)
//   FINOPS_COOKIE           sesión inicial de FinOps (se inyecta y se re-sube cuando caduca)
//   SESSIONS_FILE           ruta del disco persistente (ej. /data/sessions.json)
//   PORT                    lo pone Render (default 10000)
import http from "node:http";
import fs from "node:fs";
import { URL } from "node:url";

const PORT = Number(process.env.PORT) || 10000;
const TOKEN = process.env.GATEWAY_TOKEN || "";
const SESSIONS_FILE = process.env.SESSIONS_FILE || "./sessions.json";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

// ---------- estado de sesiones ----------
const APPS = {
  visagi:   { base: "https://bpm.santanderconsumer.co/OriginacionPROD", estado: "DESCONOCIDO", ultima: null },
  infocert: { base: "https://corporate.infocertsign.com/be/api/v3",      estado: "DESCONOCIDO", ultima: null },
  finops:   { base: "https://finops.tesla.com",                          estado: "DESCONOCIDO", ultima: null },
};
let S = { visagi: {}, infocert: {}, finops: {} };

function cargar() {
  try { if (fs.existsSync(SESSIONS_FILE)) S = JSON.parse(fs.readFileSync(SESSIONS_FILE, "utf8")); } catch {}
  // sembrar desde env si viene vacío
  S.visagi   ??= {}; S.infocert ??= {}; S.finops ??= {};
  if (!S.visagi.cookie && process.env.VISAGI_COOKIE)   S.visagi   = { cookie: process.env.VISAGI_COOKIE, xsrf: process.env.VISAGI_XSRF || "" };
  if (!S.infocert.bearer && process.env.INFOCERT_BEARER) S.infocert = { bearer: process.env.INFOCERT_BEARER, cookie: process.env.INFOCERT_COOKIE || "" };
  if (!S.infocert.cookie && process.env.INFOCERT_COOKIE) S.infocert.cookie = process.env.INFOCERT_COOKIE;
  if (!S.finops.cookie && process.env.FINOPS_COOKIE)   S.finops   = { cookie: process.env.FINOPS_COOKIE };
}
function guardar() { try { fs.writeFileSync(SESSIONS_FILE, JSON.stringify(S, null, 2)); } catch (e) { log("no pude guardar sesiones: " + e.message); } }
function log(m) { console.log(`[gw ${new Date().toISOString()}] ${m}`); }

// ---------- refrescadores ----------
function jwtExp(jwt) { try { const p = JSON.parse(Buffer.from(jwt.split(".")[1], "base64").toString()); return { exp: p.exp, iat: p.iat }; } catch { return null; } }

async function refrescarInfocert() {
  try {
    const inf = jwtExp(S.infocert.bearer || "");
    const ahora = Math.floor(Date.now() / 1000);
    const vivo = inf && (inf.exp - ahora) > (inf.exp - inf.iat) * 0.2;
    if (vivo) { APPS.infocert.estado = "OK"; return; }
    if (!process.env.INFOCERT_USER || !process.env.INFOCERT_PASS) { APPS.infocert.estado = "NEEDS_HUMAN"; return; }
    const r = await fetch("https://corporate.infocertsign.com/be/public/authenticate?language=es", {
      method: "POST", headers: { "content-type": "application/json", "accept": "application/json", "user-agent": UA, "cookie": S.infocert.cookie || "" },
      body: JSON.stringify({ username: process.env.INFOCERT_USER, password: process.env.INFOCERT_PASS }), signal: AbortSignal.timeout(30000),
    });
    const j = await r.json().catch(() => ({}));
    const t = j.token || j.jwt || j.access_token;
    if (r.status === 200 && t) { S.infocert.bearer = t; guardar(); APPS.infocert.estado = "OK"; APPS.infocert.ultima = new Date().toISOString(); log("infocert refrescado"); }
    else { APPS.infocert.estado = "ERROR"; log(`infocert login HTTP ${r.status}`); }
  } catch (e) { APPS.infocert.estado = "ERROR"; log("infocert refresh err: " + e.message); }
}

async function heartbeatVisagi() {
  try {
    if (!S.visagi.cookie) { APPS.visagi.estado = "NEEDS_HUMAN"; return; }
    const r = await fetch(APPS.visagi.base + "/Rest/Users/CurrentUserGuid?_=" + Date.now(), {
      headers: { "accept": "application/json", "user-agent": UA, "cookie": S.visagi.cookie, "X-BZXSRF-TOKEN": S.visagi.xsrf || "" }, signal: AbortSignal.timeout(20000),
    });
    if (r.status === 200) {
      const sc = r.headers.get("set-cookie") || ""; const nb = (sc.match(/\.BZAUTH=value=[^;]+/) || [])[0];
      if (nb) { S.visagi.cookie = S.visagi.cookie.replace(/\.BZAUTH=value=[^;]+/, nb); guardar(); }
      APPS.visagi.estado = "OK"; APPS.visagi.ultima = new Date().toISOString();
    } else { APPS.visagi.estado = "NEEDS_HUMAN"; log(`visagi heartbeat HTTP ${r.status} → recapturar`); }
  } catch (e) { APPS.visagi.estado = "ERROR"; log("visagi heartbeat err: " + e.message); }
}

async function checkFinops() {
  try {
    if (!S.finops.cookie) { APPS.finops.estado = "NEEDS_HUMAN"; return; }
    const r = await fetch(APPS.finops.base + "/user", { headers: { "accept": "*/*", "user-agent": UA, "cookie": S.finops.cookie, "x-user-timezone": "America/Bogota" }, redirect: "manual", signal: AbortSignal.timeout(20000) });
    APPS.finops.estado = r.status === 200 ? "OK" : "NEEDS_HUMAN";
    APPS.finops.ultima = new Date().toISOString();
    if (r.status !== 200) log(`finops HTTP ${r.status} → re-subir cookie (login headless local)`);
  } catch (e) { APPS.finops.estado = "ERROR"; log("finops check err: " + e.message); }
}

// ---------- proxy ----------
function headersPara(app, incoming) {
  const h = { "user-agent": UA, "accept": incoming["accept"] || "*/*" };
  if (app === "visagi")   { h["cookie"] = S.visagi.cookie; h["X-BZXSRF-TOKEN"] = S.visagi.xsrf || ""; h["X-Requested-With"] = "XMLHttpRequest"; }
  if (app === "infocert") { h["authorization"] = "Bearer " + S.infocert.bearer; if (S.infocert.cookie) h["cookie"] = S.infocert.cookie; }
  if (app === "finops")   { h["cookie"] = S.finops.cookie; h["x-user-timezone"] = "America/Bogota"; }
  if (incoming["content-type"]) h["content-type"] = incoming["content-type"];
  return h;
}

async function proxy(app, rutaReal, req, res, body) {
  const base = APPS[app].base;
  const url = base + rutaReal;
  try {
    const r = await fetch(url, { method: req.method, headers: headersPara(app, req.headers), body: ["GET", "HEAD"].includes(req.method) ? undefined : body, redirect: "manual", signal: AbortSignal.timeout(45000) });
    const buf = Buffer.from(await r.arrayBuffer());
    // heartbeat implícito: si Visagi renovó cookie en esta llamada, aprovecharla
    if (app === "visagi") { const sc = r.headers.get("set-cookie") || ""; const nb = (sc.match(/\.BZAUTH=value=[^;]+/) || [])[0]; if (nb) { S.visagi.cookie = S.visagi.cookie.replace(/\.BZAUTH=value=[^;]+/, nb); } }
    res.writeHead(r.status, { "content-type": r.headers.get("content-type") || "application/octet-stream" });
    res.end(buf);
  } catch (e) { res.writeHead(502); res.end(JSON.stringify({ error: "proxy falló", detalle: e.message })); }
}

// ---------- servidor ----------
function autorizado(req) { const a = req.headers["authorization"] || ""; return TOKEN && a === "Bearer " + TOKEN; }

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://x");
  const p = u.pathname;

  // /status: público, sin secretos
  if (p === "/status" || p === "/") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify({ gateway: "ok", apps: Object.fromEntries(Object.entries(APPS).map(([k, v]) => [k, { estado: v.estado, ultima: v.ultima }])) }, null, 2));
  }

  // resto: requiere token
  if (!autorizado(req)) { res.writeHead(401, { "content-type": "application/json" }); return res.end(JSON.stringify({ error: "no autorizado (falta Bearer GATEWAY_TOKEN)" })); }

  // /session/<app>: entrega las credenciales FRESCAS para que el worker haga una operación coherente
  // (ej. descargar documentos de Visagi, que exigen continuidad de sesión). El gateway las mantiene
  // vivas; el worker las usa directo durante un caso. Es la vía para operaciones sensibles a sesión.
  const ms = p.match(/^\/session\/(visagi|infocert|finops)$/);
  if (ms && req.method === "GET") {
    const app = ms[1];
    const out = { app, estado: APPS[app].estado };
    if (app === "visagi") { out.cookie = S.visagi.cookie; out.xsrf = S.visagi.xsrf || ""; }
    if (app === "infocert") { out.bearer = S.infocert.bearer; out.cookie = S.infocert.cookie || ""; }
    if (app === "finops") { out.cookie = S.finops.cookie; }
    res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify(out));
  }

  // leer body si aplica
  let body = null;
  if (!["GET", "HEAD"].includes(req.method)) { const chunks = []; for await (const c of req) chunks.push(c); body = Buffer.concat(chunks); }

  // /admin/finops : subir cookie fresca de FinOps desde la máquina local (tras login headless)
  if (p === "/admin/finops" && req.method === "POST") {
    try { const d = JSON.parse(body.toString()); if (d.cookie) { S.finops.cookie = d.cookie; guardar(); await checkFinops(); return res.end(JSON.stringify({ ok: true, estado: APPS.finops.estado })); } } catch {}
    res.writeHead(400); return res.end(JSON.stringify({ error: "envía {cookie:...}" }));
  }
  // /admin/infocert : subir Bearer (el gateway igual re-loguea solo con user/pass)
  if (p === "/admin/infocert" && req.method === "POST") {
    try { const d = JSON.parse(body.toString()); if (d.bearer) { S.infocert.bearer = d.bearer; if (d.cookie) S.infocert.cookie = d.cookie; guardar(); await refrescarInfocert(); return res.end(JSON.stringify({ ok: true, estado: APPS.infocert.estado })); } } catch {}
    res.writeHead(400); return res.end(JSON.stringify({ error: "envía {bearer:...}" }));
  }
  // /admin/visagi : subir cookie+xsrf de Visagi (recaptura cuando caduque)
  if (p === "/admin/visagi" && req.method === "POST") {
    try { const d = JSON.parse(body.toString()); if (d.cookie) { S.visagi.cookie = d.cookie; if (d.xsrf) S.visagi.xsrf = d.xsrf; guardar(); await heartbeatVisagi(); return res.end(JSON.stringify({ ok: true, estado: APPS.visagi.estado })); } } catch {}
    res.writeHead(400); return res.end(JSON.stringify({ error: "envía {cookie:..., xsrf:...}" }));
  }

  // proxy: /visagi/<ruta>, /infocert/<ruta>, /finops/<ruta>
  const m = p.match(/^\/(visagi|infocert|finops)(\/.*)?$/);
  if (m) { const app = m[1]; const rutaReal = (m[2] || "/") + (u.search || ""); return proxy(app, rutaReal, req, res, body); }

  res.writeHead(404); res.end(JSON.stringify({ error: "ruta no encontrada" }));
});

// ---------- arranque ----------
cargar();
// primer chequeo + ciclos de refresco
refrescarInfocert(); heartbeatVisagi(); checkFinops();
setInterval(refrescarInfocert, 10 * 60 * 1000); // InfoCert: revisa cada 10 min
setInterval(heartbeatVisagi, 4 * 60 * 1000);     // Visagi: heartbeat cada 4 min
setInterval(checkFinops, 5 * 60 * 1000);          // FinOps: solo verifica estado
server.listen(PORT, "0.0.0.0", () => log(`gateway escuchando en :${PORT}  (TOKEN ${TOKEN ? "configurado" : "⚠ SIN TOKEN"})`));
