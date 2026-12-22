// PPC Training Lab · función «push»: envía las notificaciones de la app (Web Push, sin librerías externas).
// Peticiones POST con JSON {kind, ...}:
//   key     → clave pública VAPID (la crea la primera vez)
//   test    → prueba a los dispositivos del que llama
//   inbox   → (deportista) avisa a su entrenador de los registros que acaba de enviar
//   plan    → (entrenador) avisa a un deportista de sesiones nuevas o cambiadas {aid, items:[{name,date,mod}]}
//   remind  → (entrenador) recordatorio a deportistas {aids:[...], what:'well'|'log', pending:{aid:[nombres]}}
//   cron    → cada hora: bienestar de la mañana, sesiones sin registrar (21:00) y aviso mensual de informes (sin usuario; no envía nada que no toque)
// Desplegar con «Verify JWT» desactivado (el cron llama sin usuario); el usuario se comprueba aquí con su token.
const SB = Deno.env.get('SUPABASE_URL');
const SRK = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
const ANON = Deno.env.get('SUPABASE_ANON_KEY');
const APP = Deno.env.get('PPC_APP_URL') || 'https://pedrolopezppc.github.io/ppc-app/';
const TZ = 'Europe/Madrid';
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info', 'Access-Control-Allow-Methods': 'POST, OPTIONS' };
const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { ...CORS, 'Content-Type': 'application/json' } });

/* ---------- utilidades ---------- */
const enc = new TextEncoder();
const b64u = buf => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = s => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; };
const cat = (...a) => { const n = a.reduce((m, x) => m + x.length, 0); const o = new Uint8Array(n); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
async function hmac(key, data) { const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return new Uint8Array(await crypto.subtle.sign('HMAC', k, data)); }
async function hkdf(salt, ikm, info, len) { const prk = await hmac(salt, ikm); return (await hmac(prk, cat(info, new Uint8Array([1])))).slice(0, len); }
async function rpc(fn, args) {
  const r = await fetch(`${SB}/rest/v1/rpc/${fn}`, { method: 'POST', headers: { apikey: SRK, Authorization: 'Bearer ' + SRK, 'Content-Type': 'application/json' }, body: JSON.stringify(args || {}) });
  if (!r.ok) throw new Error(`${fn}: ${r.status} ${await r.text()}`);
  return r.json();
}
function ppcDecode(code) {
  try { const m = /^PPC1\.([A-Za-z0-9_-]+)$/.exec(String(code || '').trim()); if (!m) return null; return JSON.parse(new TextDecoder().decode(unb64u(m[1]))); } catch (e) { return null; }
}
const madrid = () => { const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', hourCycle: 'h23' }).formatToParts(new Date()).map(x => [x.type, x.value])); return { date: `${p.year}-${p.month}-${p.day}`, hour: +p.hour, day: +p.day, ym: `${p.year}-${p.month}` }; };
const MES = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];
const DIAS = ['dom', 'lun', 'mar', 'mié', 'jue', 'vie', 'sáb'];
const dayLbl = (d, today) => { if (!d) return ''; if (d === today) return 'hoy'; const t = new Date(today + 'T12:00:00Z'), x = new Date(d + 'T12:00:00Z'); const diff = Math.round((x - t) / 864e5); if (diff === 1) return 'mañana'; return `${DIAS[x.getUTCDay()]} ${x.getUTCDate()}/${x.getUTCMonth() + 1}`; };

/* ---------- VAPID ---------- */
let KEYS = null;
async function vapid() {
  if (KEYS) return KEYS;
  let k = await rpc('push_srv_keys', {});
  if (!k || !k.pub) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const pub = b64u(await crypto.subtle.exportKey('raw', kp.publicKey)); const priv = JSON.stringify(await crypto.subtle.exportKey('jwk', kp.privateKey));
    k = await rpc('push_srv_keys', { p_pub: pub, p_priv: priv });
  }
  const jwk = JSON.parse(k.priv);
  KEYS = { pub: k.pub, key: await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) };
  return KEYS;
}
async function vapidAuth(endpoint) {
  const { pub, key } = await vapid(); const aud = new URL(endpoint).origin;
  const h = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const c = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: APP })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + c));
  return `vapid t=${h}.${c}.${b64u(sig)}, k=${pub}`;
}

/* ---------- Cifrado del mensaje (RFC 8291, aes128gcm) ---------- */
async function encrypt(sub, text) {
  const ua = unb64u(sub.p256dh), secret = unb64u(sub.auth);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(secret, shared, cat(enc.encode('WebPush: info\0'), ua, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const k = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, k, cat(enc.encode(text), new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]);
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}
async function sendOne(sub, msg, urgent) {
  const body = await encrypt(sub, JSON.stringify(msg));
  const r = await fetch(sub.endpoint, { method: 'POST', headers: { Authorization: await vapidAuth(sub.endpoint), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: String(msg.ttl || 86400), Urgency: urgent ? 'high' : 'normal', ...(msg.topic ? { Topic: msg.topic } : {}) }, body });
  await r.arrayBuffer().catch(() => null);
  return r.status;
}
// Envía a una lista de dispositivos; quita los que ya no existen (404/410)
async function sendAll(subs, msgOf, urgent) {
  const gone = [], ok = []; let sent = 0;
  await Promise.all(subs.map(async s => { try { const st = await sendOne(s, typeof msgOf === 'function' ? msgOf(s) : msgOf, urgent); if (st === 404 || st === 410) gone.push(s.endpoint); else if (st >= 200 && st < 300) { sent++; ok.push(s.endpoint); } else console.log('push', st, s.endpoint.slice(0, 60)); } catch (e) { console.log('push error', String(e)); } }));
  if (gone.length) await rpc('push_srv_drop', { p_endpoints: gone }).catch(() => {});
  if (ok.length) await rpc('push_srv_ok', { p_endpoints: ok }).catch(() => {});
  return { devices: subs.length, sent, gone: gone.length };
}

/* ---------- Textos ---------- */
const PAIN = ['Ninguna', 'Leves', 'Moderadas', 'Importantes'];
const ST = { c: 'completa', p: 'parcial', n: 'no realizada' };
function inboxMsg(row) {
  const p = ppcDecode(row.code); if (!p || p.t === 'p') return null;
  const who = row.name || 'Tu deportista'; const L = []; let warn = false;
  let title = who, url = APP + '#deportista-' + encodeURIComponent(row.athlete_id);
  if (p.t === 's') {
    const extra = String(p.s || '').startsWith('xs_');
    const sname = row.sname || p.sn || (extra ? 'Actividad por su cuenta' : 'Sesión');
    title = `${who} · ${extra ? 'actividad por su cuenta' : 'registro de sesión'}`;
    L.push(sname + (p.st && !extra ? ' · ' + (ST[p.st] || p.st) : ''));
    const d = []; if (p.dur) d.push(p.dur + ' min'); if (p.rpe != null && p.rpe !== '') d.push('RPE ' + p.rpe); if (p.km) d.push(String(p.km).replace('.', ',') + ' km' + (p.rp ? ' a ' + p.rp : '')); if (p.pw) d.push(p.pw + ' W'); if (p.hr) d.push('FC ' + p.hr);
    if (d.length) L.push(d.join(' · '));
    if (+p.pain >= 1) L.push('Molestias: ' + (PAIN[+p.pain] || p.pain).toLowerCase() + (p.z ? ' (' + p.z + ')' : ''));
    if (+p.fat >= 4) L.push('Fatiga muscular alta');
    if (+p.hit === 1) L.push('Golpe o caída');
    if (p.c) L.push('«' + String(p.c).slice(0, 120) + '»');
    warn = +p.pain >= 2 || p.st === 'n' || +p.fat >= 4 || +p.hit === 1;
    if (!extra && row.ref && !String(row.ref).startsWith('fs')) url = APP + '#sesion-' + encodeURIComponent(row.ref);
  } else if (p.t === 'w') {
    const tot = ['f', 's', 'm', 'e', 'h'].reduce((m, k) => m + (+p[k] || 0), 0);
    title = `${who} · bienestar ${tot}/25`;
    L.push(`Fatiga ${p.f} · sueño ${p.s}${p.hs ? ' (' + String(p.hs).replace('.', ',') + ' h)' : ''} · dolor muscular ${p.m} · estrés ${p.e} · ánimo ${p.h}`);
    if (+p.pain >= 1) L.push('Molestias: ' + (PAIN[+p.pain] || p.pain).toLowerCase() + (p.z ? ' (' + p.z + ')' : ''));
    if (p.c) L.push('«' + String(p.c).slice(0, 120) + '»');
    warn = tot <= 12 || +p.f <= 2 || +p.pain >= 2;
  } else if (p.t === 'v') { title = `${who} · vídeo nuevo`; L.push(p.sn ? 'Sesión: ' + p.sn : 'Te ha enviado un vídeo'); if (p.c) L.push('«' + String(p.c).slice(0, 120) + '»'); }
  else if (p.t === 'r' && p.g === 'chg') {
    const WHY = { dia: 'no puede ese día', mat: 'no tiene el material', mol: 'tiene molestias', tiempo: 'tiene menos tiempo', otro: 'otro motivo' };
    title = `⚠ ${who} · pide un cambio`; L.push(`${p.gn || 'Sesión'}: ${WHY[p.why] || 'quiere cambiarla'}`);
    if (p.nd) L.push('Le vendría mejor el ' + dayLbl(p.nd, madrid().date));
    if (p.c) L.push('«' + String(p.c).slice(0, 120) + '»');
    if (p.gs) url = APP + '#sesion-' + encodeURIComponent(p.gs);
    return { title, body: L.join('\n'), url, tag: 'ppc-chg-' + row.athlete_id + '-' + (p.gs || ''), warn: true };
  }
  else if (p.t === 'd') { title = `${who} · registro de dieta`; L.push('Ha registrado cómo fue su alimentación'); }
  else if (p.t === 'e') { title = `${who} · entrevista inicial`; L.push('Ha respondido la entrevista'); }
  else { title = `${who} · respuesta nueva`; }
  return { title: (warn ? '⚠ ' : '') + title, body: L.join('\n'), url, tag: 'ppc-' + row.athlete_id + '-' + p.t + '-' + (p.s || p.d || ''), warn };
}

/* ---------- Peticiones ---------- */
async function userOf(req) {
  const a = req.headers.get('Authorization') || ''; const tk = a.replace(/^Bearer\s+/i, '');
  if (!tk || tk === ANON) return null;
  const r = await fetch(`${SB}/auth/v1/user`, { headers: { apikey: ANON || SRK, Authorization: 'Bearer ' + tk } });
  if (!r.ok) return null; const u = await r.json(); if (!u || !u.id) return null;
  const who = await rpc('push_srv_who', { p_uid: u.id });
  return { id: u.id, ...(who || {}) };
}
async function handle(req) {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return json({ error: 'POST' }, 405);
  let b = {}; try { b = await req.json(); } catch (e) {}
  const kind = String(b.kind || '');
  if (kind === 'key') return json({ key: (await vapid()).pub });
  if (kind === 'cron') return json(await cron());
  const me = await userOf(req); if (!me) return json({ error: 'auth' }, 401);
  if (kind === 'test') {
    const subs = await rpc('push_srv_subs', { p_user: me.id });
    return json(await sendAll(subs, { title: 'PPC · avisos activados', body: me.role === 'athlete' ? 'Aquí te llegarán tus sesiones nuevas y los recordatorios de tu entrenador.' : 'Aquí te llegarán los registros de tus deportistas en cuanto los envíen.', url: APP, tag: 'ppc-test' }));
  }
  if (kind === 'inbox') {
    if (me.role !== 'athlete') return json({ error: 'role' }, 403);
    const rows = await rpc('push_srv_inbox', { p_user: me.id }); let sent = 0, devices = 0;
    for (const row of rows) {
      const m = inboxMsg(row); if (!m) continue;
      const subs = await rpc('push_srv_subs', { p_user: row.coach_id, p_role: 'coach' });
      const r = await sendAll(subs, m, m.warn); sent += r.sent; devices = r.devices;
    }
    return json({ rows: rows.length, sent, devices });
  }
  if (me.role !== 'coach') return json({ error: 'role' }, 403);
  if (kind === 'plan') {
    const aid = String(b.aid || ''); const own = await rpc('push_srv_own', { p_coach: me.id, p_athletes: [aid] }); if (!own.length) return json({ error: 'athlete' }, 403);
    const items = (Array.isArray(b.items) ? b.items : []).slice(0, 30).map(x => ({ name: String(x.name || 'Sesión').slice(0, 80), date: String(x.date || '').slice(0, 10), mod: !!x.mod })); if (!items.length) return json({ sent: 0 });
    const today = madrid().date; const nn = items.filter(x => !x.mod), mm = items.filter(x => x.mod);
    let title, body;
    if (items.length === 1) { const x = items[0]; title = x.mod ? 'Sesión actualizada' : 'Nueva sesión'; body = `${x.name}${x.date ? ' · ' + dayLbl(x.date, today) : ''}${x.mod ? '. Tu entrenador ha hecho cambios.' : ''}`; }
    else { title = nn.length && mm.length ? `${nn.length} sesiones nuevas y ${mm.length} actualizadas` : nn.length ? `${nn.length} sesiones nuevas` : `${mm.length} sesiones actualizadas`; body = items.slice(0, 4).map(x => `${x.name}${x.date ? ' (' + dayLbl(x.date, today) + ')' : ''}`).join(' · ') + (items.length > 4 ? '…' : ''); }
    const subs = await rpc('push_srv_subs', { p_coach: me.id, p_athletes: [aid], p_role: 'athlete' });
    return json(await sendAll(subs, { title, body, url: APP + '#ath=plan', tag: 'ppc-plan' }));
  }
  if (kind === 'comment') {
    const aid = String(b.aid || ''); const own = await rpc('push_srv_own', { p_coach: me.id, p_athletes: [aid] }); if (!own.length) return json({ error: 'athlete' }, 403);
    const subs = await rpc('push_srv_subs', { p_coach: me.id, p_athletes: [aid], p_role: 'athlete' });
    const txt = String(b.text || '').replace(/\s+/g, ' ').trim();
    return json(await sendAll(subs, { title: 'Mensaje de tu entrenador', body: `«${String(b.name || 'Sesión').slice(0, 60)}»: ${txt.slice(0, 160)}${txt.length > 160 ? '…' : ''}`, url: APP + '#ath=historial', tag: 'ppc-msg' }));
  }
  if (kind === 'remind') {
    const aids = (Array.isArray(b.aids) ? b.aids : []).map(String).slice(0, 200); const what = b.what === 'log' ? 'log' : 'well';
    const own = await rpc('push_srv_own', { p_coach: me.id, p_athletes: aids }); const ok = own.map(x => x.id); if (!ok.length) return json({ sent: 0, devices: 0, athletes: 0, reached: [] });
    const names = Object.fromEntries(own.map(x => [x.id, x.name]));
    const subs = await rpc('push_srv_subs', { p_coach: me.id, p_athletes: ok, p_role: 'athlete' });
    const pend = b.pending && typeof b.pending === 'object' ? b.pending : {};
    const msgOf = s => { const nm = names[s.athlete_id] ? names[s.athlete_id] + ', ' : '';
      if (what === 'well') return { title: 'Cuestionario de bienestar', body: `${nm}rellena tu cuestionario de hoy. Solo te lleva un minuto.`, url: APP + '#ath=bienestar', tag: 'ppc-well' };
      const L = (Array.isArray(pend[s.athlete_id]) ? pend[s.athlete_id] : []).slice(0, 4).map(x => String(x).slice(0, 60));
      return { title: 'Sesiones por registrar', body: `${nm}${L.length ? 'te falta registrar: ' + L.join(' · ') : 'tienes sesiones sin registrar'}. Anota cómo te fue.`, url: APP + '#ath=plan', tag: 'ppc-log' }; };
    const r = await sendAll(subs, msgOf);
    return json({ ...r, athletes: ok.length, reached: [...new Set(subs.map(s => s.athlete_id))] });
  }
  return json({ error: 'kind' }, 400);
}
async function cron() {
  const t = madrid(); const out = { date: t.date, hour: t.hour, well: 0, month: 0 };
  // Mañana: bienestar (si no lo ha hecho) y sesión del día, en un único aviso por deportista
  const due = await rpc('push_srv_well', { p_date: t.date, p_hour: t.hour });
  const tod = await rpc('push_srv_today', { p_date: t.date, p_hour: t.hour }).catch(() => []);
  const key = x => x.coach_id + ':' + x.athlete_id; const W = new Map(due.map(x => [key(x), x])); const T2 = new Map(tod.map(x => [key(x), x]));
  for (const k of new Set([...W.keys(), ...T2.keys()])) {
    const w = W.get(k), s = T2.get(k); const x = w || s; const names = s ? (s.names || []).filter(Boolean) : [];
    const subs = await rpc('push_srv_subs', { p_coach: x.coach_id, p_athletes: [x.athlete_id], p_role: 'athlete' });
    const hi = 'Buenos días' + (x.name ? ', ' + x.name : '');
    const msg = s && names.length
      ? { title: `${hi} · hoy toca ${names.length > 1 ? names.length + ' sesiones' : 'entrenar'}`, body: `${names.slice(0, 3).join(' · ')}${w ? '\nAntes, rellena tu cuestionario de bienestar (1 minuto).' : ''}`, url: APP + (w ? '#ath=bienestar' : '#ath=plan'), tag: 'ppc-today', ttl: 10 * 3600 }
      : { title: hi, body: '¿Cómo te has levantado? Rellena tu cuestionario de bienestar (1 minuto).', url: APP + '#ath=bienestar', tag: 'ppc-well', ttl: 6 * 3600 };
    const r = await sendAll(subs, msg); out.well += r.sent;
  }
  // Lunes a las 8:00: resumen de la semana anterior para cada entrenador
  const dow = new Date(t.date + 'T12:00:00Z').getUTCDay();
  if (dow === 1 && t.hour === 8) {
    const mon = new Date(t.date + 'T12:00:00Z'); mon.setUTCDate(mon.getUTCDate() - 7); const sun = new Date(mon); sun.setUTCDate(sun.getUTCDate() + 6);
    const iso = d => d.toISOString().slice(0, 10);
    const rows = await rpc('push_srv_week', { p_from: iso(mon), p_to: iso(sun) }).catch(() => []);
    out.week = 0;
    for (const w of rows) {
      const subs = await rpc('push_srv_subs', { p_user: w.coach_id, p_role: 'coach' }); if (!subs.length) continue;
      const pct = w.planned ? Math.round(w.done / w.planned * 100) : null;
      const L = [`Sesiones: ${w.done}/${w.planned}${pct != null ? ' (' + pct + ' %)' : ''}`, `Bienestar: ${w.well_ath}/${w.athletes} deportistas lo rellenaron`];
      if (w.pain) L.push(`${w.pain} cuestionario${w.pain > 1 ? 's' : ''} con molestias`);
      if (w.drafts_next) L.push(`${w.drafts_next} sesión${w.drafts_next > 1 ? 'es' : ''} en borrador esta semana (sin publicar)`);
      const r = await sendAll(subs, { title: 'Resumen de la semana pasada', body: L.join('\n'), url: APP + '#panel', tag: 'ppc-week' }); out.week += r.sent;
    }
  }
  // Noche (21:00): sesiones de hoy y de ayer que el deportista aún no ha registrado
  if (t.hour === 21) {
    const rows = await rpc('push_srv_unlogged', { p_date: t.date }).catch(() => []); out.log = 0;
    for (const x of rows) {
      const names = (x.names || []).filter(Boolean); if (!names.length) continue;
      const subs = await rpc('push_srv_subs', { p_coach: x.coach_id, p_athletes: [x.athlete_id], p_role: 'athlete' });
      const r = await sendAll(subs, { title: '¿Cómo te ha ido?', body: `${x.name ? x.name + ', te' : 'Te'} falta registrar: ${names.slice(0, 3).join(' · ')}${names.length > 3 ? '…' : ''}. Anótalo en un minuto.`, url: APP + '#ath=plan', tag: 'ppc-log', ttl: 12 * 3600 });
      out.log += r.sent;
    }
  }
  if (t.day === 1 && t.hour === 9) {
    const d = new Date(Date.UTC(+t.ym.slice(0, 4), +t.ym.slice(5, 7) - 2, 1)); const prev = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
    const coaches = await rpc('push_srv_month', { p_ym: prev });
    for (const c of coaches) { const subs = await rpc('push_srv_subs', { p_user: c, p_role: 'coach' }); const r = await sendAll(subs, { title: 'Informes mensuales', body: `Ya puedes enviar los informes de ${MES[d.getUTCMonth()]} a tus deportistas. Ábrelos desde el Panel.`, url: APP + '#panel', tag: 'ppc-mes' }); out.month += r.sent; }
  }
  return out;
}
Deno.serve(async req => { try { return await handle(req); } catch (e) { console.error(e); return json({ error: String(e && e.message || e) }, 500); } });
