// Serveur de Câlune. Il ne reçoit que des messages chiffrés sur le téléphone :
// la clé reste chez les deux personnes et n'arrive jamais ici.
const TABLES = [
  'CREATE TABLE IF NOT EXISTS slots (room TEXT, who TEXT, data TEXT, t INTEGER, PRIMARY KEY (room, who))',
  'CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, sub TEXT, room TEXT, who TEXT, at TEXT, tz TEXT, last TEXT, kind TEXT, t INTEGER)',
  'CREATE TABLE IF NOT EXISTS conf (k TEXT PRIMARY KEY, v TEXT)',
  'CREATE TABLE IF NOT EXISTS msgs (id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT, who TEXT, data TEXT, t INTEGER)',
  'CREATE INDEX IF NOT EXISTS msgs_room ON msgs (room, id)',
  'CREATE TABLE IF NOT EXISTS pairs (code TEXT PRIMARY KEY, id TEXT, a TEXT, b TEXT, t INTEGER)',
  'CREATE TABLE IF NOT EXISTS tries (k TEXT PRIMARY KEY, n INTEGER, t INTEGER)',
  'CREATE TABLE IF NOT EXISTS nudges (room TEXT, who TEXT, t INTEGER, PRIMARY KEY (room, who))',
];
const ROOM = /^[0-9a-f]{64}$/, WHO = /^[ab]$/, ID = /^[\w-]{22}$/, PUB = /^[\w-]{87}$/, CODE = /^\d{6}$/;
const PUSH_HOSTS = ['push.apple.com', 'googleapis.com', 'mozilla.com', 'windows.com'];
let ready;
const init = db => (ready ??= db.batch(TABLES.map(q => db.prepare(q))).catch(e => { ready = null; throw e; }));
const json = (o, status = 200) => Response.json(o, { status, headers: { 'cache-control': 'no-store' } });
const b64 = u => btoa(String.fromCharCode(...new Uint8Array(u))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const text = s => b64(new TextEncoder().encode(s));

export async function vapid(db) {
  const get = () => db.prepare("SELECT v FROM conf WHERE k='vapid'").first('v');
  let v = await get();
  if (!v) {
    const p = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const made = JSON.stringify({ priv: await crypto.subtle.exportKey('jwk', p.privateKey), pub: b64(await crypto.subtle.exportKey('raw', p.publicKey)) });
    await db.prepare("INSERT OR IGNORE INTO conf VALUES ('vapid', ?)").bind(made).run();
    v = await get();
  }
  return JSON.parse(v);
}
export async function token(keys, aud, sub) {
  const head = text('{"typ":"JWT","alg":"ES256"}') + '.' + text(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 43200, sub }));
  const key = await crypto.subtle.importKey('jwk', keys.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return head + '.' + b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(head)));
}
// La notification part vide : le texte est choisi sur le téléphone.
async function notify(db, d, kind) {
  await db.prepare('UPDATE devices SET kind=? WHERE id=?').bind(kind, d.id).run();
  const keys = await vapid(db), jwt = await token(keys, new URL(d.sub).origin, 'https://github.com/laengerdorian-sketch/calune');
  const r = await fetch(d.sub, { method: 'POST', headers: { TTL: '3600', Urgency: 'normal', Authorization: `vapid t=${jwt}, k=${keys.pub}` } });
  if (r.status === 404 || r.status === 410) await db.prepare('DELETE FROM devices WHERE id=?').bind(d.id).run();
}
const okPush = s => { try { const u = new URL(s); return u.protocol === 'https:' && s.length < 1200 && PUSH_HOSTS.some(h => u.hostname.endsWith('.' + h)); } catch { return false; } };
const okTz = z => { try { new Intl.DateTimeFormat('fr', { timeZone: z }); return typeof z === 'string'; } catch { return false; } };

async function api(req, env, ctx, path) {
  const db = env.DB, m = req.method, o = req.headers.get('origin');
  if (o && o !== new URL(req.url).origin) return json({ error: 'origine' }, 403);
  if (+(req.headers.get('content-length') || 0) > 24000) return json({ error: 'taille' }, 413);
  await init(db);
  if (path[0] === 'ok' && m === 'GET') return json({ ok: true, key: (await vapid(db)).pub });

  if (path[0] === 'r' && ROOM.test(path[1])) {
    if (m === 'GET') return json({ slots: (await db.prepare('SELECT who, data, t FROM slots WHERE room=?').bind(path[1]).all()).results });
    if (!WHO.test(path[2])) return json({ error: 'place' }, 400);
    if (m === 'PUT') {
      const data = await req.text();
      if (!/^[\w-]{20,16000}$/.test(data)) return json({ error: 'format' }, 400);
      await db.prepare('INSERT INTO slots VALUES (?1,?2,?3,?4) ON CONFLICT(room,who) DO UPDATE SET data=?3, t=?4').bind(path[1], path[2], data, Date.now()).run();
      return json({ ok: true });
    }
    if (m === 'DELETE') { await db.prepare('DELETE FROM slots WHERE room=? AND who=?').bind(path[1], path[2]).run(); return json({ ok: true }); }
  }
  if (path[0] === 'm' && ROOM.test(path[1])) {
    if (m === 'GET') {
      const after = Math.max(0, parseInt(new URL(req.url).searchParams.get('after'), 10) || 0);
      return json({ msgs: (await db.prepare('SELECT id, who, data, t FROM msgs WHERE room=? AND id>? ORDER BY id LIMIT 100').bind(path[1], after).all()).results });
    }
    if (!WHO.test(path[2])) return json({ error: 'place' }, 400);
    if (m === 'POST') {
      const data = await req.text();
      if (!/^[\w-]{20,8000}$/.test(data)) return json({ error: 'format' }, 400);
      const r = await db.prepare('INSERT INTO msgs (room,who,data,t) VALUES (?,?,?,?)').bind(path[1], path[2], data, Date.now()).run();
      if (r.meta.last_row_id % 50 === 0) await db.prepare('DELETE FROM msgs WHERE room=?1 AND id <= (SELECT id FROM msgs WHERE room=?1 ORDER BY id DESC LIMIT 1 OFFSET 2000)').bind(path[1]).run();
      return json({ ok: true, id: r.meta.last_row_id });
    }
    if (m === 'DELETE') { await db.prepare('DELETE FROM msgs WHERE room=? AND who=?').bind(path[1], path[2]).run(); return json({ ok: true }); }
  }
  // Codes à 6 chiffres : ils ne transportent que des clés publiques, servent une fois et durent 24 h.
  if (path[0] === 'pair') {
    const now = Date.now(), old = now - 864e5;
    if (m === 'POST') {
      const ip = b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode((await vapid(db)).pub + (req.headers.get('cf-connecting-ip') || ''))));
      const n = await db.prepare('INSERT INTO tries VALUES (?1,1,?2) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN t<?3 THEN 1 ELSE n+1 END, t=CASE WHEN t<?3 THEN ?2 ELSE t END RETURNING n').bind(ip, now, now - 6e5).first('n');
      if (n > 12) return json({ error: 'essais' }, 429);
      const o = await req.json().catch(() => ({}));
      if (path[1] === undefined && PUB.test(o?.a)) {
        await db.prepare('DELETE FROM pairs WHERE t<?').bind(old).run();
        for (let i = 0; i < 5; i++) {
          const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0'), id = b64(crypto.getRandomValues(new Uint8Array(16)));
          if ((await db.prepare('INSERT OR IGNORE INTO pairs (code,id,a,t) VALUES (?,?,?,?)').bind(code, id, o.a, now).run()).meta.changes) return json({ code, id });
        }
        return json({ error: 'code' }, 503);
      }
      if (CODE.test(path[1]) && PUB.test(o?.b)) {
        const a = await db.prepare('UPDATE pairs SET b=? WHERE code=? AND b IS NULL AND t>=? RETURNING a').bind(o.b, path[1], old).first('a');
        return a ? json({ a }) : json({ error: 'code' }, 404);
      }
      return json({ error: 'format' }, 400);
    }
    if (CODE.test(path[1]) && ID.test(path[2])) {
      if (m === 'GET') {
        const x = await db.prepare('SELECT b FROM pairs WHERE code=? AND id=? AND t>=?').bind(path[1], path[2], old).first();
        return x ? json({ b: x.b }) : json({ error: 'code' }, 404);
      }
      if (m === 'DELETE') { await db.prepare('DELETE FROM pairs WHERE code=? AND id=?').bind(path[1], path[2]).run(); return json({ ok: true }); }
    }
  }
  if (path[0] === 'nudge' && m === 'POST' && ROOM.test(path[1]) && WHO.test(path[2])) {
    const now = Date.now(), r = await db.prepare('INSERT INTO nudges VALUES (?1,?2,?3) ON CONFLICT(room,who) DO UPDATE SET t=?3 WHERE nudges.t < ?4').bind(path[1], path[2], now, now - 6e4).run();
    if (r.meta.changes) {
      const { results } = await db.prepare('SELECT id, sub FROM devices WHERE room=? AND who<>? LIMIT 4').bind(path[1], path[2]).all();
      ctx.waitUntil(Promise.allSettled(results.map(d => notify(db, d, ['message', 'jeu', 'surprise'].includes(path[3]) ? path[3] : 'pense'))));
    }
    return json({ ok: true });
  }
  if (path[0] === 'device' && ID.test(path[1])) {
    if (m === 'GET') return json({ kind: await db.prepare('SELECT kind FROM devices WHERE id=?').bind(path[1]).first('kind') });
    if (m === 'DELETE') { await db.prepare('DELETE FROM devices WHERE id=?').bind(path[1]).run(); return json({ ok: true }); }
    if (m === 'PUT') {
      const b = await req.json().catch(() => null);
      if (!b || !okPush(b.sub) || !okTz(b.tz) || (b.at && !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.at)) || (b.room && !(ROOM.test(b.room) && WHO.test(b.who)))) return json({ error: 'format' }, 400);
      await db.prepare('INSERT INTO devices (id,sub,room,who,at,tz,t) VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id) DO UPDATE SET sub=?2, room=?3, who=?4, at=?5, tz=?6, t=?7')
        .bind(path[1], b.sub, b.room || null, b.room ? b.who : null, b.at || null, b.tz, Date.now()).run();
      return json({ ok: true });
    }
  }
  return json({ error: 'introuvable' }, 404);
}
export const local = (now, tz) => { const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(now).map(x => [x.type, x.value])); return { day: `${p.year}-${p.month}-${p.day}`, min: +p.hour * 60 + +p.minute }; };
export const due = (d, now) => { const l = local(now, d.tz), [h, m] = d.at.split(':').map(Number), late = l.min - h * 60 - m; return late >= 0 && late < 30 && d.last !== l.day ? l.day : null; };

export default {
  async fetch(req, env, ctx) {
    const u = new URL(req.url);
    if (!u.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try { return await api(req, env, ctx, u.pathname.slice(5).split('/')); } catch (e) { console.error(e.message); return json({ error: 'serveur' }, 500); }
  },
  async scheduled(ev, env) {
    const db = env.DB, now = new Date(ev.scheduledTime);
    await init(db);
    const { results } = await db.prepare('SELECT * FROM devices WHERE at IS NOT NULL').all();
    const go = results.map(d => [d, due(d, now)]).filter(x => x[1]).slice(0, 15);
    await Promise.allSettled(go.map(async ([d, day]) => { await db.prepare('UPDATE devices SET last=? WHERE id=?').bind(day, d.id).run(); await notify(db, d, 'rappel'); }));
    // Tout ce qui n'a pas servi depuis six mois est supprimé.
    if (now.getUTCHours() === 3 && now.getUTCMinutes() < 5) await db.batch(['slots', 'devices', 'nudges', 'msgs'].map(t => db.prepare(`DELETE FROM ${t} WHERE t < ?`).bind(now - 180 * 864e5)).concat(['pairs', 'tries'].map(t => db.prepare(`DELETE FROM ${t} WHERE t < ?`).bind(now - 864e5))));
  },
};
