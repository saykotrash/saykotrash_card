// Оценка сайта (1-5 звёзд). Один голос на устройство; с одного IP
// не больше 3 новых голосов в сутки (защита от накрутки, но терпимо к общему Wi-Fi).
// GET  ?d=<deviceId>        -> { avg, count, mine }
// POST { d, r }             -> { avg, count, mine }
import { getStore } from '@netlify/blobs';
import { createHmac } from 'node:crypto';


const SECRET = () => process.env.RL_SALT || process.env.TG_TOKEN || 'dev-salt';

// IP/ID никогда не хранятся «как есть» — только HMAC-хеш.
const hash = (v) =>
  createHmac('sha256', SECRET()).update(String(v)).digest('hex').slice(0, 32);

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });

function getIp(req, context) {
  return (
    (context && context.ip) ||
    req.headers.get('x-nf-client-connection-ip') ||
    (req.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    'unknown'
  );
}

function getCookie(req, name) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : '';
}

// Запросы только с нашего же сайта.
function sameOrigin(req) {
  const o = req.headers.get('origin');
  if (!o) return true;
  try { return new URL(o).host === new URL(req.url).host; } catch { return false; }
}

// Простой KV поверх Blobs. Если Blobs недоступны (локальный запуск) —
// откатываемся на память инстанса, чтобы сайт не падал.
const mem = new Map();
function kv(name) {
  let s = null;
  try { s = getStore({ name, consistency: 'strong' }); } catch (e) { s = null; }
  const k = (key) => name + '/' + key;
  return {
    async get(key) {
      if (s) { try { return (await s.get(key, { type: 'json' })) ?? null; } catch (e) { console.error('blobs get', e.message); } }
      return mem.get(k(key)) ?? null;
    },
    async set(key, val) {
      if (s) { try { await s.setJSON(key, val); return; } catch (e) { console.error('blobs set', e.message); } }
      mem.set(k(key), val);
    },
    async del(key) {
      if (s) { try { await s.delete(key); return; } catch (e) { console.error('blobs del', e.message); } }
      mem.delete(k(key));
    },
  };
}

// Защита от гонок внутри одного инстанса функции.
const inflight = new Set();
const lock = (key) => (inflight.has(key) ? false : (inflight.add(key), true));
const unlock = (key) => inflight.delete(key);


const DAY = 24 * 60 * 60 * 1000;
const IP_NEW_VOTES_PER_DAY = 3;
const okDev = (v) => /^[a-zA-Z0-9-]{16,64}$/.test(v || '');

const view = (s, mine) => ({
  count: s.count,
  avg: s.count ? Math.round((s.sum / s.count) * 10) / 10 : 0,
  mine: mine || 0,
});

export default async (req, context) => {
  const db = kv('site-rating');
  const stats = (await db.get('stats')) || { sum: 0, count: 0 };

  if (req.method === 'GET') {
    const d = new URL(req.url).searchParams.get('d') || '';
    const mine = okDev(d) ? await db.get('v-' + hash(d)) : null;
    return json(view(stats, mine && mine.r));
  }

  if (req.method !== 'POST') return json({ error: 'method' }, 405);
  if (!sameOrigin(req)) return json({ error: 'origin' }, 403);

  let b;
  try { b = await req.json(); } catch { return json({ error: 'bad' }, 400); }
  const r = Math.round(Number(b.r));
  if (!okDev(b.d) || !(r >= 1 && r <= 5)) return json({ error: 'bad' }, 400);

  const vKey = 'v-' + hash(b.d);
  if (!lock('rate')) return json({ error: 'busy' }, 429);
  try {
    // перечитываем под локом, чтобы суммы не разъезжались
    const s = (await db.get('stats')) || { sum: 0, count: 0 };
    const prev = await db.get(vKey);

    if (prev) {
      s.sum += r - prev.r;                       // человек поменял оценку
    } else {
      const ipKey = 'ip-' + hash(getIp(req, context));
      const now = Date.now();
      let ip = await db.get(ipKey);
      if (!ip || now - ip.t > DAY) ip = { t: now, n: 0 };
      if (ip.n >= IP_NEW_VOTES_PER_DAY) return json({ error: 'limit' }, 429);
      ip.n += 1;
      await db.set(ipKey, ip);
      s.sum += r;
      s.count += 1;
    }

    await db.set(vKey, { r, t: Date.now() });
    await db.set('stats', s);
    return json(view(s, r));
  } finally {
    unlock('rate');
  }
};
