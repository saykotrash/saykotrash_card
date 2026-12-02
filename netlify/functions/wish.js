// Письмо Деду Морозу -> Telegram, с антиспамом.
// Лимит: 1 письмо в час. Проверяются IP, id устройства (localStorage),
// серверная cookie и отпечаток браузера — блокирует любой из совпавших.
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


const HOUR = 60 * 60 * 1000;
const GLOBAL_PER_HOUR = 60;      // потолок на весь сайт, чтобы не заспамили Telegram с разных IP
const MIN_FILL_MS = 1500;        // быстрее — скорее всего бот
const URL_RE = /(https?:\/\/|www\.|t\.me\/|@\w{4,}|\b[a-z0-9-]+\.(com|ru|by|org|net|io|me|xyz|top|click|ly)\b)/i;

export default async (req, context) => {
  if (req.method !== 'POST') return json({ error: 'method' }, 405);
  if (!sameOrigin(req)) return json({ error: 'origin' }, 403);

  let d;
  try { d = await req.json(); } catch { return json({ error: 'bad' }, 400); }

  // 1. Ловушка для ботов: скрытое поле, человек его не заполняет.
  //    Отвечаем «ок», чтобы бот не понял, что его раскусили.
  if (d.hp) return json({ ok: true });

  // 2. Валидация текста
  const text = String(d.text || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 200);
  if (!text) return json({ error: 'empty' }, 400);
  if (URL_RE.test(text)) return json({ error: 'links' }, 400);
  if (Number(d.fill) < MIN_FILL_MS) return json({ error: 'fast' }, 429);

  // 3. Идентификаторы
  const dev = /^[a-zA-Z0-9-]{16,64}$/.test(d.dev || '') ? d.dev : '';
  const fp = /^[a-f0-9]{8,64}$/.test(d.fp || '') ? d.fp : '';
  if (!dev) return json({ error: 'device' }, 400);

  let sid = getCookie(req, 'sid');
  const newSid = !/^[a-zA-Z0-9-]{16,64}$/.test(sid);
  if (newSid) sid = crypto.randomUUID();

  const keys = [
    'ip-' + hash(getIp(req, context)),
    'dev-' + hash(dev),
    'sid-' + hash(sid),
  ];
  if (fp) keys.push('fp-' + hash(fp));

  const db = kv('wish-limits');
  const now = Date.now();
  const cookie = 'sid=' + sid + '; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax';
  const hdr = { 'set-cookie': cookie };

  const lockKey = keys[0] + keys[1];
  if (!lock(lockKey)) return json({ error: 'rate', retryAfter: 60 }, 429, hdr);

  try {
    // 4. Лимит 1/час по каждому ключу
    let wait = 0;
    for (const k of keys) {
      const rec = await db.get(k);
      if (rec && now - rec.t < HOUR) wait = Math.max(wait, HOUR - (now - rec.t));
    }
    if (wait > 0) return json({ error: 'rate', retryAfter: Math.ceil(wait / 1000) }, 429, hdr);

    // 5. Общий потолок в час
    const gKey = 'global-' + Math.floor(now / HOUR);
    const g = (await db.get(gKey)) || { n: 0 };
    if (g.n >= GLOBAL_PER_HOUR) return json({ error: 'busy', retryAfter: 600 }, 429, hdr);

    // 6. Резервируем слот ДО отправки, чтобы параллельные запросы не проскочили
    await Promise.all(keys.map((k) => db.set(k, { t: now })));

    const r = await fetch('https://api.telegram.org/bot' + process.env.TG_TOKEN + '/sendMessage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: process.env.TG_CHAT, text: '🎄 Новое желание:\n' + text }),
    }).catch(() => null);

    if (!r || !r.ok) {
      // Telegram не принял — слот возвращаем, пользователь не должен ждать час зря
      await Promise.all(keys.map((k) => db.del(k)));
      return json({ error: 'tg' }, 502, hdr);
    }

    await db.set(gKey, { n: g.n + 1 });
    return json({ ok: true }, 200, hdr);
  } finally {
    unlock(lockKey);
  }
};
