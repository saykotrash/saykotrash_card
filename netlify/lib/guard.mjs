// Общие хелперы: хранилище (Netlify Blobs), хеширование, IP, cookie.
import { getStore } from '@netlify/blobs';
import { createHmac } from 'node:crypto';

const SECRET = () => process.env.RL_SALT || process.env.TG_TOKEN || 'dev-salt';

// IP/ID никогда не хранятся «как есть» — только HMAC-хеш.
export const hash = (v) =>
  createHmac('sha256', SECRET()).update(String(v)).digest('hex').slice(0, 32);

export const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });

export function getIp(req, context) {
  return (
    (context && context.ip) ||
    req.headers.get('x-nf-client-connection-ip') ||
    (req.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    'unknown'
  );
}

export function getCookie(req, name) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : '';
}

// Запросы только с нашего же сайта.
export function sameOrigin(req) {
  const o = req.headers.get('origin');
  if (!o) return true;
  try { return new URL(o).host === new URL(req.url).host; } catch { return false; }
}

// Простой KV поверх Blobs. Если Blobs недоступны (локальный запуск) —
// откатываемся на память инстанса, чтобы сайт не падал.
const mem = new Map();
export function kv(name) {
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
export const lock = (key) => (inflight.has(key) ? false : (inflight.add(key), true));
export const unlock = (key) => inflight.delete(key);
