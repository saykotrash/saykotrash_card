exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return { statusCode: 405, body: 'method not allowed' };
  let d;
  try { d = JSON.parse(event.body || '{}'); } catch (e) { return { statusCode: 400, body: 'bad request' }; }
  const text = String(d.text || '').trim().slice(0, 200);
  if (!text) return { statusCode: 400, body: 'empty' };
  const r = await fetch('https://api.telegram.org/bot' + process.env.TG_TOKEN + '/sendMessage', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: process.env.TG_CHAT, text: '🎄 Новое желание:\n' + text })
  });
  return { statusCode: r.ok ? 200 : 502, body: r.ok ? 'ok' : 'fail' };
};
