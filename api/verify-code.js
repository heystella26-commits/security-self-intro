const core = require('../lib/core');

function b64u(s) { return Buffer.from(s).toString('base64url'); }

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST만 허용됩니다.' });
  const secret = process.env.AUTH_SECRET;
  if (!secret) return res.status(503).json({ error: '인증 설정이 아직 완료되지 않았습니다.' });

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  const email = String((body && body.email) || '').trim().toLowerCase();
  const code = String((body && body.code) || '').trim();

  try {
    const data = await core.load();
    const u = data.users[email];
    if (!u || u.status !== 'approved' || !u.code) {
      return res.status(400).json({ error: '인증 코드를 먼저 받아 주세요.' });
    }
    if (Date.now() > u.code.x) return res.status(400).json({ error: '인증 코드가 만료되었습니다. 다시 받아 주세요.' });
    if ((u.code.n || 0) >= 5) return res.status(429).json({ error: '시도 횟수를 넘었습니다. 코드를 다시 받아 주세요.' });

    u.code.n = (u.code.n || 0) + 1;
    const expect = core.sign(secret, 'code|' + email + '|' + code + '|' + u.code.x);
    if (!core.safeEq(expect, u.code.h)) {
      await core.save(data);
      return res.status(400).json({ error: '인증 코드가 맞지 않습니다.' });
    }

    u.code = null;
    await core.save(data);
    const payload = b64u(JSON.stringify({ e: email, x: Date.now() + 2 * 60 * 60 * 1000 }));
    return res.status(200).json({ access: payload + '.' + core.sign(secret, payload) });
  } catch (e) {
    return res.status(502).json({ error: '처리 중 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.' });
  }
};
