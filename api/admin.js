const core = require('../lib/core');

function b64u(s) { return Buffer.from(s).toString('base64url'); }

module.exports = async function handler(req, res) {
  const secret = process.env.AUTH_SECRET;
  const adminPw = process.env.ADMIN_PASSWORD;
  if (!secret || !adminPw) return res.status(503).json({ error: '관리자 설정이 아직 완료되지 않았습니다.' });

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  body = body || {};

  // Login: exchange the admin password for a short-lived signed token.
  if (req.method === 'POST' && body.action === 'login') {
    if (!core.safeEq(String(body.password || ''), adminPw)) {
      return res.status(401).json({ error: '비밀번호가 맞지 않습니다.' });
    }
    const payload = b64u(JSON.stringify({ a: 1, x: Date.now() + 2 * 60 * 60 * 1000 }));
    return res.status(200).json({ token: payload + '.' + core.sign(secret, payload) });
  }

  // Everything else needs a valid admin token.
  const auth = String(req.headers.authorization || '');
  const tok = auth.indexOf('Bearer ') === 0 ? auth.slice(7) : '';
  const dot = tok.lastIndexOf('.');
  if (dot < 1) return res.status(401).json({ error: '로그인이 필요합니다.' });
  const payload = tok.slice(0, dot);
  if (!core.safeEq(core.sign(secret, payload), tok.slice(dot + 1))) {
    return res.status(401).json({ error: '로그인이 필요합니다.' });
  }
  let d = null;
  try { d = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); } catch (e) { d = null; }
  if (!d || !d.a || Date.now() > d.x) return res.status(401).json({ error: '로그인이 만료되었습니다. 다시 로그인해 주세요.' });

  try {
    const data = await core.load();

    if (req.method === 'GET') {
      const users = Object.keys(data.users).map(function (e) {
        return { email: e, status: data.users[e].status, requestedAt: data.users[e].requestedAt || '' };
      }).sort(function (a, b) { return a.requestedAt < b.requestedAt ? 1 : -1; });
      return res.status(200).json({ users: users });
    }

    if (req.method === 'POST') {
      const email = String(body.email || '').trim().toLowerCase();
      const u = data.users[email];
      if (!u) return res.status(404).json({ error: '요청을 찾을 수 없습니다.' });

      if (body.action === 'approve') {
        u.status = 'approved';
        u.approvedAt = new Date().toISOString();
        await core.issueCode(data, email);
        return res.status(200).json({ ok: true, message: '허용하고 인증 코드 메일을 보냈습니다.' });
      }
      if (body.action === 'deny') {
        u.status = 'denied';
        u.code = null;
        await core.save(data);
        return res.status(200).json({ ok: true, message: '거절했습니다.' });
      }
      return res.status(400).json({ error: '알 수 없는 요청입니다.' });
    }

    return res.status(405).json({ error: '허용되지 않은 요청입니다.' });
  } catch (e) {
    return res.status(502).json({ error: '처리 중 오류가 발생했습니다.' });
  }
};
