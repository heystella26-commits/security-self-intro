const core = require('../lib/core');

// Returns the protected profile values only to a user holding a valid access token.
// The values live in environment variables, not in the source code.
module.exports = async function handler(req, res) {
  const secret = process.env.AUTH_SECRET;
  if (!secret) return res.status(503).json({ error: '인증 설정이 아직 완료되지 않았습니다.' });

  const auth = String(req.headers.authorization || '');
  const tok = auth.indexOf('Bearer ') === 0 ? auth.slice(7) : '';
  const dot = tok.lastIndexOf('.');
  if (dot < 1) return res.status(401).json({ error: '인증이 필요합니다.' });
  const payload = tok.slice(0, dot);
  if (!core.safeEq(core.sign(secret, payload), tok.slice(dot + 1))) {
    return res.status(401).json({ error: '인증이 필요합니다.' });
  }

  let d = null;
  try { d = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); } catch (e) { d = null; }
  if (!d || !d.e || Date.now() > d.x) return res.status(401).json({ error: '인증이 만료되었습니다. 다시 인증해 주세요.' });

  return res.status(200).json({
    email: process.env.PROFILE_EMAIL || '',
    instagram: process.env.PROFILE_INSTAGRAM || ''
  });
};
