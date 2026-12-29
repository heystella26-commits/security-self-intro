const core = require('../lib/core');

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST만 허용됩니다.' });
  if (!process.env.AUTH_SECRET || !process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    return res.status(503).json({ error: '메일 인증 설정이 아직 완료되지 않았습니다. 관리자에게 문의해 주세요.' });
  }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  const email = String((body && body.email) || '').trim().toLowerCase();
  const parts = email.split('@');
  if (email.length > 120 || parts.length !== 2 || !parts[0] || parts[1].indexOf('.') < 1 || email.indexOf(' ') >= 0) {
    return res.status(400).json({ error: '이메일 형식을 확인해 주세요.' });
  }

  const PENDING = '관리자 허용 대기 중입니다. 허용되면 인증 코드 메일이 발송됩니다.';
  try {
    const core = require('../lib/core');
    const data = await core.load();
    if (!data.users[email]) {
      data.users[email] = { status: 'pending', requestedAt: new Date().toISOString() };
      await core.save(data);
      core.sendMail(process.env.GMAIL_USER, '[정보 보기 인증] 새 허용 요청',
        '<p>새 허용 요청: <strong>' + email + '</strong></p><p>관리자 페이지에서 허용하거나 거절하세요.</p>').catch(function () {});
      return res.status(403).json({ error: PENDING });
    }
    const u = data.users[email];
    if (u.status === 'denied') return res.status(403).json({ error: '허용되지 않은 요청입니다.' });
    if (u.status !== 'approved') return res.status(403).json({ error: PENDING });

    await core.issueCode(data, email);
    return res.status(200).json({ token: 'ok', sent: true });
  } catch (e) {
    return res.status(502).json({ error: '처리 중 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.' });
  }
};
