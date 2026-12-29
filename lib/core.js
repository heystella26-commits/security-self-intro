const crypto = require('crypto');
const nodemailer = require('nodemailer');
const { put, get } = require('@vercel/blob');

const PATH = 'access/registry.json';

function sign(secret, data) {
  return crypto.createHmac('sha256', secret).update(data).digest('base64url');
}

function safeEq(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// Loads the access registry (private Blob). Returns an empty registry only when none exists yet.
async function load() {
  let r = null;
  try {
    r = await get(PATH, { access: 'private' });
  } catch (e) {
    if (e && (e.name === 'BlobNotFoundError' || /not.?found/i.test(e.message || ''))) return { users: {} };
    throw e;
  }
  if (!r || !r.stream) return { users: {} };
  const text = await new Response(r.stream).text();
  return text ? JSON.parse(text) : { users: {} };
}

async function save(data) {
  await put(PATH, JSON.stringify(data), {
    access: 'private',
    allowOverwrite: true,
    addRandomSuffix: false,
    contentType: 'application/json'
  });
}

async function sendMail(to, subject, html) {
  const t = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD }
  });
  await t.sendMail({
    from: '"정보 보기 인증" <' + process.env.GMAIL_USER + '>',
    to: to,
    subject: subject,
    html: html
  });
}

// Creates a new 6-digit code for an approved user, stores only its signed hash, and emails the code.
async function issueCode(data, email) {
  const code = String(crypto.randomInt(100000, 1000000));
  const exp = Date.now() + 10 * 60 * 1000;
  data.users[email].code = {
    h: sign(process.env.AUTH_SECRET, 'code|' + email + '|' + code + '|' + exp),
    x: exp,
    n: 0
  };
  await save(data);
  await sendMail(email, '[정보 보기 인증] 인증 코드',
    '<p>인증 코드는 <strong>' + code + '</strong> 입니다.</p><p>10분 안에 입력해 주세요.</p>');
}

module.exports = { sign, safeEq, load, save, sendMail, issueCode };
