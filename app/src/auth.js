'use strict';
// 架空のログイン・自己登録・セッション（教材用）。トークンは乱数で、DB には SHA-256 だけを保存する。
const crypto = require('crypto');
const { User, Session, AuthMethod } = require('./db');

const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const USERNAME_RE = /^[a-z0-9_]{3,32}$/;
const TOKEN_RE = /^Bearer ([A-Za-z0-9_-]{20,128})$/;

function sha256(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const dk = crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${dk.toString('hex')}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const salt = Buffer.from(parts[1], 'hex');
  const want = Buffer.from(parts[2], 'hex');
  const got = crypto.scryptSync(password, salt, want.length, { N: 16384, r: 8, p: 1 });
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

function validCredentials(body) {
  return body && typeof body.username === 'string' && USERNAME_RE.test(body.username)
    && typeof body.password === 'string' && body.password.length >= 8 && body.password.length <= 128;
}

// 自己登録を受け付けるか。設定の行が無いときの扱いもここで決める。
async function signupAllowed() {
  const method = await AuthMethod.findByPk('password');
  return method ? method.allowSignup !== false : true;
}

async function signup(body) {
  if (!validCredentials(body)) return { status: 400, body: { error: 'invalid_request' } };
  if (!(await signupAllowed())) return { status: 403, body: { error: 'signup_disabled' } };
  const exists = await User.findOne({ where: { username: body.username } });
  if (exists) return { status: 409, body: { error: 'username_taken' } };
  const displayName = typeof body.displayName === 'string' ? body.displayName.slice(0, 64) : body.username;
  const user = await User.create({
    username: body.username, displayName, role: 'member', passwordHash: hashPassword(body.password),
  });
  return { status: 201, body: { id: user.id, username: user.username, role: user.role } };
}

async function signin(body) {
  if (!validCredentials(body)) return { status: 401, body: { error: 'invalid_credentials' } };
  const user = await User.findOne({ where: { username: body.username } });
  if (!user || !verifyPassword(body.password, user.passwordHash)) {
    return { status: 401, body: { error: 'invalid_credentials' } };
  }
  const token = crypto.randomBytes(32).toString('base64url');
  await Session.create({ tokenHash: sha256(token), userId: user.id, expiresAt: new Date(Date.now() + SESSION_TTL_MS) });
  return { status: 200, body: { token, user: { id: user.id, username: user.username, role: user.role } } };
}

function bearerToken(req) {
  const m = TOKEN_RE.exec(req.headers.authorization || '');
  return m ? m[1] : null;
}

async function currentUser(req) {
  const token = bearerToken(req);
  if (!token) return null;
  const session = await Session.findByPk(sha256(token));
  if (!session || session.expiresAt.getTime() <= Date.now()) return null;
  return User.findByPk(session.userId);
}

async function signout(req) {
  const token = bearerToken(req);
  if (!token) return false;
  const n = await Session.destroy({ where: { tokenHash: sha256(token) } });
  return n > 0;
}

module.exports = { signup, signin, signout, currentUser };
