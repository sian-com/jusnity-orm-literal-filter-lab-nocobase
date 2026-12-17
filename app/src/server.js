'use strict';
// 架空の通知チャネル API（127.0.0.1 の演習環境専用。教材用に自作した最小構成）。
const http = require('http');
const { LabMeta } = require('./db');
const auth = require('./auth');
const { FilterError, listChannels } = require('./channels');

const PORT = Number(process.env.PORT || 3000);
const SERVICE = 'jusnity-notice-channel-lab';
const VARIANT = 'vulnerable-main';
const MAX_BODY = 16 * 1024;

function send(res, status, body) {
  const data = body === undefined ? '' : JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(data);
}

function readJson(req) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        resolve({ tooLarge: true });
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve({ body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {} });
      } catch (e) {
        resolve({ invalid: true });
      }
    });
    req.on('error', () => resolve({ invalid: true }));
  });
}

function parseFilter(url) {
  const raw = url.searchParams.get('filter');
  if (raw === null) return { filter: undefined };
  try {
    return { filter: JSON.parse(raw) };
  } catch (e) {
    return { error: true };
  }
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://127.0.0.1');
  const route = `${req.method} ${url.pathname}`;

  if (route === 'GET /ready') {
    const seed = await LabMeta.findByPk('seed');
    return send(res, 200, { service: SERVICE, variant: VARIANT, seed: seed ? seed.value : null });
  }

  if (route === 'POST /api/auth/signup' || route === 'POST /api/auth/signin') {
    const parsed = await readJson(req);
    if (parsed.tooLarge) return send(res, 413, { error: 'payload_too_large' });
    if (parsed.invalid) return send(res, 400, { error: 'invalid_json' });
    const out = route.endsWith('signup') ? await auth.signup(parsed.body) : await auth.signin(parsed.body);
    return send(res, out.status, out.body);
  }

  if (route === 'POST /api/auth/signout') {
    const ok = await auth.signout(req);
    return ok ? send(res, 200, { ok: true }) : send(res, 401, { error: 'authentication_required' });
  }

  if (route === 'GET /api/me' || route === 'GET /api/channels') {
    const user = await auth.currentUser(req);
    if (!user) return send(res, 401, { error: 'authentication_required' });
    if (route === 'GET /api/me') {
      return send(res, 200, { id: user.id, username: user.username, displayName: user.displayName, role: user.role });
    }
    const f = parseFilter(url);
    if (f.error) return send(res, 400, { error: 'invalid_filter' });
    const data = await listChannels(user, f.filter);
    return send(res, 200, { data, count: data.length });
  }

  return send(res, 404, { error: 'not_found' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    if (err instanceof FilterError) return send(res, 400, { error: 'invalid_filter' });
    const code = (err && ((err.original && err.original.code) || (err.parent && err.parent.code))) || 'n/a';
    console.error(`query failed sqlstate=${code}`);
    return send(res, 500, { error: 'internal_error' });
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`${SERVICE} (${VARIANT}) listening on :${PORT}`);
});
