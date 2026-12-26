// Demo SaaS API for the SOC lab. No dependencies: `node server.js` (Node 18+).
// It behaves like a tiny practice-management backend and writes SECURITY EVENTS as JSON lines,
// the same format your real app should emit. Never run it on the internet: passwords are hardcoded.
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');

const PORT = Number(process.env.PORT || 3000);
const LOG = process.env.SECEVENT_LOG || './secevents.json';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || 'lab-webhook-secret';

const users = [
  { id: 'u_1001', username: 'asha@clinic-a.test', password: 'Password!23', tenant: 't_1', role: 'therapist' },
  { id: 'u_1002', username: 'admin@clinic-a.test', password: 'Admin!2345', tenant: 't_1', role: 'admin' },
  { id: 'u_2001', username: 'ravi@clinic-b.test', password: 'Password!45', tenant: 't_2', role: 'therapist' },
];
const clients = { c_1: { tenant: 't_1' }, c_2: { tenant: 't_1' }, c_9: { tenant: 't_2' } };
const sessions = new Map();   // token -> user
const failures = new Map();   // username -> recent failure timestamps

// The one function your real app needs: structured, privacy-safe security events.
// Log WHO did WHAT from WHERE and the OUTCOME. Never log passwords, tokens or clinical notes.
function secEvent(event_type, fields) {
  const line = JSON.stringify({ secevent: 1, ts: new Date().toISOString(), app: 'demo-saas', event_type, ...fields });
  fs.appendFile(LOG, line + '\n', err => { if (err) console.error('cannot write ' + LOG + ': ' + err.message); });
}

function clientIp(req) {
  const direct = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  // Trust X-Forwarded-For only when the request comes from the local reverse proxy (nginx).
  const fwd = direct === '127.0.0.1' && req.headers['x-forwarded-for'];
  return fwd ? String(fwd).split(',')[0].trim() : direct;
}

function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise(resolve => {
    let raw = '';
    req.on('data', c => { raw += c; if (raw.length > 1e5) req.destroy(); });
    req.on('end', () => resolve(raw));
  });
}

http.createServer(async (req, res) => {
  const ip = clientIp(req);
  const ua = String(req.headers['user-agent'] || '').slice(0, 200);
  const raw = await readBody(req);
  let body = {};
  try { body = raw ? JSON.parse(raw) : {}; } catch (e) { return send(res, 400, { error: 'bad json' }); }
  const user = sessions.get(String(req.headers.authorization || '').replace(/^Bearer /, ''));

  if (req.method === 'POST' && req.url === '/login') {
    const name = String(body.username || '').toLowerCase().slice(0, 100);
    const u = users.find(x => x.username === name);
    const recent = (failures.get(name) || []).filter(t => Date.now() - t < 300000);
    if (u && recent.length >= 8) {
      secEvent('auth.account.locked', { outcome: 'failure', user_id: u.id, tenant_id: u.tenant, src_ip: ip });
      return send(res, 423, { error: 'locked' });
    }
    if (!u || u.password !== body.password) {
      failures.set(name, [...recent, Date.now()]);
      secEvent('auth.login.failure', { outcome: 'failure', reason: u ? 'bad_password' : 'unknown_user',
        // Unknown usernames may be real people's emails: log a short hash, never the address.
        user_id: u ? u.id : 'unknown:' + crypto.createHash('sha256').update(name).digest('hex').slice(0, 12),
        tenant_id: u ? u.tenant : '', src_ip: ip, user_agent: ua });
      return send(res, 401, { error: 'invalid credentials' });
    }
    const token = crypto.randomBytes(24).toString('hex');
    sessions.set(token, u);
    secEvent('auth.login.success', { outcome: 'success', user_id: u.id, tenant_id: u.tenant, role: u.role, src_ip: ip, user_agent: ua });
    return send(res, 200, { token });
  }

  if (req.method === 'POST' && req.url === '/webhooks/payments') {
    const sig = String(req.headers['x-signature'] || '');
    const good = crypto.createHmac('sha256', WEBHOOK_SECRET).update(raw).digest('hex');
    if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) {
      secEvent('webhook.signature.invalid', { outcome: 'failure', provider: 'payments', src_ip: ip });
      return send(res, 401, { error: 'bad signature' });
    }
    return send(res, 200, { ok: true });
  }

  if (!user) return send(res, 401, { error: 'login first' });
  const base = { user_id: user.id, tenant_id: user.tenant, role: user.role, src_ip: ip };

  const m = req.url.match(/^\/api\/clients\/(\w+)$/);
  if (req.method === 'GET' && m) {
    const c = clients[m[1]];
    if (!c) {
      secEvent('authz.denied', { ...base, outcome: 'failure', resource: 'client', resource_id: m[1] });
      return send(res, 404, { error: 'not found' });
    }
    if (c.tenant !== user.tenant) {
      secEvent('authz.cross_tenant', { ...base, outcome: 'failure', resource: 'client', resource_id: m[1], target_tenant_id: c.tenant });
      return send(res, 403, { error: 'forbidden' });
    }
    return send(res, 200, { id: m[1], name: 'Client ' + m[1] });
  }

  if (req.method === 'POST' && req.url === '/api/export') {
    const records = Math.max(0, Math.min(100000, parseInt(body.count, 10) || 0));
    secEvent('data.export', { ...base, outcome: 'success', resource: 'client_records', records });
    return send(res, 200, { exported: records });
  }

  if (req.method === 'POST' && req.url === '/admin/role') {
    if (user.role !== 'admin') {
      secEvent('authz.denied', { ...base, outcome: 'failure', resource: 'admin_role', resource_id: String(body.user_id || '') });
      return send(res, 403, { error: 'admins only' });
    }
    secEvent('admin.role.changed', { ...base, outcome: 'success', actor_id: user.id,
      user_id: String(body.user_id || ''), new_role: String(body.role || '') });
    return send(res, 200, { ok: true });
  }

  send(res, 404, { error: 'no route' });
}).listen(PORT, process.env.HOST || '127.0.0.1', () => console.log('demo-saas on 127.0.0.1:' + PORT + ' (put nginx in front), events -> ' + LOG));
