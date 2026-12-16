import test from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { createHttpServer } from '../src/infrastructure/http/HttpServer.ts';
import { buildRouter } from '../src/infrastructure/http/routes.ts';
import { world } from './helpers.ts';

async function start() {
  const w = await world([{ domain: 'bad-site.example', blocklists: ['openphish'], ips: ['6.6.6.6'] }]);
  const server = createHttpServer(buildRouter(w.s, w.cfg), { corsOrigin: 'http://localhost:5173' });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const call = async (method: string, path: string, body?: unknown, token?: string) => {
    const res = await fetch(base + path, { method, headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
  };
  return { call, close: () => new Promise<void>((r) => server.close(() => r())) };
}

test('end to end over HTTP: register, search, history, analytics, logout, access control', async (t) => {
  let started;
  try {
    started = await start();
  } catch (err: unknown) {
    const code = (err as { code?: string }).code;
    if (code === 'EACCES' || code === 'EPERM') {
      t.skip('loopback network access not permitted in this environment');
      return;
    }
    throw err;
  }
  const { call, close } = started;
  try {
    try {
      assert.equal((await call('GET', '/api/health')).status, 200);
    } catch (err: unknown) {
      const cause = (err as { cause?: { code?: string }; code?: string }).cause?.code ?? (err as { code?: string }).code;
      if (cause === 'EACCES' || cause === 'EPERM') {
        t.skip('loopback network access not permitted in this environment');
        return;
      }
      throw err;
    }
    assert.equal((await call('GET', '/api/search?q=bad-site.example')).status, 401);              // login required
    assert.equal((await call('POST', '/api/auth/register', { email: 'bad', password: 'x', name: 'n' })).status, 400);

    const admin = (await call('POST', '/api/auth/register', { email: 'admin@example.com', password: 'a-long-password', name: 'Admin' })).body;
    const user = (await call('POST', '/api/auth/register', { email: 'user@example.com', password: 'another-password', name: 'Usha' })).body;
    assert.equal(admin.user.role, 'admin'); assert.equal(user.user.role, 'user');
    assert.equal((await call('POST', '/api/auth/register', { email: 'user@example.com', password: 'another-password', name: 'Usha' })).status, 409);
    assert.equal((await call('POST', '/api/auth/login', { email: 'user@example.com', password: 'wrong-password' })).status, 401);
    const login = await call('POST', '/api/auth/login', { email: 'user@example.com', password: 'another-password' });
    assert.equal(login.status, 200);
    const token = login.body.token as string;
    assert.equal((await call('GET', '/api/auth/me', undefined, token)).body.user.email, 'user@example.com');
    assert.equal((await call('GET', '/api/auth/me', undefined, token + 'x')).status, 401);       // tampered

    const found = await call('GET', '/api/search?q=bad-site.example', undefined, token);
    assert.equal(found.status, 200); assert.equal(found.body.assessment.level, 'high');
    assert.equal((await call('GET', '/api/search?q=missing.example', undefined, token)).body.messageCode, 'offline');
    assert.equal((await call('GET', '/api/search', undefined, token)).status, 400);

    const hist = await call('GET', '/api/history', undefined, token);
    assert.equal(hist.body.length, 2);
    assert.equal((await call('GET', '/api/history', undefined, admin.token)).body.length, 0);       // not someone else's
    assert.equal((await call('DELETE', `/api/history/${hist.body[0].id}`, undefined, token)).status, 204);
    assert.equal((await call('DELETE', '/api/history/nope', undefined, token)).status, 404);

    const mine = await call('GET', '/api/analytics?days=7', undefined, token);
    assert.equal(mine.status, 200); assert.equal(mine.body.totals.searches, 1); assert.ok(Array.isArray(mine.body.insights));
    assert.equal((await call('GET', '/api/analytics?scope=all', undefined, token)).status, 403);     // admins only
    assert.equal((await call('GET', '/api/analytics?scope=all', undefined, admin.token)).status, 200);
    assert.equal((await call('POST', '/api/observations', { domain: 'x.example' }, token)).status, 403);
    assert.equal((await call('POST', '/api/observations', { domain: 'x.example' }, admin.token)).status, 200);
    assert.equal((await call('POST', '/api/model/train', { provider: 'synthetic' }, token)).status, 403);
    assert.equal((await call('POST', '/api/model/train', { provider: 'synthetic' }, admin.token)).status, 200);
    assert.ok((await call('GET', '/api/model', undefined, token)).body.model);

    assert.equal((await call('POST', '/api/auth/logout', undefined, token)).status, 204);
    assert.equal((await call('GET', '/api/auth/me', undefined, token)).status, 401);                 // logged out
    assert.equal((await call('GET', '/api/history', undefined, token)).status, 401);
    assert.equal((await call('GET', '/api/nope')).status, 404);
    assert.equal((await call('GET', '/api/auth/me', undefined, 'garbage')).status, 401);
    const h = (await call('GET', '/api/health')).headers;
    assert.equal(h.get('x-content-type-options'), 'nosniff'); assert.equal(h.get('cache-control'), 'no-store');

    // Long-lived session, explicit token revocation, and admin auth audit + kill-switch endpoints
    const longLogin = await call('POST', '/api/auth/login', {
      email: 'user@example.com',
      password: 'another-password',
      rememberMe: true,
    });
    assert.equal(longLogin.status, 200);
    assert.equal(longLogin.body.sessionType, 'long_lived');
    assert.ok(longLogin.body.refreshExpiresAt);

    const sessions = await call('GET', '/api/auth/sessions', undefined, longLogin.body.token);
    assert.equal(sessions.status, 200);
    assert.ok(Array.isArray(sessions.body.sessions) && sessions.body.sessions.length >= 1);

    // Non-admin cannot access admin audit logs or revoke another user
    assert.equal((await call('GET', '/api/admin/auth-logs', undefined, longLogin.body.token)).status, 403);
    assert.equal((await call('POST', `/api/admin/users/${admin.user.id}/revoke`, undefined, longLogin.body.token)).status, 403);

    // Admin fetches audit logs & benchmark, then revokes user's tokens
    const auditBefore = await call('GET', '/api/admin/auth-logs?limit=25', undefined, admin.token);
    assert.equal(auditBefore.status, 200);
    assert.ok(auditBefore.body.benchmark.logins >= 2);
    assert.ok(auditBefore.body.benchmark.failedLogins >= 1);
    assert.ok(Array.isArray(auditBefore.body.logs) && auditBefore.body.logs.length >= 4);

    const adminRevoke = await call('POST', `/api/admin/users/${user.user.id}/revoke`, undefined, admin.token);
    assert.equal(adminRevoke.status, 200);
    assert.equal(adminRevoke.body.email, 'user@example.com');
    assert.equal((await call('GET', '/api/auth/me', undefined, longLogin.body.token)).status, 401);

    // Explicit /api/auth/revoke-token on a fresh login
    const secondLogin = await call('POST', '/api/auth/login', {
      email: 'user@example.com',
      password: 'another-password',
    });
    assert.equal(secondLogin.status, 200);
    // Contact / opportunity endpoint works both before login (for visitors) and when signed in
    assert.equal((await call('POST', '/api/contact', { subject: 'Hi', message: 'short' })).status, 400);
    const visitorContact = await call('POST', '/api/contact', {
      name: 'Hiring Lead',
      email: 'talent@company.example',
      subject: 'Opportunity Inquiry',
      message: 'Saw your OSINT framework and would like to connect for an engineering role.',
    });
    assert.equal(visitorContact.status, 200);
    assert.equal(typeof visitorContact.body.recipient, 'string');
    assert.equal((await call('POST', '/api/contact', { subject: 'x', message: 'too short' }, secondLogin.body.token)).status, 400);
    const contactRes = await call(
      'POST',
      '/api/contact',
      {
        subject: 'Job Opportunity',
        message: 'Interested in discussing a TypeScript security engineering role.',
        organization: 'CyberCorp',
      },
      secondLogin.body.token
    );
    assert.equal(contactRes.status, 200);
    assert.equal(typeof contactRes.body.recipient, 'string');

    const explicitRevoke = await call(
      'POST',
      '/api/auth/revoke-token',
      { refreshToken: secondLogin.body.refreshToken, revokeCurrentJwt: true },
      secondLogin.body.token
    );
    assert.equal(explicitRevoke.status, 200);
    assert.equal(explicitRevoke.body.revokedSession, true);
    assert.equal(explicitRevoke.body.revokedJwt, true);
    assert.equal((await call('GET', '/api/auth/me', undefined, secondLogin.body.token)).status, 401);
  } finally { await close(); }
});
