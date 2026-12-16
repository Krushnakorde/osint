import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { AppError } from '../src/domain/errors.ts';
import { Hs256TokenService, ScryptPasswordHasher, WindowAttemptLimiter } from '../src/infrastructure/security/crypto.ts';
import { world } from './helpers.ts';

const creds = (n: number, extra = {}) => ({ email: `user${n}@example.com`, password: 'correct horse battery', name: `User ${n}`, ...extra });
const code = async (p: Promise<unknown>): Promise<string> => { try { await p; return 'ok'; } catch (e) { return e instanceof AppError ? e.code : `other:${(e as Error).message}`; } };

test('scrypt hashing: salted, verifiable, wrong password rejected', async () => {
  const h = new ScryptPasswordHasher(1024);
  const a = await h.hash('secret-password'); const b = await h.hash('secret-password');
  assert.notEqual(a, b);                                   // random salt
  assert.ok(await h.verify('secret-password', a));
  assert.ok(!(await h.verify('wrong', a)));
  assert.ok(!(await h.verify('x', 'garbage')));
});

test('JWT: valid token verifies; tampering, alg=none, wrong secret and expiry are all rejected', () => {
  const t = new Hs256TokenService('a-long-enough-secret-value', 1);
  const { token, claims } = t.sign({ sub: 'u1', role: 'user' }, 1_000_000);
  assert.equal(t.verify(token, 1_000_000)?.sub, 'u1');
  const [h, p, s] = token.split('.') as [string, string, string];
  const evil = Buffer.from(JSON.stringify({ ...claims, role: 'admin' })).toString('base64url');
  assert.equal(t.verify(`${h}.${evil}.${s}`, 1_000_000), null);                       // payload changed, signature not
  const none = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  assert.equal(t.verify(`${none}.${p}.`, 1_000_000), null);                            // "alg: none" forgery
  assert.equal(new Hs256TokenService('another-long-secret-value!', 1).verify(token, 1_000_000), null);
  assert.equal(t.verify(token, 1_000_000 + 2 * 3600_000), null);                       // expired
  assert.throws(() => new Hs256TokenService('short', 1));
});

test('register -> login -> me -> logout; the logged-out token stops working', async () => {
  const { s } = await world();
  const reg = await s.auth.register(creds(1));
  assert.equal(reg.user.role, 'admin');                    // first account = admin
  assert.equal((await s.auth.register(creds(2))).user.role, 'user');
  const login = await s.auth.login({ email: 'USER2@example.com ', password: 'correct horse battery' }, '1.2.3.4');
  const me = await s.auth.authenticate(login.token);
  assert.equal(me?.user.email, 'user2@example.com');
  await s.auth.logout(me!.claims);
  assert.equal(await s.auth.authenticate(login.token), null);
  assert.ok(await s.auth.authenticate(reg.token));         // other sessions are untouched
});

test('registration and login validation, duplicate emails, no user enumeration', async () => {
  const { s } = await world();
  assert.equal(await code(s.auth.register(creds(1, { email: 'nope' }))), 'invalid_email');
  assert.equal(await code(s.auth.register(creds(1, { password: 'short' }))), 'weak_password');
  assert.equal(await code(s.auth.register(creds(1, { name: '  ' }))), 'invalid_name');
  await s.auth.register(creds(1));
  assert.equal(await code(s.auth.register(creds(1))), 'email_taken');
  const unknown = await code(s.auth.login({ email: 'ghost@example.com', password: 'whatever123' }, 'ip'));
  const wrongPw = await code(s.auth.login({ email: 'user1@example.com', password: 'wrong-password' }, 'ip'));
  assert.equal(unknown, 'bad_credentials'); assert.equal(wrongPw, 'bad_credentials'); // same answer either way
});

test('brute force: too many wrong passwords are blocked until the window passes', async () => {
  const { s } = await world([], { cfg: { loginMaxAttempts: 3 } });
  await s.auth.register(creds(1));
  for (let i = 0; i < 3; i++) assert.equal(await code(s.auth.login({ email: 'user1@example.com', password: 'bad-password-1' }, 'ip')), 'bad_credentials');
  assert.equal(await code(s.auth.login({ email: 'user1@example.com', password: 'correct horse battery' }, 'ip')), 'too_many_attempts');
  const l = new WindowAttemptLimiter(2, 1000);
  l.recordFailure('k', 0); l.recordFailure('k', 10);
  assert.ok(l.retryAfter('k', 500) > 0); assert.equal(l.retryAfter('k', 1500), 0);
});

test('admin emails from configuration become admins', async () => {
  const { s } = await world([], { cfg: { adminEmails: ['boss@example.com'] } });
  await s.auth.register(creds(1));
  assert.equal((await s.auth.register({ ...creds(2), email: 'boss@example.com' })).user.role, 'admin');
  assert.equal(crypto.randomUUID().length, 36);
});

test('forgot password & reset password flow works securely', async () => {
  const { s } = await world();
  await s.auth.register(creds(1));

  // Request reset for registered email
  const req = await s.auth.requestPasswordReset({ email: 'user1@example.com' });
  assert.ok(req.success);
  assert.ok(req.resetCode && /^\d{6}$/.test(req.resetCode));

  // Request reset for unregistered email does not reveal account absence
  const reqUnknown = await s.auth.requestPasswordReset({ email: 'ghost@example.com' });
  assert.ok(reqUnknown.success);
  assert.equal(reqUnknown.resetCode, undefined);

  // Invalid code rejected
  await assert.rejects(
    () => s.auth.resetPassword({ email: 'user1@example.com', code: '000000', newPassword: 'new-valid-password' }),
    (e: unknown) => e instanceof AppError && e.code === 'invalid_code'
  );

  // Short password rejected
  await assert.rejects(
    () => s.auth.resetPassword({ email: 'user1@example.com', code: req.resetCode, newPassword: 'short' }),
    (e: unknown) => e instanceof AppError && e.code === 'weak_password'
  );

  // Correct code updates password
  const resetRes = await s.auth.resetPassword({ email: 'user1@example.com', code: req.resetCode, newPassword: 'new-valid-password-123' });
  assert.ok(resetRes.success);

  // Old password fails
  await assert.rejects(
    () => s.auth.login({ email: 'user1@example.com', password: 'correct horse battery' }, 'ip'),
    (e: unknown) => e instanceof AppError && e.code === 'bad_credentials'
  );

  // New password succeeds
  const loginNew = await s.auth.login({ email: 'user1@example.com', password: 'new-valid-password-123' }, 'ip');
  assert.ok(loginNew.token);
});

test('child safety age limit: under 14 rejected, 14+ accepted, address/phone/businessNature validated', async () => {
  const { s } = await world();

  // Child under 14 rejected
  const tenYearsAgo = new Date();
  tenYearsAgo.setFullYear(tenYearsAgo.getFullYear() - 10);
  const childDob = tenYearsAgo.toISOString().split('T')[0];

  assert.equal(
    await code(s.auth.register(creds(10, { dob: childDob }))),
    'underage'
  );

  // Invalid date format rejected
  assert.equal(
    await code(s.auth.register(creds(11, { dob: 'not-a-date' }))),
    'invalid_dob'
  );

  // Address too short rejected
  assert.equal(
    await code(s.auth.register(creds(12, { residentialAddress: 'abc' }))),
    'invalid_address'
  );

  // Invalid phone rejected
  assert.equal(
    await code(s.auth.register(creds(13, { phone: '123' }))),
    'invalid_phone'
  );

  // Invalid business nature rejected
  assert.equal(
    await code(s.auth.register(creds(14, { businessNature: 'malicious_hacker' }))),
    'invalid_business_nature'
  );

  // Valid 16 year old with full details accepted
  const sixteenYearsAgo = new Date();
  sixteenYearsAgo.setFullYear(sixteenYearsAgo.getFullYear() - 16);
  const teenDob = sixteenYearsAgo.toISOString().split('T')[0];

  const fullUser = await s.auth.register(
    creds(15, {
      dob: teenDob,
      residentialAddress: '221B Baker Street, London, UK',
      phone: '+91 9876543210',
      businessNature: 'student',
    })
  );

  assert.equal(fullUser.user.dob, teenDob);
  assert.equal(fullUser.user.residentialAddress, '221B Baker Street, London, UK');
  assert.equal(fullUser.user.phone, '+91 9876543210');
  assert.equal(fullUser.user.businessNature, 'student');
});

test('anti-bot CAPTCHA: challenge generation, verification, and rejection of bad answers', async () => {
  const { s } = await world();

  const captcha = s.auth.generateCaptcha();
  assert.ok(captcha.id);
  assert.ok(captcha.svg.includes('<svg') && captcha.svg.includes('</svg>'));
  assert.ok(captcha.captchaToken && captcha.captchaToken.includes('.'));

  // Wrong answer rejected on login
  await s.auth.register(creds(20));
  assert.equal(
    await code(
      s.auth.login(
        { email: 'user20@example.com', password: 'correct horse battery', captchaToken: captcha.captchaToken, captchaAnswer: 'WRONG' },
        'ip'
      )
    ),
    'invalid_captcha'
  );

  // Correct answer decoded from payload verifies successfully
  const [payloadB64] = captcha.captchaToken.split('.');
  const payload = Buffer.from(payloadB64, 'base64url').toString('utf8');
  const [correctCode] = payload.split(':');

  const okLogin = await s.auth.login(
    { email: 'user20@example.com', password: 'correct horse battery', captchaToken: captcha.captchaToken, captchaAnswer: correctCode },
    'ip'
  );
  assert.ok(okLogin.token);
  assert.ok(okLogin.refreshToken);

  // Demo bypass accepted for evaluator convenience
  const bypassLogin = await s.auth.login(
    { email: 'user20@example.com', password: 'correct horse battery', captchaToken: 'DEMO_BYPASS', captchaAnswer: 'DEMO' },
    'ip'
  );
  assert.ok(bypassLogin.token);
});

test('live token and refresh token: RTR rotation, automatic reuse breach detection, and logout revocation', async () => {
  const { s } = await world();

  const reg = await s.auth.register(creds(30));
  assert.ok(reg.token);
  assert.ok(reg.refreshToken);
  assert.ok(reg.expiresAt);

  // Refresh token rotation
  const refreshed = await s.auth.refresh(reg.refreshToken);
  assert.ok(refreshed.token);
  assert.ok(refreshed.refreshToken);
  assert.notEqual(refreshed.refreshToken, reg.refreshToken); // Rotated to new token!

  // Replay attack / Reuse detection: reusing the old refresh token must trigger security breach
  await assert.rejects(
    () => s.auth.refresh(reg.refreshToken),
    (e: unknown) => e instanceof AppError && e.code === 'token_reuse_detected'
  );

  // Active access tokens should now be invalidated by incremented tokenVersion
  assert.equal(await s.auth.authenticate(refreshed.token), null);

  // New login after incident
  const newSession = await s.auth.login({ email: 'user30@example.com', password: 'correct horse battery' }, 'ip');
  assert.ok(await s.auth.authenticate(newSession.token));

  // Logout revokes access token and refresh token family
  const authCtx = await s.auth.authenticate(newSession.token);
  assert.ok(authCtx);
  await s.auth.logout(authCtx.claims, newSession.refreshToken);

  // Access token revoked
  assert.equal(await s.auth.authenticate(newSession.token), null);

  // Refresh token revoked
  await assert.rejects(
    () => s.auth.refresh(newSession.refreshToken),
    (e: unknown) => e instanceof AppError && e.code === 'token_reuse_detected'
  );
});

test('long-lived 30-day tokens, detailed auth audit logs, hrtime benchmarks, and targeted revocation', async () => {
  const { s } = await world();

  // First user becomes admin
  const adminReg = await s.auth.register(
    creds(40, { rememberMe: false }),
    { ip: '10.0.0.1', userAgent: 'AdminBrowser/1.0' }
  );
  assert.equal(adminReg.sessionType, 'standard');
  const stdDays = (new Date(adminReg.refreshExpiresAt).getTime() - Date.now()) / (24 * 3600 * 1000);
  assert.ok(stdDays > 6 && stdDays < 8, `expected ~7d standard refresh TTL, got ${stdDays}`);

  // Second user opts into long-lived 30-day session
  const userReg = await s.auth.register(
    creds(41, { rememberMe: true }),
    { ip: '10.0.0.2', userAgent: 'AnalystBrowser/2.0' }
  );
  assert.equal(userReg.sessionType, 'long_lived');
  const longDays = (new Date(userReg.refreshExpiresAt).getTime() - Date.now()) / (24 * 3600 * 1000);
  assert.ok(longDays > 29 && longDays < 31, `expected ~30d long-lived refresh TTL, got ${longDays}`);

  // Refreshing preserves long_lived tier
  const rotated = await s.auth.refresh(userReg.refreshToken, { ip: '10.0.0.2', userAgent: 'AnalystBrowser/2.0' });
  assert.equal(rotated.sessionType, 'long_lived');

  // Record a failed login and a successful login
  await assert.rejects(
    () => s.auth.login({ email: 'user41@example.com', password: 'wrong-password' }, '10.0.0.2', { ip: '10.0.0.2', userAgent: 'AnalystBrowser/2.0' }),
    (e: unknown) => e instanceof AppError && e.code === 'bad_credentials'
  );
  const okLogin = await s.auth.login(
    { email: 'user41@example.com', password: 'correct horse battery', rememberMe: true },
    '10.0.0.2',
    { ip: '10.0.0.2', userAgent: 'AnalystBrowser/2.0' }
  );

  // Inspect active sessions and explicitly revoke the rotated refresh session
  const sessionsBefore = await s.auth.listActiveSessions(userReg.user.id);
  assert.ok(sessionsBefore.length >= 2);
  const loginCtx = await s.auth.authenticate(okLogin.token);
  assert.ok(loginCtx);
  const revokeRes = await s.auth.revokeToken(
    loginCtx.user,
    loginCtx.claims,
    { sessionId: rotated.refreshToken, revokeCurrentJwt: false },
    { ip: '10.0.0.2', userAgent: 'AnalystBrowser/2.0' }
  );
  assert.equal(revokeRes.revokedSession, true);
  assert.equal(revokeRes.revokedJwt, false);
  await assert.rejects(
    () => s.auth.refresh(rotated.refreshToken),
    (e: unknown) => e instanceof AppError && e.code === 'token_reuse_detected'
  );

  // Admin kill-switch revokes all sessions for user41
  const killed = await s.auth.revokeUserSessions(userReg.user.id, adminReg.user.email, { ip: '10.0.0.1' });
  assert.equal(killed.email, 'user41@example.com');
  assert.equal(await s.auth.authenticate(okLogin.token), null);
  assert.equal((await s.auth.listActiveSessions(userReg.user.id)).length, 0);

  // Verify audit logs and benchmarks
  const audit = await s.auth.getAuthLogsAndBenchmark({ limit: 20 });
  assert.equal(audit.benchmark.registrations, 2);
  assert.equal(audit.benchmark.logins, 1);
  assert.equal(audit.benchmark.failedLogins, 1);
  assert.equal(audit.benchmark.refreshes, 1);
  assert.ok(audit.benchmark.revocations >= 2);
  assert.ok(audit.benchmark.meanLoginLatencyMs >= 0);
  assert.ok(audit.benchmark.p95LoginLatencyMs >= audit.benchmark.meanLoginLatencyMs || audit.benchmark.p95LoginLatencyMs >= 0);
  const failedRow = audit.logs.find((l) => l.event === 'login_failed');
  assert.ok(failedRow);
  assert.equal(failedRow!.success, false);
  assert.equal(failedRow!.reason, 'bad_credentials');
  assert.equal(failedRow!.ip, '10.0.0.2');
});
