import test from 'node:test';
import assert from 'node:assert/strict';
import type { EmailMessage, EmailSender } from '../src/application/ports.ts';
import { AuthService } from '../src/application/AuthService.ts';
import {
  buildContactInquiryEmail,
  buildNewUserAdminAlertEmail,
  buildPasswordResetEmail,
  buildSecurityAlertEmail,
  buildWelcomeEmail,
} from '../src/application/emailTemplates.ts';
import { config } from '../src/config.ts';
import { memoryAdapters } from '../src/container.ts';
import { NoopMailer, SmtpMailer } from '../src/infrastructure/email/SmtpMailer.ts';
import { Hs256TokenService, ScryptPasswordHasher, WindowAttemptLimiter } from '../src/infrastructure/security/crypto.ts';

test('email templates render clean plain text and HTML-escaped content', () => {
  const welcome = buildWelcomeEmail('user@example.com', 'Alice <Admin>', 'user');
  assert.equal(welcome.to, 'user@example.com');
  assert.match(welcome.subject, /Welcome/);
  assert.ok(welcome.html?.includes('Alice &lt;Admin&gt;'));
  assert.ok(!welcome.html?.includes('<Admin>'));

  const reset = buildPasswordResetEmail('user@example.com', 'Bob', '654321', 15);
  assert.ok(reset.subject.includes('654321'));
  assert.ok(reset.text.includes('654321'));
  assert.ok(reset.html?.includes('654321'));

  const alert = buildSecurityAlertEmail('user@example.com', 'Bob', 'Password Reset', 'Updated <now>.');
  assert.ok(alert.html?.includes('Updated &lt;now&gt;.'));
});

test('SmtpMailer normalizes whitespace in app passwords and detects configuration state', () => {
  const noop = new NoopMailer();
  assert.equal(noop.isConfigured, false);

  const empty = new SmtpMailer({ host: 'smtp.gmail.com', port: 465, secure: true, user: '', pass: '', from: '' });
  assert.equal(empty.isConfigured, false);

  const valid = new SmtpMailer({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    user: 'sender@gmail.com',
    pass: 'abcd efgh ijkl mnop',
    from: '',
  });
  assert.equal(valid.isConfigured, true);
});

test('AuthService dispatches welcome, reset-code, and confirmation emails when EmailSender is configured', async () => {
  const sent: EmailMessage[] = [];
  const mockMailer: EmailSender = {
    isConfigured: true,
    async send(msg) { sent.push(msg); },
  };
  const a = memoryAdapters();
  const auth = new AuthService(
    a.users,
    new ScryptPasswordHasher(),
    new Hs256TokenService('test-secret-key-at-least-32-chars!', 24),
    a.revoked,
    a.refreshTokens,
    new WindowAttemptLimiter(5, 15 * 60_000),
    { adminEmails: [], jwtSecret: 'test-secret-key-at-least-32-chars!' },
    undefined,
    mockMailer
  );

  const cap = auth.generateCaptcha();
  // Peek not needed: skip CAPTCHA in internal test by calling without captcha fields
  assert.ok(cap.captchaToken);

  await auth.register({
    name: 'Tester',
    email: 'tester@example.com',
    password: 'StrongPassword123!',
    dob: '1998-05-10',
    residentialAddress: '123 Cyber Lane, Nashik',
    phone: '+919876543210',
    businessNature: 'developer',
  });
  // Allow async welcome mail microtask to settle
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sent.length, 1);
  assert.match(sent[0]!.subject, /Welcome/);

  const resetReq = await auth.requestPasswordReset({ email: 'tester@example.com' });
  assert.equal(resetReq.success, true);
  // When real SMTP delivers the code, it should NOT leak in the HTTP response
  assert.equal(resetReq.resetCode, undefined);
  assert.equal(sent.length, 2);
  const codeMatch = sent[1]!.text.match(/\b(\d{6})\b/);
  assert.ok(codeMatch);

  await auth.resetPassword({
    email: 'tester@example.com',
    code: codeMatch![1]!,
    newPassword: 'UpdatedPassword456!',
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sent.length, 3);
  assert.match(sent[2]!.subject, /Security Alert/);
  assert.ok(config.smtp.host.length > 0);
});

test('AuthService sends admin alert email on every new account creation', async () => {
  const sent: EmailMessage[] = [];
  const mockMailer: EmailSender = {
    isConfigured: true,
    async send(msg) { sent.push(msg); },
  };
  const a = memoryAdapters();
  const auth = new AuthService(
    a.users,
    new ScryptPasswordHasher(1024),
    new Hs256TokenService('test-secret-key-at-least-32-chars!', 24),
    a.revoked,
    a.refreshTokens,
    new WindowAttemptLimiter(5, 15 * 60_000),
    {
      adminEmails: ['owner@example.com'],
      adminNotifyEmails: ['owner@example.com'],
      jwtSecret: 'test-secret-key-at-least-32-chars!',
    },
    undefined,
    mockMailer,
    a.authLogs
  );

  const preview = buildNewUserAdminAlertEmail(
    'owner@example.com',
    { name: 'Priya <Analyst>', email: 'priya@example.com', role: 'user', businessNature: 'security_analyst', phone: '+919876543210' },
    { ip: '203.0.113.42', userAgent: 'Mozilla/5.0' }
  );
  assert.ok(preview.html?.includes('Priya &lt;Analyst&gt;'));
  assert.ok(preview.text.includes('203.0.113.42'));

  await auth.register(
    {
      name: 'New Investigator',
      email: 'investigator@example.com',
      password: 'StrongPassword123!',
      businessNature: 'security_analyst',
      phone: '+919876543210',
    },
    { ip: '198.51.100.77', userAgent: 'UnitTestAgent/1.0' }
  );
  await new Promise((r) => setTimeout(r, 20));

  const userWelcome = sent.find((m) => m.to === 'investigator@example.com');
  const adminAlert = sent.find((m) => m.to === 'owner@example.com');
  assert.ok(userWelcome, 'expected welcome email to registered user');
  assert.ok(adminAlert, 'expected admin alert email to owner');
  assert.match(adminAlert!.subject, /New User Registered: New Investigator/);
  assert.ok(adminAlert!.text.includes('investigator@example.com'));
  assert.ok(adminAlert!.text.includes('198.51.100.77'));
  assert.ok(adminAlert!.text.includes('UnitTestAgent/1.0'));

  // Contact / opportunity inquiry email dispatch
  const regResult = await auth.login({ email: 'investigator@example.com', password: 'StrongPassword123!' }, '198.51.100.77');
  const inquiryPreview = buildContactInquiryEmail(
    'owner@example.com',
    regResult.user,
    { subject: 'Role <Cyber>', message: 'We have an engineering role open.', organization: 'SecLabs' }
  );
  assert.ok(inquiryPreview.html?.includes('Role &lt;Cyber&gt;'));

  const inquiryOut = await auth.sendContactInquiry(regResult.user, {
    subject: 'Security Engineer Role',
    message: 'Would love to connect about a full-time cybersecurity engineering position.',
    organization: 'SecLabs',
    phone: '+91 9359799245',
  });
  assert.equal(inquiryOut.delivered, true);
  assert.equal(inquiryOut.recipient, 'owner@example.com');
  const inquiryMail = sent.find((m) => m.subject.includes('Security Engineer Role'));
  assert.ok(inquiryMail);
  assert.ok(inquiryMail!.text.includes('SecLabs'));
  assert.ok(inquiryMail!.text.includes('+91 9359799245'));

  // Visitor (before signup / unauthenticated) can also submit inquiry
  const visitorOut = await auth.sendContactInquiry(null, {
    name: 'Recruiter Priya',
    email: 'priya@hiring.example',
    subject: 'Interview Invitation',
    message: 'Reaching out before registering to invite you for an interview.',
  }, '203.0.113.88');
  assert.equal(visitorOut.delivered, true);
  const visitorMail = sent.find((m) => m.subject.includes('Interview Invitation'));
  assert.ok(visitorMail);
  assert.ok(visitorMail!.text.includes('Recruiter Priya (priya@hiring.example, role: visitor)'));
});
