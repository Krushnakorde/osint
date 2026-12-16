import type { EmailMessage } from './ports.ts';

function escHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function wrapCard(title: string, bodyHtml: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<body style="margin:0;padding:24px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0f172a;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
    <div style="background:#0f172a;padding:20px 24px;color:#ffffff;">
      <div style="font-size:12px;letter-spacing:1.2px;text-transform:uppercase;color:#38bdf8;font-weight:700;">OSINT Fraud Investigation Framework</div>
      <h1 style="margin:6px 0 0;font-size:20px;font-weight:700;color:#ffffff;">${escHtml(title)}</h1>
    </div>
    <div style="padding:24px;font-size:14px;line-height:1.6;color:#334155;">
      ${bodyHtml}
    </div>
    <div style="padding:14px 24px;background:#f1f5f9;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;">
      Automated security message from OSINT Fraud Investigation Framework. Do not reply to this email.
    </div>
  </div>
</body>
</html>`;
}

export function buildWelcomeEmail(to: string, name: string, role: string): EmailMessage {
  const safeName = escHtml(name);
  const safeRole = escHtml(role);
  return {
    to,
    subject: 'Welcome to OSINT Fraud Investigation Framework',
    text: [
      `Hello ${name},`,
      '',
      `Your account (${role}) has been registered on the OSINT Fraud Investigation Framework.`,
      'You can now investigate suspicious domains, phone numbers, SMS/WhatsApp smishing messages, crypto wallets, emails, and Android APKs passively.',
      '',
      'Security reminder: Never install untrusted APK files or click unverified links directly on personal devices.',
    ].join('\n'),
    html: wrapCard(
      'Account Registration Confirmed',
      `<p>Hello <strong>${safeName}</strong>,</p>
       <p>Your account (role: <code>${safeRole}</code>) has been successfully registered on the <strong>OSINT Fraud Investigation Framework</strong>.</p>
       <p>You now have access to passive multi-vector threat checks across websites, crypto wallets, Android APKs, emails, and telecom/smishing numbers.</p>
       <p style="padding:12px;background:#ecfeff;border:1px solid #a5f3fc;border-radius:8px;color:#155e75;font-size:13px;">
         <strong>Security Tip:</strong> Use the built-in APK Analyzer and Smishing tabs to inspect suspicious files and messages safely without exposing your device.
       </p>`
    ),
  };
}

export function buildPasswordResetEmail(to: string, name: string, code: string, ttlMinutes = 15): EmailMessage {
  const safeName = escHtml(name);
  const safeCode = escHtml(code);
  return {
    to,
    subject: `${code} is your OSINT password reset verification code`,
    text: [
      `Hello ${name},`,
      '',
      `Your 6-digit password reset code is: ${code}`,
      `This code expires in ${ttlMinutes} minutes.`,
      '',
      'If you did not request a password reset, you can safely ignore this message.',
    ].join('\n'),
    html: wrapCard(
      'Password Reset Verification Code',
      `<p>Hello <strong>${safeName}</strong>,</p>
       <p>We received a request to reset the password for your account. Enter the verification code below within <strong>${ttlMinutes} minutes</strong>:</p>
       <div style="margin:20px 0;padding:16px;text-align:center;background:#f8fafc;border:1px dashed #0284c7;border-radius:10px;">
         <span style="font-family:Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;color:#0f172a;">${safeCode}</span>
       </div>
       <p style="font-size:13px;color:#64748b;">If you did not request this reset, no changes have been made to your account.</p>`
    ),
  };
}

export function buildSecurityAlertEmail(to: string, name: string, headline: string, detail: string): EmailMessage {
  return {
    to,
    subject: `Security Alert: ${headline}`,
    text: `Hello ${name},\n\n${headline}\n\n${detail}\n\nIf this wasn't you, reset your password immediately and revoke all active sessions.`,
    html: wrapCard(
      headline,
      `<p>Hello <strong>${escHtml(name)}</strong>,</p>
       <p>${escHtml(detail)}</p>
       <p style="font-size:13px;color:#b91c1c;">If you did not authorize this action, please reset your password immediately and use "Revoke All Sessions".</p>`
    ),
  };
}

export function buildNewUserAdminAlertEmail(
  adminTo: string,
  newUser: { name: string; email: string; role: string; businessNature?: string; phone?: string },
  client?: { ip?: string; userAgent?: string }
): EmailMessage {
  const at = new Date().toISOString();
  const safeName = escHtml(newUser.name);
  const safeEmail = escHtml(newUser.email);
  const safeRole = escHtml(newUser.role);
  const safeBiz = escHtml(newUser.businessNature || 'general_people');
  const safePhone = escHtml(newUser.phone || 'Not provided');
  const safeIp = escHtml(client?.ip || 'unknown');
  const safeUa = escHtml(client?.userAgent || 'unknown');

  return {
    to: adminTo,
    subject: `New User Registered: ${newUser.name} (${newUser.email})`,
    text: [
      'A new user has registered on the OSINT Fraud Investigation Framework:',
      '',
      `Name: ${newUser.name}`,
      `Email: ${newUser.email}`,
      `Role: ${newUser.role}`,
      `Profile: ${newUser.businessNature || 'general_people'}`,
      `Phone: ${newUser.phone || 'Not provided'}`,
      `IP Address: ${client?.ip || 'unknown'}`,
      `User-Agent: ${client?.userAgent || 'unknown'}`,
      `Registered At (UTC): ${at}`,
    ].join('\n'),
    html: wrapCard(
      'New User Registration Alert',
      `<p>A new account has just been created on the <strong>OSINT Fraud Investigation Framework</strong>:</p>
       <table style="width:100%;border-collapse:collapse;margin:16px 0;font-size:13px;">
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Name</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;font-weight:600;">${safeName}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Email</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;">${safeEmail}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Role</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;">${safeRole}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Profile</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;">${safeBiz}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Phone</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;">${safePhone}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Client IP</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;">${safeIp}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">User-Agent</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;">${safeUa}</td></tr>
         <tr><td style="padding:6px 8px;color:#64748b;">Registered At</td><td style="padding:6px 8px;">${escHtml(at)}</td></tr>
       </table>`
    ),
  };
}

export function buildContactInquiryEmail(
  ownerTo: string,
  sender: { name: string; email: string; role: string },
  inquiry: { subject: string; message: string; phone?: string; organization?: string }
): EmailMessage {
  const at = new Date().toISOString();
  const safeSenderName = escHtml(sender.name);
  const safeSenderEmail = escHtml(sender.email);
  const safeOrg = escHtml(inquiry.organization || 'Not specified');
  const safePhone = escHtml(inquiry.phone || 'Not provided');
  const safeSubject = escHtml(inquiry.subject);
  const safeMessage = escHtml(inquiry.message).replace(/\r?\n/g, '<br/>');

  return {
    to: ownerTo,
    subject: `[OSINT Portfolio Inquiry] ${inquiry.subject} — ${sender.name}`,
    text: [
      'New contact / opportunity message via OSINT Fraud Investigation Framework:',
      '',
      `From: ${sender.name} (${sender.email}, role: ${sender.role})`,
      `Organization: ${inquiry.organization || 'Not specified'}`,
      `Phone: ${inquiry.phone || 'Not provided'}`,
      `Subject: ${inquiry.subject}`,
      `Sent At (UTC): ${at}`,
      '',
      'Message:',
      inquiry.message,
    ].join('\n'),
    html: wrapCard(
      'New Contact & Opportunity Inquiry',
      `<p>You received a direct inquiry from your <strong>Developer Profile</strong> page:</p>
       <table style="width:100%;border-collapse:collapse;margin:16px 0;font-size:13px;">
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">From</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;font-weight:600;">${safeSenderName} (${safeSenderEmail})</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Organization</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;">${safeOrg}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Phone</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;">${safePhone}</td></tr>
         <tr><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;color:#64748b;">Subject</td><td style="padding:6px 8px;border-bottom:1px solid #e2e8f0;font-weight:600;">${safeSubject}</td></tr>
         <tr><td style="padding:6px 8px;color:#64748b;">Sent At (UTC)</td><td style="padding:6px 8px;">${escHtml(at)}</td></tr>
       </table>
       <div style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;font-size:13px;line-height:1.5;">
         ${safeMessage}
       </div>`
    ),
  };
}
