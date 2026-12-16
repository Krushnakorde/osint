import { useState, type FormEvent } from 'react';
import { sendContactInquiry, type User } from '../api.ts';

interface Props {
  user: User | null;
  onBackToLogin?: () => void;
}

const OWNER = {
  name: 'Krushna Korde',
  initials: 'KK',
  role: 'Cybersecurity & Full-Stack TypeScript Developer',
  availability: 'Open to Opportunities',
  education: 'MCA (Engineering) — G.E.S. R. H. Sapat College of Engineering, Management Studies & Research (SPPU)',
  location: 'Nashik, Maharashtra, India',
  email: 'krushnakorde0310@gmail.com',
  phoneDisplay: '+91 9359799245',
  phoneTel: '+919359799245',
  githubProfile: 'https://github.com/Krushnakorde',
  githubRepo: 'https://github.com/Krushnakorde/osint',
  skills: [
    'TypeScript & Node.js',
    'React 18 & Tailwind CSS',
    'MongoDB & Mongoose',
    'Passive OSINT & Threat Intel',
    'Graph Correlation Algorithms',
    'Scrypt / JWT + RTR Auth',
    'Logistic Regression ML',
    'Docker & Cloud Deployment',
  ],
  highlights: [
    'Architected a strictly passive 5-vector OSINT & Bipartite Graph Correlation Framework (Web, Crypto, APK/Play Store, Email, Telecom Smishing).',
    'Built zero-trust authentication with Scrypt hashing, rotatable 7d/30d refresh tokens, reuse breach detection, hrtime auth benchmarking, and Gmail SMTP alerts.',
    'Evaluated against 17,994+ real-world threat & benign samples alongside an L2-regularized lexical ML classifier (ROC-AUC 0.9889).',
  ],
};

const QUICK_TOPICS = [
  'Job / Internship Opportunity',
  'Cybersecurity & OSINT Collaboration',
  'Full-Stack Project Inquiry',
  'Research / Academic Discussion',
];

export default function ProfileView({ user, onBackToLogin }: Props) {
  const [senderName, setSenderName] = useState(user?.name || '');
  const [senderEmail, setSenderEmail] = useState(user?.email || '');
  const [organization, setOrganization] = useState('');
  const [phone, setPhone] = useState(user?.phone || '');
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [sending, setSending] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error?: boolean; mailtoFallback?: string } | null>(null);

  const effectiveName = user ? user.name : senderName.trim();
  const effectiveEmail = user ? user.email : senderEmail.trim();

  const buildMailtoHref = (sub?: string, body?: string) => {
    const q = new URLSearchParams();
    if (sub) q.set('subject', sub);
    if (body) q.set('body', body);
    const qs = q.toString();
    return `mailto:${OWNER.email}${qs ? `?${qs}` : ''}`;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);

    if (!effectiveName) {
      setFeedback({ text: 'Please enter your name.', error: true });
      return;
    }
    if (!effectiveEmail || !effectiveEmail.includes('@')) {
      setFeedback({ text: 'Please enter a valid email address.', error: true });
      return;
    }
    if (subject.trim().length < 3) {
      setFeedback({ text: 'Please enter a subject (at least 3 characters).', error: true });
      return;
    }
    if (message.trim().length < 10) {
      setFeedback({ text: 'Please enter a message (at least 10 characters).', error: true });
      return;
    }

    setSending(true);
    try {
      const res = await sendContactInquiry({
        name: user ? undefined : effectiveName,
        email: user ? undefined : effectiveEmail,
        subject: subject.trim(),
        message: message.trim(),
        phone: phone.trim() || undefined,
        organization: organization.trim() || undefined,
      });

      if (res.status === 200 && res.body.delivered) {
        setFeedback({
          text: `Your message has been delivered directly to ${res.body.recipient}. Thank you for reaching out!`,
        });
        setSubject('');
        setMessage('');
      } else if (res.status === 200 && !res.body.delivered) {
        setFeedback({
          text: `SMTP delivery is currently unavailable on this instance. Click "Send via Email App" below to email ${OWNER.email} directly.`,
          mailtoFallback: buildMailtoHref(
            subject.trim(),
            `${message.trim()}\n\n---\nFrom: ${effectiveName} (${effectiveEmail})${organization ? `\nOrganization: ${organization}` : ''}${phone ? `\nPhone: ${phone}` : ''}`
          ),
        });
      } else {
        setFeedback({
          text: res.body?.message || `Failed to send inquiry. You can email ${OWNER.email} directly.`,
          error: true,
          mailtoFallback: buildMailtoHref(subject.trim(), message.trim()),
        });
      }
    } catch {
      setFeedback({
        text: `Could not reach the mail endpoint. Please email ${OWNER.email} or call ${OWNER.phoneDisplay}.`,
        error: true,
        mailtoFallback: buildMailtoHref(subject.trim(), message.trim()),
      });
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-6xl p-4 sm:p-6">
      {onBackToLogin && (
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
            <span>🛡️</span>
            <span>OSINT Fraud Investigation Framework — Public Developer Profile</span>
          </div>
          <button
            type="button"
            onClick={onBackToLogin}
            className="rounded-lg bg-cyan-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-500"
          >
            &larr; Back to Sign In / Sign Up
          </button>
        </div>
      )}

      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white sm:text-2xl">
            👨‍💻 Developer Profile &amp; Contact
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Connect directly for software engineering roles, cybersecurity opportunities, research collaboration, or project feedback.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-950/50 px-3 py-1 text-xs font-semibold text-emerald-300">
          <span className="h-2 w-2 rounded-full bg-emerald-400" />
          <span>{OWNER.availability}</span>
        </span>
      </div>

      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
        {/* Left Column: Developer Information, Direct Email & Phone, Skills */}
        <div className="space-y-5 lg:col-span-5">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-lg">
            <div className="flex items-start gap-4">
              <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl border border-cyan-500/40 bg-cyan-950/60 text-lg font-bold text-cyan-300">
                {OWNER.initials}
              </div>
              <div className="min-w-0">
                <h3 className="text-lg font-bold text-white">{OWNER.name}</h3>
                <p className="text-xs font-medium text-cyan-400">{OWNER.role}</p>
                <p className="mt-1.5 text-xs text-slate-400">{OWNER.location}</p>
              </div>
            </div>

            <div className="mt-4 rounded-xl border border-slate-800/80 bg-slate-950/60 p-3 text-xs text-slate-300">
              <span className="font-semibold text-white">🎓 Education: </span>
              {OWNER.education}
            </div>

            {/* Direct Contact Channels (mailto + tel + GitHub) */}
            <div className="mt-4 space-y-2.5">
              <a
                href={`mailto:${OWNER.email}`}
                className="flex items-center justify-between gap-3 rounded-xl border border-cyan-500/30 bg-cyan-950/30 px-3.5 py-2.5 text-xs transition hover:border-cyan-400"
              >
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-slate-400">Registered Email</div>
                  <div className="truncate font-mono font-semibold text-cyan-300">{OWNER.email}</div>
                </div>
                <span className="shrink-0 rounded-md bg-cyan-600 px-2.5 py-1 text-[11px] font-semibold text-white">
                  Email Me
                </span>
              </a>

              <a
                href={`tel:${OWNER.phoneTel}`}
                className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-950/30 px-3.5 py-2.5 text-xs transition hover:border-emerald-400"
              >
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-slate-400">Mobile / Direct Call</div>
                  <div className="font-mono font-semibold text-emerald-300">{OWNER.phoneDisplay}</div>
                </div>
                <span className="shrink-0 rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white">
                  Call Now
                </span>
              </a>

              <div className="grid grid-cols-2 gap-2.5 pt-1">
                <a
                  href={OWNER.githubProfile}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 text-xs font-semibold text-slate-200 transition hover:border-cyan-500"
                >
                  <span>💻</span>
                  <span>GitHub Profile</span>
                </a>
                <a
                  href={OWNER.githubRepo}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 text-xs font-semibold text-slate-200 transition hover:border-cyan-500"
                >
                  <span>🛡️</span>
                  <span>OSINT Repository</span>
                </a>
              </div>
            </div>
          </div>

          {/* Skills & Technical Stack */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <h4 className="mb-3 text-sm font-semibold text-white">⚡ Core Technical Stack</h4>
            <div className="flex flex-wrap gap-2">
              {OWNER.skills.map((skill) => (
                <span
                  key={skill}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1 text-xs font-medium text-cyan-300"
                >
                  {skill}
                </span>
              ))}
            </div>

            <h4 className="mb-2 mt-5 text-sm font-semibold text-white">🏆 Project Engineering Highlights</h4>
            <ul className="space-y-2 text-xs text-slate-300">
              {OWNER.highlights.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <span className="mt-0.5 text-cyan-400">•</span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        {/* Right Column: Direct Contact & Opportunity Form */}
        <div className="lg:col-span-7">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-lg sm:p-6">
            <h3 className="text-base font-semibold text-white sm:text-lg">
              ✉️ Send a Direct Opportunity or Contact Message
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              No account needed — messages submitted here go straight to{' '}
              <a href={`mailto:${OWNER.email}`} className="font-mono text-cyan-400 underline">
                {OWNER.email}
              </a>
              . You can also call{' '}
              <a href={`tel:${OWNER.phoneTel}`} className="font-mono text-emerald-400 underline">
                {OWNER.phoneDisplay}
              </a>
              .
            </p>

            {/* Quick Topic Presets */}
            <div className="mt-4 flex flex-wrap gap-2">
              {QUICK_TOPICS.map((topic) => (
                <button
                  key={topic}
                  type="button"
                  onClick={() => setSubject(topic)}
                  className="rounded-full border border-slate-700 bg-slate-950/70 px-3 py-1 text-[11px] font-medium text-slate-300 transition hover:border-cyan-500 hover:text-cyan-300"
                >
                  {topic}
                </button>
              ))}
            </div>

            {feedback && (
              <div
                className={`mt-4 rounded-xl border p-3.5 text-xs ${
                  feedback.error
                    ? 'border-rose-500/40 bg-rose-950/30 text-rose-200'
                    : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                }`}
              >
                <p>{feedback.text}</p>
                {feedback.mailtoFallback && (
                  <a
                    href={feedback.mailtoFallback}
                    className="mt-2 inline-block rounded-lg bg-cyan-600 px-3 py-1.5 font-semibold text-white"
                  >
                    Send via Email App ({OWNER.email})
                  </a>
                )}
              </div>
            )}

            <form onSubmit={handleSubmit} className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">Your Name *</label>
                <input
                  type="text"
                  required
                  disabled={Boolean(user)}
                  value={user ? user.name : senderName}
                  onChange={(e) => setSenderName(e.target.value)}
                  placeholder="Your full name"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none disabled:opacity-75"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">Your Email *</label>
                <input
                  type="email"
                  required
                  disabled={Boolean(user)}
                  value={user ? user.email : senderEmail}
                  onChange={(e) => setSenderEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none disabled:opacity-75"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  Company / Organization (Optional)
                </label>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="e.g. Acme Security Labs"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  Callback Phone (Optional)
                </label>
                <input
                  type="tel"
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                  placeholder="+91 98765 43210"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-300">Subject *</label>
                <input
                  type="text"
                  required
                  minLength={3}
                  maxLength={140}
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="Role opportunity, collaboration, or inquiry topic"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-300">Message *</label>
                <textarea
                  required
                  minLength={10}
                  maxLength={3000}
                  rows={6}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="Share details about the role, opportunity, project collaboration, or any feedback..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="flex flex-wrap items-center gap-3 sm:col-span-2">
                <button
                  type="submit"
                  disabled={sending}
                  className="rounded-lg bg-cyan-600 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-900/30 transition hover:bg-cyan-500 disabled:opacity-50"
                >
                  {sending ? 'Sending Email…' : 'Send Direct Email'}
                </button>

                <a
                  href={buildMailtoHref(subject.trim() || 'Opportunity / Contact Inquiry', message.trim() || undefined)}
                  className="rounded-lg border border-slate-700 bg-slate-950/70 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-cyan-500"
                >
                  Open in Email Client ({OWNER.email})
                </a>
              </div>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
}
