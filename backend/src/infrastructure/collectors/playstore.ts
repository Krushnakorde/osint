import { getText } from '../net-guard.ts';
import type { Observation } from '../../domain/types.ts';
import type { Collector } from './types.ts';

export interface ParsedPlayStoreApp {
  exists: boolean;
  packageName: string;
  title?: string;
  developer?: string;
  email?: string;
  website?: string;
  privacyDomain?: string;
  installs?: string;
}

const IGNORED_GOOGLE_DOMAINS = new Set([
  'play.google.com', 'policies.google.com', 'support.google.com', 'accounts.google.com',
  'www.google.com', 'google.com', 'lh3.googleusercontent.com', 'play-lh.googleusercontent.com',
  'www.youtube.com', 'youtube.com', 'schema.org', 'www.w3.org',
]);

const decodeEntities = (s: string): string =>
  s
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .trim();

const hostOf = (rawUrl: string): string | undefined => {
  try {
    const h = new URL(rawUrl).hostname.toLowerCase();
    if (!h || IGNORED_GOOGLE_DOMAINS.has(h) || h.endsWith('.googleusercontent.com') || h.endsWith('.gstatic.com')) {
      return undefined;
    }
    return h;
  } catch {
    return undefined;
  }
};

/**
 * Pure parser for public Google Play Store listing HTML (`play.google.com/store/apps/details?id=...`).
 * Extracts marketing/developer metadata passively; Play Store HTML never exposes the raw APK or signing cert.
 */
export function parsePlayStoreHtml(html: string, packageName: string): ParsedPlayStoreApp {
  if (!html || /We're sorry, the requested URL was not found|item not found/i.test(html)) {
    return { exists: false, packageName };
  }

  let title: string | undefined;
  let developer: string | undefined;
  let installs: string | undefined;

  // 1. Try JSON-LD SoftwareApplication metadata embedded in Play Store pages
  for (const m of html.matchAll(/<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      const data = JSON.parse(m[1]!.trim()) as Record<string, unknown>;
      if (data['@type'] === 'SoftwareApplication' || typeof data.name === 'string') {
        if (typeof data.name === 'string' && !title) title = decodeEntities(data.name);
        const author = data.author as Record<string, unknown> | undefined;
        if (author && typeof author.name === 'string' && !developer) developer = decodeEntities(author.name);
      }
    } catch {
      // ignore malformed ld+json
    }
  }

  // 2. Fallback to og:title / <title> / <h1>
  if (!title) {
    const ogTitle = html.match(/<meta[^>]*property=["']og:title["'][^>]*content=["']([^"']+)["']/i)?.[1];
    const h1 = html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i)?.[1]?.replace(/<[^>]+>/g, '');
    const rawTitle = ogTitle ?? h1;
    if (rawTitle) {
      title = decodeEntities(rawTitle).replace(/\s*-\s*Apps on Google Play$/i, '').trim();
    }
  }

  // 3. Fallback developer name from /store/apps/dev(eloper) anchor
  if (!developer) {
    const devMatch = html.match(/href=["']\/store\/apps\/dev(?:eloper)?\?[^"']*["'][^>]*>([\s\S]*?)<\/a>/i)?.[1];
    if (devMatch) developer = decodeEntities(devMatch.replace(/<[^>]+>/g, ''));
  }

  // 4. Extract developer support email (excluding @google.com)
  let email: string | undefined;
  for (const m of html.matchAll(/mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63})/gi)) {
    const candidate = m[1]!.toLowerCase();
    if (!candidate.endsWith('@google.com')) {
      email = candidate;
      break;
    }
  }

  // 5. Extract privacy policy / developer website domains
  let privacyDomain: string | undefined;
  let website: string | undefined;
  const privacyMatch = html.match(/href=["'](https?:\/\/[^"']+)["'][^>]*>[^<]*Privacy\s*Policy/i)?.[1]
    ?? html.match(/Privacy\s*Policy[\s\S]{0,200}?href=["'](https?:\/\/[^"']+)["']/i)?.[1];
  if (privacyMatch) privacyDomain = hostOf(decodeEntities(privacyMatch));

  const webMatch = html.match(/href=["'](https?:\/\/[^"']+)["'][^>]*>[^<]*(?:Visit\s*website|Website|Developer\s*website)/i)?.[1];
  if (webMatch) website = hostOf(decodeEntities(webMatch));

  if (!website) {
    for (const m of html.matchAll(/href=["'](https?:\/\/[^"']+)["']/gi)) {
      const h = hostOf(decodeEntities(m[1]!));
      if (h && h !== privacyDomain) {
        website = h;
        break;
      }
    }
  }

  // 6. Install count snippet (e.g. "10M+", "100K+", "500+")
  const installMatch = html.match(/(\d+(?:[.,]\d+)?[KMB]?\+)\s*(?:Downloads|downloads)/i)?.[1];
  if (installMatch) installs = installMatch;

  const exists = Boolean(title || developer || email || privacyDomain || website);
  return { exists, packageName, title, developer, email, website, privacyDomain, installs };
}

/**
 * Passive Play Store Collector:
 * Queries ONLY `play.google.com` through NetGuard (`safeFetch`). Never contacts the developer's
 * website, privacy policy server, or APK download endpoints.
 */
export const playStoreCollector: Collector = {
  name: 'play-store',
  kinds: ['package'],
  async run({ value }) {
    const url = `https://play.google.com/store/apps/details?id=${encodeURIComponent(value)}&hl=en&gl=us`;
    let html: string;
    try {
      html = await getText(url);
    } catch (e) {
      const msg = (e as Error).message;
      if (msg.includes('HTTP 404')) {
        return { exists: false, note: 'Not listed on Google Play Store (404)' };
      }
      throw e;
    }

    const parsed = parsePlayStoreHtml(html, value);
    if (!parsed.exists) {
      return { exists: false, note: 'App listing not found on Google Play Store' };
    }

    const extra: Observation[] = [];
    const devDomains = [...new Set([parsed.website, parsed.privacyDomain].filter((x): x is string => !!x))];
    for (const d of devDomains) {
      extra.push({ source: 'play-store-dev', domain: d });
    }

    return {
      exists: true,
      obs: {
        playApp: {
          package: value,
          title: parsed.title,
          developer: parsed.developer,
          email: parsed.email,
          website: parsed.website,
          privacy_domain: parsed.privacyDomain,
          installs: parsed.installs,
          on_play_store: true,
        },
        emails: parsed.email ? [parsed.email] : undefined,
      },
      extra: extra.length ? extra : undefined,
      note: parsed.title
        ? `${parsed.title}${parsed.developer ? ` by ${parsed.developer}` : ''}`
        : 'Found on Google Play Store',
    };
  },
};
