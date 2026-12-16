import { levelFor, onSharedPlatform } from './assess.ts';
import { verifyEmail } from './emailVerify.ts';
import type { EdgeRecord, NodeRecord } from './graph.ts';
import type { Assessment, AssetView, Brand, PlayAppFacts, Reason } from './types.ts';

const LURE_APP_WORDS =
  /(kyc|rto|challan|parivahan|pmkisan|kisan|yojana|aadhaar|aadhar|pan.?card|electricity|mahavitaran|sbi.?reward|yono|loan|cashback|reward|bonus|update|verify|helpdesk)/i;

const tail = (id: string): string => id.slice(id.indexOf(':') + 1);

const strMeta = (meta: Record<string, unknown>, key: string): string | undefined =>
  typeof meta[key] === 'string' && meta[key] ? (meta[key] as string) : undefined;

/**
 * Pure domain assessment for an Android package / Play Store listing node.
 * Evaluates official brand package registration, impersonation signals, developer email,
 * shared-platform privacy/website domains, and linked flagged APKs in the graph.
 */
export function verifyPackage(
  node: NodeRecord,
  edges: EdgeRecord[],
  brands: Brand[] = [],
  linkedAssets: AssetView[] = []
): { facts: PlayAppFacts; assessment: Assessment } {
  const pkg = node.value;
  const pkgLower = pkg.toLowerCase();
  const title = strMeta(node.meta, 'title');
  const developer = strMeta(node.meta, 'developer');
  const developerEmail =
    strMeta(node.meta, 'developerEmail') ??
    edges
      .filter((e) => e.src === node.id && e.rel === 'contacts_via' && e.dst.startsWith('email:'))
      .map((e) => tail(e.dst))[0];
  const developerDomain = strMeta(node.meta, 'developerDomain');
  const privacyDomain = strMeta(node.meta, 'privacyDomain');
  const installs = strMeta(node.meta, 'installs');
  const onPlayStore = typeof node.meta.onPlayStore === 'boolean' ? node.meta.onPlayStore : undefined;

  const linkedApks = linkedAssets.filter((a) => a.type === 'apk').length;
  const linkedFlagged = linkedAssets.filter((a) => (a.assessment.score ?? 0) >= 30).length;

  const official = brands.find((b) =>
    (b.packages ?? []).some((p) => p.toLowerCase() === pkgLower)
  );

  const impersonateEdge = edges.find((e) => e.src === node.id && e.rel === 'impersonates');
  const haystack = `${pkgLower} ${(title ?? '').toLowerCase()} ${(developer ?? '').toLowerCase()}`;
  const matchedBrand =
    impersonateEdge
      ? tail(impersonateEdge.dst)
      : !official
      ? brands.find((b) => {
          const n = b.name.toLowerCase();
          if (n.length < 3) return false;
          const segs = haystack.split(/[^a-z0-9]+/).filter(Boolean);
          return segs.includes(n) || (n.length >= 5 && haystack.includes(n));
        })?.name
      : undefined;

  const facts: PlayAppFacts = {
    packageName: pkg,
    title,
    developer,
    developerEmail,
    developerDomain,
    privacyDomain,
    installs,
    onPlayStore,
    officialBrand: official?.name,
    impersonatesBrand: matchedBrand,
    linkedApks,
    linkedFlagged,
  };

  // Official verified package ID (still warn if a linked APK in the graph is flagged/repackaged)
  if (official && linkedFlagged === 0) {
    return {
      facts,
      assessment: {
        level: 'official',
        score: 0,
        reasons: [{ code: 'official_brand', params: { brand: official.name } }],
      },
    };
  }

  let score = 0;
  const reasons: Reason[] = [];

  if (matchedBrand && !official) {
    score += 35;
    if (LURE_APP_WORDS.test(haystack)) score += 10;
    reasons.push({ code: 'lookalike', params: { brand: matchedBrand } });
  } else if (!official && LURE_APP_WORDS.test(haystack)) {
    score += 20;
    reasons.push({ code: 'lookalike', params: { brand: 'Banking / Government Lure' } });
  }

  if (developerEmail) {
    const emailRes = verifyEmail(developerEmail, brands);
    if (emailRes.facts.isDisposable) {
      score += 50;
      reasons.push({ code: 'blocklisted', params: { lists: 'Disposable Developer Email' } });
    } else if (emailRes.facts.impersonatesBrand) {
      score += 35;
      reasons.push({ code: 'lookalike', params: { brand: emailRes.facts.impersonatesBrand } });
    } else if (emailRes.facts.isFreeWebmail && (matchedBrand || LURE_APP_WORDS.test(haystack))) {
      score += 25;
      reasons.push({ code: 'lookalike', params: { brand: 'Free Webmail Developer Contact' } });
    }
  }

  const hostDomain = privacyDomain || developerDomain;
  if (hostDomain && onSharedPlatform(hostDomain)) {
    score += 20;
    reasons.push({ code: 'shared_platform' });
  }

  if (linkedFlagged > 0) {
    score += official ? 65 : 35;
    reasons.push({ code: 'linked_flagged', params: { n: linkedFlagged } });
  }

  score = Math.min(100, score);
  return {
    facts,
    assessment: {
      level: levelFor(score),
      score,
      reasons: reasons.length ? reasons : [{ code: 'no_signals' }],
    },
  };
}
