import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreDomain } from '../src/domain/assess.ts';
import { detectIndicator, extractPlayStorePackage } from '../src/domain/detect.ts';
import { verifyPackage } from '../src/domain/packageVerify.ts';
import { detectBrand } from '../src/domain/typosquat.ts';
import { DEFAULT_COLLECTORS } from '../src/infrastructure/collectors/index.ts';
import { parsePlayStoreHtml } from '../src/infrastructure/collectors/playstore.ts';
import { isAllowedUrl } from '../src/infrastructure/net-guard.ts';
import { brands, world } from './helpers.ts';

const htmlResp = (body: string, status = 200): Response =>
  new Response(body, { status, headers: { 'content-type': 'text/html; charset=utf-8' } });

function mockInternet(routes: Array<[RegExp, () => Response]>): () => void {
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = String(input instanceof Request ? input.url : input);
    for (const [re, make] of routes) if (re.test(url)) return make();
    throw new Error(`unexpected request to ${url}`);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
  };
}

test('Google shared platforms are not auto-marked official, while google.com remains official', async () => {
  assert.equal(detectBrand('sites.google.com', brands), null);
  assert.equal(detectBrand('play.google.com', brands), null);

  const { s } = await world([
    { domain: 'google.com', ips: ['142.250.1.1'] },
    { domain: 'docs.google.com', ips: ['142.250.1.2'] },
    { domain: 'sites.google.com', blocklists: ['openphish'] },
  ]);

  const g = await s.investigation.investigate('google.com');
  assert.ok(g.found && g.assessment.level === 'official');

  const docs = await s.investigation.investigate('docs.google.com');
  assert.ok(docs.found && docs.assessment.level === 'none');

  const sites = await s.investigation.investigate('sites.google.com');
  assert.ok(sites.found && sites.assessment.level === 'suspicious');
  assert.equal(sites.assessment.score, 45);
  assert.ok(sites.assessment.reasons.some((r) => r.code === 'shared_platform'));

  // Standalone scoreDomain check on play.google.com
  const playScore = scoreDomain({
    node: { id: 'domain:play.google.com', type: 'domain', value: 'play.google.com', firstSeen: '2026-01-01', meta: {} },
    edges: [],
    brands,
    now: Date.now(),
  });
  assert.equal(playScore.level, 'none');
});

test('Play Store URLs and package prefixes are detected as package indicators', () => {
  assert.deepEqual(
    detectIndicator('https://play.google.com/store/apps/details?id=com.Fake.SbiKyc&hl=en'),
    { kind: 'package', value: 'com.fake.sbikyc' }
  );
  assert.deepEqual(
    detectIndicator('market://details?id=com.whatsapp'),
    { kind: 'package', value: 'com.whatsapp' }
  );
  assert.deepEqual(
    detectIndicator('pkg:com.sbi.lotusintouch'),
    { kind: 'package', value: 'com.sbi.lotusintouch' }
  );
  assert.equal(extractPlayStorePackage('https://evil.example/store/apps/details?id=com.a.b'), null);
  assert.equal(isAllowedUrl('https://play.google.com/store/apps/details?id=com.whatsapp'), true);
});

test('parsePlayStoreHtml extracts title, developer, email, privacy domain, and installs', () => {
  const sampleHtml = `
    <html><head>
      <script type="application/ld+json">{"@type":"SoftwareApplication","name":"SBI KYC Update Reward","author":{"name":"Quick Verify Support"}}</script>
    </head><body>
      <span>10K+ downloads</span>
      <a href="mailto:sbi.kyc.help@gmail.com">Support</a>
      <a href="https://sites.google.com/view/sbi-kyc-policy">Privacy Policy</a>
    </body></html>
  `;
  const parsed = parsePlayStoreHtml(sampleHtml, 'com.sbi.kyc.reward');
  assert.equal(parsed.exists, true);
  assert.equal(parsed.title, 'SBI KYC Update Reward');
  assert.equal(parsed.developer, 'Quick Verify Support');
  assert.equal(parsed.email, 'sbi.kyc.help@gmail.com');
  assert.equal(parsed.privacyDomain, 'sites.google.com');
  assert.equal(parsed.installs, '10K+');
});

test('Play Store live lookup stays strictly passive (only queries play.google.com) and flags impersonators', async () => {
  const fakeListing = `
    <html><head>
      <script type="application/ld+json">{"@type":"SoftwareApplication","name":"SBI KYC Update Official","author":{"name":"Fast KYC Desk"}}</script>
    </head><body>
      <a href="mailto:sbikyc.support@gmail.com">Email</a>
      <a href="https://sites.google.com/view/kyc-privacy">Privacy Policy</a>
    </body></html>
  `;
  const officialListing = `
    <html><head>
      <script type="application/ld+json">{"@type":"SoftwareApplication","name":"YONO SBI: Banking & Lifestyle","author":{"name":"State Bank of India"}}</script>
    </head><body>
      <a href="mailto:feedback.yono@sbi.co.in">Email</a>
      <a href="https://sbi.co.in/privacy">Privacy Policy</a>
    </body></html>
  `;

  const restore = mockInternet([
    [/^https:\/\/play\.google\.com\/store\/apps\/details\?id=com\.sbi\.kyc\.reward/, () => htmlResp(fakeListing)],
    [/^https:\/\/play\.google\.com\/store\/apps\/details\?id=com\.sbi\.lotusintouch/, () => htmlResp(officialListing)],
  ]);

  try {
    const { s } = await world([], { cfg: { mode: 'live' }, collectors: DEFAULT_COLLECTORS });

    const scamLookup = await s.live.lookup('https://play.google.com/store/apps/details?id=com.sbi.kyc.reward&hl=en');
    assert.equal(scamLookup.kind, 'package');
    assert.equal(scamLookup.stored, true);
    await s.correlation.run();

    const scamInv = await s.investigation.investigate('https://play.google.com/store/apps/details?id=com.sbi.kyc.reward');
    assert.ok(scamInv.found);
    assert.ok(scamInv.assessment.level === 'high' || scamInv.assessment.level === 'suspicious');
    assert.equal(scamInv.playAppFacts?.impersonatesBrand, 'sbi');
    assert.equal(scamInv.playAppFacts?.developerEmail, 'sbikyc.support@gmail.com');
    assert.equal(scamInv.playAppFacts?.privacyDomain, 'sites.google.com');

    const officialLookup = await s.live.lookup('https://play.google.com/store/apps/details?id=com.sbi.lotusintouch');
    assert.equal(officialLookup.stored, true);
    await s.correlation.run();

    const officialInv = await s.investigation.investigate('pkg:com.sbi.lotusintouch');
    assert.ok(officialInv.found);
    assert.equal(officialInv.assessment.level, 'official');
    assert.equal(officialInv.playAppFacts?.officialBrand, 'sbi');
  } finally {
    restore();
  }
});

test('WhatsApp APK linked to official package name flags tampered/repackaged app', () => {
  const res = verifyPackage(
    { id: 'package:com.sbi.lotusintouch', type: 'package', value: 'com.sbi.lotusintouch', firstSeen: '2026-01-01', meta: { onPlayStore: true } },
    [],
    brands,
    [
      {
        id: 'apk:' + 'ab'.repeat(32),
        type: 'apk',
        value: 'ab'.repeat(32),
        assessment: { level: 'high', score: 75, reasons: [{ code: 'reports', params: { n: 1 } }] },
      },
    ]
  );
  assert.equal(res.facts.officialBrand, 'sbi');
  assert.equal(res.facts.linkedFlagged, 1);
  assert.equal(res.assessment.level, 'high');
  assert.ok(res.assessment.reasons.some((r) => r.code === 'linked_flagged'));
});
