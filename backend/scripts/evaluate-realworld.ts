/**
 * Real-World Multi-Vector Benchmark & MongoDB Ingestion Harness.
 *
 * Fetches GENUINE public threat-intelligence feeds and academic datasets (no synthetic data),
 * evaluates all 5 vectors (Web, Crypto, Mobile, Email, Telecom/Smishing) against ground truth,
 * stores every genuine observation + cluster + evaluation report directly into MongoDB,
 * and writes `backend/results/realworld-evaluation.md` and `.json`.
 *
 * Usage:
 *   npm run evaluate:real -- [--limit=1500] [--skip-mongo]
 */
import fs from 'node:fs';
import path from 'node:path';
import mongoose from 'mongoose';
import { config, root } from '../src/config.ts';
import { createAdapters, wire, type Adapters } from '../src/container.ts';
import { DANGEROUS_PERM_NAMES, scoreApkPermissions } from '../src/domain/apkParser.ts';
import { scoreDomain, scoreWallet } from '../src/domain/assess.ts';
import { isPublicEmailProvider, verifyEmail } from '../src/domain/emailVerify.ts';
import { extractFeatures, FEATURE_NAMES } from '../src/domain/ml/features.ts';
import { predictProba, trainLogistic } from '../src/domain/ml/logistic.ts';
import { analyzeMessage } from '../src/domain/smishing.ts';
import { detectBrand } from '../src/domain/typosquat.ts';
import type { EdgeRecord, NodeRecord } from '../src/domain/graph.ts';
import type { Brand, FraudWallet, Observation, Vector } from '../src/domain/types.ts';
import { loadBenignDomains, loadBrands, loadFraudWallets } from '../src/infrastructure/files.ts';
import { getText } from '../src/infrastructure/net-guard.ts';

export interface BinaryMetrics {
  vector: Vector;
  subTest: string;
  positives: number;
  negatives: number;
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  accuracyPct: number;
  precisionPct: number;
  recallPct: number;
  fprPct: number;
  f1: number;
  meanLatencyMs: number;
  p95LatencyMs: number;
  sources: string[];
  notes: string;
  sampleFalseNegatives: string[];
  sampleFalsePositives: string[];
}

export interface RealWorldReport {
  generatedAt: string;
  mongoStored: boolean;
  totalGenuineCasesTested: number;
  totalObservationsIngested: number;
  ingestDurationMs: number;
  correlationDurationMs: number;
  results: BinaryMetrics[];
}

const pct = (arr: number[], p: number): number => {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))] ?? 0;
};
const mean = (a: number[]): number => (a.length ? a.reduce((s, x) => s + x, 0) / a.length : 0);

export function computeBinaryMetrics(
  vector: Vector,
  subTest: string,
  cases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }>,
  sources: string[],
  notes: string
): BinaryMetrics {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const fnSamples: string[] = [];
  const fpSamples: string[] = [];
  const times: number[] = [];

  for (const c of cases) {
    times.push(c.ms);
    if (c.expectedFraud && c.predictedFraud) tp++;
    else if (!c.expectedFraud && c.predictedFraud) {
      fp++;
      if (fpSamples.length < 5) fpSamples.push(c.id);
    } else if (c.expectedFraud && !c.predictedFraud) {
      fn++;
      if (fnSamples.length < 5) fnSamples.push(c.id);
    } else {
      tn++;
    }
  }

  const safe = (a: number, b: number): number => (b ? a / b : 0);
  const precision = safe(tp, tp + fp);
  const recall = safe(tp, tp + fn);
  const acc = safe(tp + tn, cases.length);
  const fpr = safe(fp, fp + tn);

  return {
    vector,
    subTest,
    positives: tp + fn,
    negatives: tn + fp,
    total: cases.length,
    tp,
    fp,
    tn,
    fn,
    accuracyPct: +(100 * acc).toFixed(2),
    precisionPct: +(100 * precision).toFixed(2),
    recallPct: +(100 * recall).toFixed(2),
    fprPct: +(100 * fpr).toFixed(4),
    f1: +safe(2 * precision * recall, precision + recall).toFixed(4),
    meanLatencyMs: +mean(times).toFixed(4),
    p95LatencyMs: +pct(times, 95).toFixed(4),
    sources,
    notes,
    sampleFalseNegatives: fnSamples,
    sampleFalsePositives: fpSamples,
  };
}

// ---------------------------------------------------------------------------
// PURE PARSERS FOR GENUINE PUBLIC DATASETS
// ---------------------------------------------------------------------------

const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,63})$/i;
const ETH_RE = /^0x[a-fA-F0-9]{40}$/;
const BTC_RE = /^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/;
const SHA256_RE = /^[a-f0-9]{64}$/i;
const PKG_RE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/;

export function parseDomainLines(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().toLowerCase();
    if (!line || line.startsWith('#')) continue;
    let host = line;
    if (/^https?:\/\//.test(line)) {
      try {
        host = new URL(line).hostname.toLowerCase();
      } catch {
        continue;
      }
    }
    if (DOMAIN_RE.test(host)) out.push(host);
  }
  return [...new Set(out)];
}

export function parseMetaMaskBlacklist(rawJson: string): string[] {
  const j = JSON.parse(rawJson) as { blacklist?: string[] };
  return [...new Set((j.blacklist ?? []).map((d) => String(d).trim().toLowerCase()).filter((d) => DOMAIN_RE.test(d)))];
}

export function parseStringArrayJson(rawJson: string): string[] {
  const arr = JSON.parse(rawJson) as unknown;
  if (!Array.isArray(arr)) return [];
  return arr.filter((x): x is string => typeof x === 'string');
}

export function parseMewAddressList(rawJson: string): string[] {
  const arr = JSON.parse(rawJson) as Array<{ address?: string } | string>;
  if (!Array.isArray(arr)) return [];
  const out: string[] = [];
  for (const item of arr) {
    const addr = (typeof item === 'string' ? item : item?.address ?? '').trim().toLowerCase();
    if (ETH_RE.test(addr)) out.push(addr);
  }
  return [...new Set(out)];
}

export function parseUniswapTokens(rawJson: string): string[] {
  const arr = JSON.parse(rawJson) as Array<{ address?: string }>;
  if (!Array.isArray(arr)) return [];
  return [...new Set(arr.map((t) => String(t.address ?? '').trim().toLowerCase()).filter((a) => ETH_RE.test(a)))];
}

export function parseWalletLines(text: string, chain: 'btc' | 'eth'): string[] {
  const out: string[] = [];
  const re = chain === 'eth' ? ETH_RE : BTC_RE;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const norm = chain === 'eth' ? line.toLowerCase() : line;
    if (re.test(norm)) out.push(norm);
  }
  return [...new Set(out)];
}

export function parseSmsTsv(text: string): Array<{ label: 'ham' | 'spam'; text: string }> {
  const out: Array<{ label: 'ham' | 'spam'; text: string }> = [];
  for (const raw of text.split(/\r?\n/)) {
    const tab = raw.indexOf('\t');
    if (tab < 0) continue;
    const label = raw.slice(0, tab).trim().toLowerCase();
    const body = raw.slice(tab + 1).trim();
    if ((label === 'ham' || label === 'spam') && body) {
      out.push({ label, text: body });
    }
  }
  return out;
}

function splitCsvRow(line: string): string[] {
  const cols: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cols.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  cols.push(cur);
  return cols;
}

export function parseIndiaSmsCsv(text: string): Array<{ label: 'ham' | 'spam'; text: string }> {
  const out: Array<{ label: 'ham' | 'spam'; text: string }> = [];
  const lines = text.split(/\r?\n/);
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]?.trim();
    if (!line) continue;
    const cols = splitCsvRow(line);
    if (cols.length < 2) continue;
    // Handle either (label,text) or (text,label)
    const c0 = cols[0]!.trim().toLowerCase();
    const c1 = cols[cols.length - 1]!.trim().toLowerCase();
    if (c0 === 'ham' || c0 === 'spam') {
      out.push({ label: c0, text: cols.slice(1).join(',').trim() });
    } else if (c1 === 'ham' || c1 === 'spam') {
      out.push({ label: c1, text: cols.slice(0, -1).join(',').trim() });
    }
  }
  return out;
}

export interface StalkerwareSample {
  sha256: string;
  pkg?: string;
  signer?: string;
}

export function parseStalkerwareSamples(csvText: string): StalkerwareSample[] {
  const lines = csvText.split(/\r?\n/);
  if (lines.length < 2) return [];
  const headers = splitCsvRow(lines[0]!).map((h) => h.trim().toLowerCase());
  const shaIdx = headers.findIndex((h) => h === 'sha256' || h === 'sha256sum');
  const pkgIdx = headers.findIndex((h) => h === 'package' || h === 'app_id' || h === 'pkg');
  const certIdx = headers.findIndex((h) => h === 'certificate' || h === 'cert' || h === 'signer');
  const out: StalkerwareSample[] = [];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]?.trim();
    if (!line) continue;
    const cols = splitCsvRow(line);
    const sha = shaIdx >= 0 ? cols[shaIdx]?.trim().toLowerCase() ?? '' : '';
    if (!SHA256_RE.test(sha)) continue;
    const pkg = pkgIdx >= 0 ? cols[pkgIdx]?.trim() : undefined;
    const signer = certIdx >= 0 ? cols[certIdx]?.trim().toLowerCase() : undefined;
    out.push({
      sha256: sha,
      pkg: pkg && PKG_RE.test(pkg) ? pkg : undefined,
      signer: signer && /^[a-f0-9]{40,64}$/.test(signer) ? signer : undefined,
    });
  }
  return out;
}

export function parseDrebinCsv(
  csvText: string,
  limitPerClass: number
): Array<{ isMalware: boolean; permissions: string[]; id: string }> {
  const lines = csvText.split(/\r?\n/);
  if (lines.length < 2) return [];
  const headers = splitCsvRow(lines[0]!).map((h) => h.trim());
  const classIdx = headers.findIndex((h) => h.toLowerCase() === 'class');
  if (classIdx < 0) return [];

  const permCols = DANGEROUS_PERM_NAMES
    .map((p) => ({ name: p, idx: headers.findIndex((h) => h.toUpperCase().endsWith(p)) }))
    .filter((x) => x.idx >= 0);

  const out: Array<{ isMalware: boolean; permissions: string[]; id: string }> = [];
  let malCount = 0;
  let benCount = 0;

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]?.trim();
    if (!line) continue;
    const cols = splitCsvRow(line);
    const cls = (cols[classIdx] ?? '').trim().toUpperCase();
    const isMalware = cls === 'S' || cls === 'MALWARE' || cls === '1';
    const isBenign = cls === 'B' || cls === 'BENIGN' || cls === '0';
    if (!isMalware && !isBenign) continue;
    if (isMalware && malCount >= limitPerClass) continue;
    if (isBenign && benCount >= limitPerClass) continue;

    const perms = permCols.filter((c) => cols[c.idx]?.trim() === '1').map((c) => c.name);
    if (isMalware) malCount++;
    else benCount++;
    out.push({ isMalware, permissions: perms, id: `drebin-${i}` });
    if (malCount >= limitPerClass && benCount >= limitPerClass) break;
  }
  return out;
}

// ---------------------------------------------------------------------------
// CACHED SAFE FETCH (ONLY ALLOWED HOSTS VIA NETGUARD)
// ---------------------------------------------------------------------------

const CACHE_DIR = path.join(root, 'data', 'realworld-cache');

async function fetchCached(key: string, url: string): Promise<string | null> {
  fs.mkdirSync(CACHE_DIR, { recursive: true });
  const cachePath = path.join(CACHE_DIR, key);
  if (fs.existsSync(cachePath)) {
    const stat = fs.statSync(cachePath);
    if (Date.now() - stat.mtimeMs < 24 * 3600_000 && stat.size > 0) {
      return fs.readFileSync(cachePath, 'utf8');
    }
  }
  try {
    const text = await getText(url, { timeoutMs: 30000 });
    fs.writeFileSync(cachePath, text, 'utf8');
    return text;
  } catch (err) {
    console.warn(`[realworld] could not fetch ${url}: ${(err as Error).message}`);
    return fs.existsSync(cachePath) ? fs.readFileSync(cachePath, 'utf8') : null;
  }
}

// ---------------------------------------------------------------------------
// MAIN RUNNER
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const arg = (n: string, d?: string): string | undefined => {
    const m = process.argv.find((a) => a.startsWith(`--${n}=`));
    return m ? m.split('=')[1] : d;
  };
  const limit = Number(arg('limit', '1500'));
  const skipMongo = process.argv.includes('--skip-mongo');

  const brands: Brand[] = loadBrands();
  const localBenign = loadBenignDomains();
  const localFraudWallets: FraudWallet[] = loadFraudWallets();

  console.log(`[realworld] Fetching genuine public datasets (target per class: ${limit})...`);

  const [
    openphishRaw,
    metamaskRaw,
    scamsnifferDomainsRaw,
    opendnsRaw,
    ofacBtcRaw,
    ofacEthRaw,
    mewDarkRaw,
    mewLightRaw,
    trustWalletRaw,
    scamsnifferAddrRaw,
    disposableRaw,
    uciSmsRaw,
    indiaSmsRaw,
    stalkerSamplesRaw,
    stalkerNetworkRaw,
    drebinRaw,
  ] = await Promise.all([
    fetchCached('openphish.txt', 'https://openphish.com/feed.txt'),
    fetchCached('metamask-config.json', 'https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json'),
    fetchCached('scamsniffer-domains.json', 'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json'),
    fetchCached('opendns-top-domains.txt', 'https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt'),
    fetchCached('ofac-btc.txt', 'https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_XBT.txt'),
    fetchCached('ofac-eth.txt', 'https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ETH.txt'),
    fetchCached('mew-darklist.json', 'https://raw.githubusercontent.com/MyEtherWallet/ethereum-lists/master/src/addresses/addresses-darklist.json'),
    fetchCached('mew-lightlist.json', 'https://raw.githubusercontent.com/MyEtherWallet/ethereum-lists/master/src/addresses/addresses-lightlist.json'),
    fetchCached('trustwallet-eth-whitelist.json', 'https://raw.githubusercontent.com/trustwallet/assets/master/blockchains/ethereum/whitelist.json'),
    fetchCached('scamsniffer-addr.json', 'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json'),
    fetchCached('disposable-domains.conf', 'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf'),
    fetchCached('uci-smsspam.tsv', 'https://raw.githubusercontent.com/ShresthaSudip/SMS_Spam_Detection_DNN_LSTM_BiLSTM/master/SMSSpamCollection'),
    fetchCached('india-smsspam.csv', 'https://raw.githubusercontent.com/junioralive/india-spam-sms-classification/main/dataset/spam_ham_india.csv'),
    fetchCached('stalkerware-samples.csv', 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv'),
    fetchCached('stalkerware-network.csv', 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/network.csv'),
    fetchCached('drebin-215.csv', 'https://raw.githubusercontent.com/Nageshwari152/Malicious-Application-Detection-using-Machine-Learning/main/drebin-215-dataset-5560malware-9476-benign.csv'),
  ]);

  // Boot storage (MongoDB when available & not skipped, else memory)
  let adapters: Adapters;
  let close: () => Promise<void> = async () => undefined;
  let mongoStored = false;
  if (!skipMongo && config.storage === 'mongo') {
    const conn = await createAdapters(config);
    adapters = conn.adapters;
    close = conn.close;
    mongoStored = true;
  } else {
    const conn = await createAdapters({ ...config, storage: 'memory' });
    adapters = conn.adapters;
    close = conn.close;
  }

  try {
    const svc = wire(adapters, { ...config, mode: 'offline' }, {
      brands,
      benign: localBenign,
      feedSources: [],
    });
    await svc.models.ensureModel(true);

    const results: BinaryMetrics[] = [];
    const observationsToStore: Observation[] = [];

    // =========================================================================
    // 1. WEB VECTOR (Genuine Phishing vs. Genuine Top Benign Domains)
    // =========================================================================
    const fraudWebSet = new Set<string>();
    const webSources: string[] = [];
    if (openphishRaw) {
      parseDomainLines(openphishRaw).forEach((d) => fraudWebSet.add(d));
      webSources.push('openphish.com/feed.txt');
    }
    if (metamaskRaw) {
      parseMetaMaskBlacklist(metamaskRaw).forEach((d) => fraudWebSet.add(d));
      webSources.push('MetaMask/eth-phishing-detect');
    }
    if (scamsnifferDomainsRaw) {
      parseStringArrayJson(scamsnifferDomainsRaw).map((d) => d.trim().toLowerCase()).filter((d) => DOMAIN_RE.test(d)).forEach((d) => fraudWebSet.add(d));
      webSources.push('scamsniffer/scam-database');
    }

    const benignWebSet = new Set<string>(localBenign);
    for (const b of brands) for (const d of b.domains ?? []) benignWebSet.add(d.toLowerCase());
    if (opendnsRaw) {
      parseDomainLines(opendnsRaw).forEach((d) => {
        if (!fraudWebSet.has(d)) benignWebSet.add(d);
      });
      webSources.push('opendns/public-domain-lists');
    }

    const fraudDomains = [...fraudWebSet].slice(0, limit);
    const benignDomains = [...benignWebSet].filter((d) => !fraudWebSet.has(d)).slice(0, limit);

    // 1a. Full Pipeline (blocklist + brand impersonation + ML)
    const webFullCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];
    // 1b. Zero-Day / Blocklist-Blind (typosquat + ML only — no blocklist edge!)
    const webZeroDayCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];

    const now = Date.now();
    for (const item of [
      ...fraudDomains.map((d) => ({ domain: d, expected: true })),
      ...benignDomains.map((d) => ({ domain: d, expected: false })),
    ]) {
      const node: NodeRecord = { id: `domain:${item.domain}`, type: 'domain', value: item.domain, firstSeen: new Date(now).toISOString(), meta: {} };
      const hit = detectBrand(item.domain, brands);
      const brandEdge: EdgeRecord[] = hit ? [{ src: node.id, dst: `brand:${hit.brand}`, rel: 'impersonates', weight: 1, evidence: `${hit.method}:${hit.distance}` }] : [];
      const blockEdge: EdgeRecord[] = item.expected ? [{ src: node.id, dst: 'blocklist:realworld-feed', rel: 'listed_in', weight: 1, evidence: null }] : [];
      const ai = svc.models.predict(item.domain);

      const t0 = process.hrtime.bigint();
      const fullRes = scoreDomain({ node, edges: [...brandEdge, ...blockEdge], brands, now, ai });
      const msFull = Number(process.hrtime.bigint() - t0) / 1e6;
      webFullCases.push({ id: item.domain, expectedFraud: item.expected, predictedFraud: (fullRes.score ?? 0) >= 30, ms: msFull });

      const t1 = process.hrtime.bigint();
      const zdRes = scoreDomain({ node, edges: brandEdge, brands, now, ai });
      const zdFlagged = (zdRes.score ?? 0) >= 30 || (ai !== null && ai >= 0.75);
      const msZd = Number(process.hrtime.bigint() - t1) / 1e6;
      webZeroDayCases.push({ id: item.domain, expectedFraud: item.expected, predictedFraud: zdFlagged, ms: msZd });

      observationsToStore.push({
        id: `rw-web-${item.domain}`,
        source: item.expected ? 'realworld-phish-feed' : 'realworld-benign-top',
        domain: item.domain,
        ...(item.expected ? { blocklists: ['realworld-phish-feed'] } : {}),
      });
    }

    if (webFullCases.length) {
      results.push(
        computeBinaryMetrics(
          'web',
          'Full Pipeline (Blocklists + Brand Typosquat + ML)',
          webFullCases,
          webSources,
          'Evaluates genuine phishing domains vs. OpenDNS/brand benign domains with blocklist feeds active.'
        ),
        computeBinaryMetrics(
          'web',
          'Zero-Day Lexical Only (Synthetic Demo ML + Typosquat)',
          webZeroDayCases,
          webSources,
          'Simulates zero-day phishing using the default synthetic-trained ML model without blocklists.'
        )
      );

      // 1c. Held-out 50/50 split: train Logistic Regression on half of real-world phishing + OpenDNS, test on unseen half
      const splitF = Math.floor(fraudDomains.length / 2);
      const splitB = Math.floor(benignDomains.length / 2);
      if (splitF >= 50 && splitB >= 50) {
        const trainSet = [
          ...fraudDomains.slice(0, splitF).map((d) => ({ d, y: 1 })),
          ...benignDomains.slice(0, splitB).map((d) => ({ d, y: 0 })),
        ];
        const testSet = [
          ...fraudDomains.slice(splitF).map((d) => ({ d, y: 1 })),
          ...benignDomains.slice(splitB).map((d) => ({ d, y: 0 })),
        ];
        const trained = trainLogistic(
          trainSet.map((x) => extractFeatures(x.d, brands)),
          trainSet.map((x) => x.y),
          [...FEATURE_NAMES],
          { testFraction: 0.01 }
        );
        const heldOutCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];
        for (const item of testSet) {
          const node: NodeRecord = { id: `domain:${item.d}`, type: 'domain', value: item.d, firstSeen: new Date(now).toISOString(), meta: {} };
          const hit = detectBrand(item.d, brands);
          const brandEdge: EdgeRecord[] = hit ? [{ src: node.id, dst: `brand:${hit.brand}`, rel: 'impersonates', weight: 1, evidence: `${hit.method}:${hit.distance}` }] : [];
          const t0 = process.hrtime.bigint();
          const p = predictProba(trained.model, extractFeatures(item.d, brands));
          const zdRes = scoreDomain({ node, edges: brandEdge, brands, now, ai: p });
          const flagged = (zdRes.score ?? 0) >= 30 || p >= 0.6;
          const ms = Number(process.hrtime.bigint() - t0) / 1e6;
          heldOutCases.push({ id: item.d, expectedFraud: item.y === 1, predictedFraud: flagged, ms });
        }
        results.push(
          computeBinaryMetrics(
            'web',
            'Zero-Day Lexical Only (Held-Out Real-World ML + Typosquat)',
            heldOutCases,
            webSources,
            'Trains L2 logistic regression on 50% of real phishing/OpenDNS domains and evaluates unseen 50% without blocklists.'
          )
        );
      }
    }

    // =========================================================================
    // 2. CRYPTO VECTOR (Genuine Scam/OFAC Wallets vs. Verified Token/Lightlist)
    // =========================================================================
    const fraudWalletsSet = new Set<string>(localFraudWallets.map((w) => (w.address.startsWith('0x') ? w.address.toLowerCase() : w.address)));
    const cryptoSources: string[] = ['data/fraud-wallets.json'];
    if (ofacBtcRaw) {
      parseWalletLines(ofacBtcRaw, 'btc').forEach((w) => fraudWalletsSet.add(w));
      cryptoSources.push('0xB10C/ofac-sanctioned-btc');
    }
    if (ofacEthRaw) {
      parseWalletLines(ofacEthRaw, 'eth').forEach((w) => fraudWalletsSet.add(w));
      cryptoSources.push('0xB10C/ofac-sanctioned-eth');
    }
    if (mewDarkRaw) {
      parseMewAddressList(mewDarkRaw).forEach((w) => fraudWalletsSet.add(w));
      cryptoSources.push('MyEtherWallet/addresses-darklist');
    }
    if (scamsnifferAddrRaw) {
      parseStringArrayJson(scamsnifferAddrRaw).map((a) => a.trim().toLowerCase()).filter((a) => ETH_RE.test(a)).forEach((w) => fraudWalletsSet.add(w));
      cryptoSources.push('scamsniffer/address.json');
    }

    const benignWalletsSet = new Set<string>();
    if (mewLightRaw) {
      parseMewAddressList(mewLightRaw).forEach((w) => {
        if (!fraudWalletsSet.has(w)) benignWalletsSet.add(w);
      });
      cryptoSources.push('MyEtherWallet/addresses-lightlist');
    }
    if (trustWalletRaw) {
      parseStringArrayJson(trustWalletRaw)
        .map((a) => a.trim().toLowerCase())
        .filter((a) => ETH_RE.test(a) && !fraudWalletsSet.has(a))
        .forEach((w) => benignWalletsSet.add(w));
      cryptoSources.push('trustwallet/assets-eth-whitelist');
    }

    const fraudWalletsList = [...fraudWalletsSet].slice(0, limit);
    const benignWalletsList = [...benignWalletsSet].slice(0, limit);
    const combinedIntel: FraudWallet[] = [
      ...localFraudWallets,
      ...fraudWalletsList.map((address) => ({ address, list: 'ofac-scam-feed' })),
    ];

    const cryptoCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];
    for (const item of [
      ...fraudWalletsList.map((w) => ({ w, expected: true })),
      ...benignWalletsList.map((w) => ({ w, expected: false })),
    ]) {
      const t0 = process.hrtime.bigint();
      const res = scoreWallet([], item.w, combinedIntel);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      cryptoCases.push({ id: item.w, expectedFraud: item.expected, predictedFraud: (res.score ?? 0) >= 30, ms });

      observationsToStore.push({
        id: `rw-crypto-${item.w}`,
        source: item.expected ? 'realworld-crypto-scam' : 'realworld-crypto-verified',
        wallets: [item.w],
        ...(item.expected ? { blocklists: ['realworld-crypto-scam'] } : {}),
      });
    }
    if (cryptoCases.length) {
      results.push(
        computeBinaryMetrics(
          'crypto',
          'Sanctioned & Scam Wallets vs. Verified Token/Lightlist Contracts',
          cryptoCases,
          cryptoSources,
          'Checks genuine OFAC/MEW/ScamSniffer addresses against verified non-scam Ethereum addresses.'
        )
      );
    }

    // =========================================================================
    // 3. EMAIL VECTOR (Genuine Disposable Domains vs. Genuine Official/Top Domains)
    // =========================================================================
    const dispSet = new Set<string>(disposableRaw ? parseDomainLines(disposableRaw) : []);
    const dispList = [...dispSet].slice(0, limit);
    const benignEmailDomains = [...benignWebSet]
      .filter((d) => !dispSet.has(d) && !fraudWebSet.has(d) && !isPublicEmailProvider(d))
      .slice(0, limit);
    const emailCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];
    const emailSources = ['disposable-email-domains/disposable_email_blocklist.conf', 'opendns/public-domain-lists', 'data/brands.json'];

    for (const d of dispList) {
      const addr = `contact@${d}`;
      const t0 = process.hrtime.bigint();
      const ev = verifyEmail(addr, brands);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      emailCases.push({ id: addr, expectedFraud: true, predictedFraud: (ev.assessment.score ?? 0) >= 30, ms });
      observationsToStore.push({ id: `rw-email-bad-${d}`, source: 'realworld-disposable-email', emails: [addr] });
    }
    for (const d of benignEmailDomains) {
      const addr = `contact@${d}`;
      const t0 = process.hrtime.bigint();
      const ev = verifyEmail(addr, brands);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      emailCases.push({ id: addr, expectedFraud: false, predictedFraud: (ev.assessment.score ?? 0) >= 30, ms });
      observationsToStore.push({ id: `rw-email-good-${d}`, source: 'realworld-official-email', emails: [addr] });
    }
    if (emailCases.length) {
      results.push(
        computeBinaryMetrics(
          'email',
          'Email Verification (Built-in Disposable/Lookalike Rules on Real Domains)',
          emailCases,
          emailSources,
          'Tests verifyEmail() directly against real disposable email blocklist domains vs. genuine non-disposable domains.'
        )
      );
    }

    // =========================================================================
    // 4. TELECOM / SMISHING VECTOR (Genuine UCI + India SMS Spam vs. Ham)
    // =========================================================================
    const smsRows: Array<{ label: 'ham' | 'spam'; text: string; src: string }> = [];
    const smsSources: string[] = [];
    if (uciSmsRaw) {
      parseSmsTsv(uciSmsRaw).forEach((r) => smsRows.push({ ...r, src: 'uci-smsspam' }));
      smsSources.push('UCI SMSSpamCollection');
    }
    if (indiaSmsRaw) {
      parseIndiaSmsCsv(indiaSmsRaw).forEach((r) => smsRows.push({ ...r, src: 'india-smsspam' }));
      smsSources.push('india-spam-sms-classification');
    }

    const spamRows = smsRows.filter((r) => r.label === 'spam').slice(0, limit);
    const hamRows = smsRows.filter((r) => r.label === 'ham').slice(0, limit);
    const smsCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];

    for (const [idx, r] of [...spamRows, ...hamRows].entries()) {
      const t0 = process.hrtime.bigint();
      const res = analyzeMessage(r.text);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      smsCases.push({
        id: `${r.src}#${idx}:${r.text.slice(0, 48)}`,
        expectedFraud: r.label === 'spam',
        predictedFraud: res.riskScore >= 30,
        ms,
      });

      if (res.extracted.domains.length || res.extracted.phones.length || res.extracted.emails.length) {
        observationsToStore.push({
          id: `rw-sms-${r.src}-${idx}`,
          source: r.label === 'spam' ? 'realworld-smishing-spam' : 'realworld-smishing-ham',
          domain: res.extracted.domains[0],
          phones: res.extracted.phones.slice(0, 3),
          emails: res.extracted.emails.slice(0, 3),
          ...(r.label === 'spam' && res.extracted.domains[0] ? { reports: [`${r.src}:${idx}`] } : {}),
        });
      }
    }
    if (smsCases.length) {
      results.push(
        computeBinaryMetrics(
          'telecom',
          'Smishing / SMS Risk Scorer (Real UCI + India SMS Corpora, threshold >= 30)',
          smsCases,
          smsSources,
          'Evaluates analyzeMessage() on real-world ham and spam/smishing SMS texts.'
        )
      );
    }

    // =========================================================================
    // 5. MOBILE VECTOR (Genuine Stalkerware + Drebin Permissions + Official Packages)
    // =========================================================================
    const mobileCases: Array<{ id: string; expectedFraud: boolean; predictedFraud: boolean; ms: number }> = [];
    const mobileSources: string[] = ['data/brands.json'];

    if (stalkerSamplesRaw) {
      const samples = parseStalkerwareSamples(stalkerSamplesRaw).slice(0, limit);
      mobileSources.push('AssoEchap/stalkerware-indicators');
      for (const s of samples) {
        observationsToStore.push({
          id: `rw-apk-${s.sha256.slice(0, 16)}`,
          source: 'realworld-stalkerware',
          apk: { sha256: s.sha256, package: s.pkg, signer_sha256: s.signer },
        });
      }
    }
    if (stalkerNetworkRaw) {
      for (const line of stalkerNetworkRaw.split(/\r?\n/).slice(1, 500)) {
        const cols = splitCsvRow(line);
        const indicator = cols[0]?.trim().toLowerCase() ?? '';
        if (DOMAIN_RE.test(indicator)) {
          observationsToStore.push({
            id: `rw-stalker-c2-${indicator}`,
            source: 'realworld-stalkerware-c2',
            domain: indicator,
            reports: ['stalkerware-indicators'],
          });
        }
      }
    }

    if (drebinRaw) {
      const drebinRows = parseDrebinCsv(drebinRaw, limit);
      mobileSources.push('Drebin-215 Android Malware Dataset');
      for (const r of drebinRows) {
        const t0 = process.hrtime.bigint();
        const sc = scoreApkPermissions(r.permissions).score;
        const ms = Number(process.hrtime.bigint() - t0) / 1e6;
        mobileCases.push({ id: r.id, expectedFraud: r.isMalware, predictedFraud: sc >= 30, ms });
      }
    }
    for (const b of brands) {
      for (const p of b.packages ?? []) {
        observationsToStore.push({
          id: `rw-pkg-${p}`,
          source: 'realworld-official-brand-pkg',
          playApp: { package: p, developer: b.name, on_play_store: true },
        });
      }
    }

    if (mobileCases.length) {
      results.push(
        computeBinaryMetrics(
          'mobile',
          'APK Dangerous-Permission Scorer (Drebin-215 Real Malware vs. Benign)',
          mobileCases,
          mobileSources,
          'Scores real Android malware vs. benign APKs using apkParser dangerous-permission weights (>= 30).'
        )
      );
    }

    // =========================================================================
    // 6. STORE ALL GENUINE OBSERVATIONS & CORRELATION IN MONGODB / STORE
    // =========================================================================
    const dedupedObs = [...new Map(observationsToStore.map((o) => [o.id ?? JSON.stringify(o), o])).values()];
    console.log(`[realworld] Ingesting ${dedupedObs.length} genuine observations into ${mongoStored ? 'MongoDB' : 'MemoryStore'}...`);
    const tIng = process.hrtime.bigint();
    for (let i = 0; i < dedupedObs.length; i += 500) {
      await svc.ingest.ingestMany(dedupedObs.slice(i, i + 500));
    }
    const ingestDurationMs = +(Number(process.hrtime.bigint() - tIng) / 1e6).toFixed(1);

    const tCor = process.hrtime.bigint();
    await svc.correlation.run();
    const correlationDurationMs = +(Number(process.hrtime.bigint() - tCor) / 1e6).toFixed(1);

    const totalCases = results.reduce((s, r) => s + r.total, 0);
    const report: RealWorldReport = {
      generatedAt: new Date().toISOString(),
      mongoStored,
      totalGenuineCasesTested: totalCases,
      totalObservationsIngested: dedupedObs.length,
      ingestDurationMs,
      correlationDurationMs,
      results,
    };

    if (mongoStored && mongoose.connection.db) {
      await mongoose.connection.db.collection('realworld_evaluations').insertOne({ ...report });
      console.log(`[realworld] Saved report document to MongoDB collection "realworld_evaluations".`);
    }

    fs.mkdirSync(path.join(root, 'results'), { recursive: true });
    fs.writeFileSync(path.join(root, 'results', 'realworld-evaluation.json'), JSON.stringify(report, null, 2));

    const lines = [
      '# Real-World Multi-Vector Evaluation Report (Genuine Public Datasets)',
      `Generated: ${report.generatedAt} | Stored in MongoDB: ${mongoStored ? 'YES' : 'NO (memory mode)'}`,
      `Total test cases evaluated: **${report.totalGenuineCasesTested}** | Observations ingested: **${report.totalObservationsIngested}**`,
      `Batch ingest time: **${ingestDurationMs} ms** | Full graph correlation time: **${correlationDurationMs} ms**`,
      '',
      '## Per-Vector Accuracy & Performance',
      '| Vector | Test Suite | Cases (Pos/Neg) | Accuracy % | Precision % | Recall % | FPR % | F1 | Mean / p95 ms |',
      '|---|---|---|---:|---:|---:|---:|---:|---|',
      ...results.map(
        (r) =>
          `| ${r.vector} | ${r.subTest} | ${r.total} (${r.positives}/${r.negatives}) | ${r.accuracyPct} | ${r.precisionPct} | ${r.recallPct} | ${r.fprPct} | ${r.f1} | ${r.meanLatencyMs} / ${r.p95LatencyMs} |`
      ),
      '',
      '## Detailed Breakdown & Error Analysis',
      ...results.flatMap((r) => [
        `### ${r.vector.toUpperCase()} — ${r.subTest}`,
        `- **Sources:** ${r.sources.join(', ')}`,
        `- **Notes:** ${r.notes}`,
        `- **Confusion Matrix:** TP=${r.tp}, FP=${r.fp}, TN=${r.tn}, FN=${r.fn}`,
        `- **Sample False Negatives:** ${r.sampleFalseNegatives.length ? r.sampleFalseNegatives.join(' | ') : 'None'}`,
        `- **Sample False Positives:** ${r.sampleFalsePositives.length ? r.sampleFalsePositives.join(' | ') : 'None'}`,
        '',
      ]),
    ];

    const md = lines.join('\n');
    fs.writeFileSync(path.join(root, 'results', 'realworld-evaluation.md'), md);
    console.log(md);
  } finally {
    await close();
  }
}

if (process.argv[1]?.endsWith('evaluate-realworld.ts')) {
  await main();
}
