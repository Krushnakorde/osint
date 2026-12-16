import type { Config } from '../config.ts';
import { parseApkBuffer } from '../domain/apkParser.ts';
import { detectIndicator } from '../domain/detect.ts';
import { analyzeMessage } from '../domain/smishing.ts';
import type { ApkAnalysis, Brand, Investigation, InvestigationResult, LiveSummary, MessageCode, NodeRow, NotFound, PublicUser, RelatedScanInfo } from '../domain/types.ts';
import type { SearchEvent } from './ports.ts';
import type { CorrelationService } from './CorrelationService.ts';
import type { IngestService } from './IngestService.ts';
import type { InvestigationService } from './InvestigationService.ts';
import type { LiveLookupService } from './LiveLookupService.ts';
import type { SearchHistoryService } from './SearchHistoryService.ts';

export interface SearchOptions { refresh?: boolean; live?: boolean }
export type SearchOutcome = { status: 200; body: Investigation } | { status: 404; body: NotFound };

/** Orchestrates one user search: live lookup (if needed) -> correlate -> investigate -> remember in the user's history. */
export class SearchService {
  private readonly investigation: InvestigationService;
  private readonly live: LiveLookupService;
  private readonly correlation: CorrelationService;
  private readonly history: SearchHistoryService;
  private readonly cfg: Pick<Config, 'mode'>;
  private readonly ingest?: IngestService;
  private readonly brands: Brand[];
  constructor(
    investigation: InvestigationService,
    live: LiveLookupService,
    correlation: CorrelationService,
    history: SearchHistoryService,
    cfg: Pick<Config, 'mode'>,
    ingest?: IngestService,
    brands: Brand[] = []
  ) {
    this.investigation = investigation; this.live = live; this.correlation = correlation; this.history = history; this.cfg = cfg;
    this.ingest = ingest; this.brands = brands;
  }

  async search(user: PublicUser, query: string, opts: SearchOptions = {}): Promise<SearchOutcome> {
    const t0 = process.hrtime.bigint();
    const det = detectIndicator(query);

    if (det.kind === 'message') {
      const smishing = analyzeMessage(query);
      const playUrl = query.match(/https?:\/\/play\.google\.com\/store\/apps\/details\?[^\s]+/i)?.[0];
      const primary = playUrl || smishing.extracted.domains[0] || smishing.extracted.phones[0] || smishing.extracted.emails[0];
      let live: LiveSummary | undefined;
      let out: InvestigationResult = { found: false, suggestions: [] };
      if (primary) {
        const useLive = this.cfg.mode === 'live' && opts.live !== false;
        if (useLive) {
          const r = await this.live.lookup(primary);
          live = { kind: r.kind, stored: r.stored, sources: r.sources };
          if (r.stored) await this.correlation.run();
        }
        out = await this.investigation.investigate(primary);
      }
      const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
      const level = smishing.riskScore >= 60 ? 'high' : smishing.riskScore >= 30 ? 'suspicious' : 'none';
      const base = { userId: user.id, query, value: primary || 'message', kind: 'message', live: !!live, stored: !!live?.stored, latencyMs };
      if (out.found) {
        await this.safeRecord({ ...base, found: true, level });
        return { status: 200, body: { ...out, smishing, latencyMs } };
      }
      await this.safeRecord({ ...base, found: false, level });
      const queryNode: NodeRow = { id: `message:${Date.now()}`, type: 'domain', value: primary || 'smishing-message' };
      return {
        status: 200,
        body: {
          found: true,
          query: queryNode,
          clusters: [],
          graph: { nodes: [{ id: queryNode.id, type: queryNode.type, value: queryNode.value, cluster: null, isQuery: true, meta: {} }], links: [] },
          evidence: [],
          flags: [],
          truncated: false,
          latencyMs,
          assessment: {
            level,
            score: smishing.riskScore,
            reasons: smishing.reasons.map((r) => ({ code: 'lookalike' as const, params: { brand: r } })),
          },
          assets: [],
          facts: null,
          smishing,
        },
      };
    }

    const existing = await this.investigation.findNode(query);
    const useLive = this.cfg.mode === 'live' && opts.live !== false && det.kind !== 'unknown';
    let live: LiveSummary | undefined;
    if (useLive && (!existing || opts.refresh || (await this.live.needsEnrichment(existing.id)))) {
      const r = await this.live.lookup(query);
      live = { kind: r.kind, stored: r.stored, sources: r.sources };
      if (r.stored) await this.correlation.run();
    }
    const out: InvestigationResult = await this.investigation.investigate(query);
    const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
    const base = { userId: user.id, query, value: det.kind === 'unknown' ? query.trim().toLowerCase() : det.value, kind: det.kind, live: !!live, stored: !!live?.stored, latencyMs };
    if (out.found) {
      await this.safeRecord({ ...base, found: true, level: out.assessment.level });
      return { status: 200, body: { ...out, latencyMs, ...(live ? { live } : {}) } };
    }
    const messageCode: MessageCode = det.kind === 'unknown' ? 'unrecognised' : this.cfg.mode !== 'live' ? 'offline'
      : live && live.sources.length > 0 && live.sources.every((s) => !s.ok) ? 'unreachable' : 'nodata';
    await this.safeRecord({ ...base, found: false, level: null });
    return { status: 404, body: { ...out, live, messageCode } };
  }

  /** History must never break a search. */
  private async safeRecord(e: Parameters<SearchHistoryService['record']>[0]): Promise<void> {
    try { await this.history.record(e); } catch (err) { console.warn(`[history] could not record: ${(err as Error).message}`); }
  }

  /**
   * Checks whether an indicator (phone number, domain, etc.) has been previously scanned or recorded
   * in the search history or knowledge graph database.
   */
  async checkRelatedScan(query: string, userId?: string): Promise<RelatedScanInfo | null> {
    const raw = String(query || '').trim();
    if (!raw) return null;
    const det = detectIndicator(raw);
    const target = det.kind === 'unknown' ? raw : det.value;

    // 1. Check if node exists in graph or has an investigation record
    const existing = await this.investigation.findNode(target);
    let inv: Investigation | null = null;
    if (existing) {
      const res = await this.investigation.investigate(target);
      if (res.found) inv = res;
    }

    // 2. Check search audit history if userId is available
    let pastSearches: SearchEvent[] = [];
    if (userId) {
      try {
        const history = await this.history.list(userId, 100);
        pastSearches = history.filter(
          (h) => h.value.toLowerCase().includes(target.toLowerCase()) || h.query.toLowerCase().includes(raw.toLowerCase())
        );
      } catch {
        // history check non-blocking
      }
    }

    const foundInGraph = !!inv;
    const scannedBefore = pastSearches.length > 0 || foundInGraph;
    const scanCount = pastSearches.length > 0 ? pastSearches.length : (foundInGraph ? 1 : 0);
    const lastScanned = pastSearches.length > 0 ? pastSearches[0].createdAt : undefined;

    const linkedDomains = inv
      ? inv.graph.nodes.filter((n) => n.type === 'domain').map((n) => n.value)
      : [];
    const threatFlags = inv ? inv.flags.map((f) => `${f.type}: ${f.value}`) : [];
    const linkedAssetsCount = inv ? inv.assets.length : 0;
    const riskLevel = inv ? inv.assessment.level : null;

    let summaryNote = '';
    if (foundInGraph) {
      summaryNote = `Found existing intelligence in knowledge graph! Connected to ${linkedAssetsCount} asset(s) with ${threatFlags.length} threat flag(s).`;
    } else if (scannedBefore) {
      summaryNote = `This number was previously queried in search history (${scanCount} time(s)), but no scam infrastructure was linked.`;
    } else {
      summaryNote = `No previous scan found for this number in your intelligence database. You can run a fresh full investigation.`;
    }

    return {
      scannedBefore,
      scanCount,
      lastScanned,
      foundInGraph,
      riskLevel,
      linkedAssetsCount,
      linkedDomains: linkedDomains.slice(0, 10),
      threatFlags: threatFlags.slice(0, 10),
      summaryNote,
    };
  }

  /**
   * Statically inspects an uploaded `.apk` binary buffer, checks for prior scan / signer history,
   * ingests its extracted indicators into the OSINT graph, and correlates connected threats.
   */
  async analyzeApk(user: PublicUser, buf: Buffer, filename: string, hostedOn?: string): Promise<ApkAnalysis> {
    const t0 = process.hrtime.bigint();
    const analysis = parseApkBuffer(buf, filename, this.brands);

    // Check prior history and graph state BEFORE ingesting this upload
    const relatedScan = await this.checkRelatedScan(analysis.sha256, user.id);

    let signerRelatedAssets = 0;
    if (analysis.signerSha256) {
      const signerInv = await this.investigation.investigate(analysis.signerSha256);
      if (signerInv.found) {
        signerRelatedAssets = signerInv.assets.length;
      }
    }

    // Merge optional user-provided source domain if valid
    const hosted = [...analysis.extractedDomains];
    if (hostedOn?.trim()) {
      const det = detectIndicator(hostedOn.trim());
      if (det.kind === 'domain' && !hosted.includes(det.value)) hosted.unshift(det.value);
    }

    // Store APK indicators into graph so investigator can pivot on package/signer/C2 immediately
    if (this.ingest) {
      await this.ingest.ingest({
        source: 'apk-upload',
        apk: {
          sha256: analysis.sha256,
          package: analysis.packageName,
          signer_sha256: analysis.signerSha256,
          hosted_on: hosted.slice(0, 10),
          wallets: analysis.extractedWallets,
          risk_score: analysis.riskScore,
          is_debug: analysis.isDebugSigned,
        },
        phones: analysis.extractedPhones,
      });
      await this.correlation.run();
    }

    const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
    const histLevel = analysis.level === 'high' || analysis.level === 'suspicious' ? analysis.level : 'none';
    await this.safeRecord({
      userId: user.id,
      query: filename,
      value: analysis.sha256,
      kind: 'sha256',
      live: false,
      stored: !!this.ingest,
      found: true,
      level: histLevel,
      latencyMs,
    });

    return {
      ...analysis,
      extractedDomains: hosted,
      relatedScan,
      signerRelatedAssets,
    };
  }
}
