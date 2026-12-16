import { useState, type DragEvent, type FormEvent } from 'react';
import { useI18n } from '../I18n.tsx';
import { analyzeApkApi } from '../api.ts';
import { LEVEL_STYLE } from '../style.ts';
import type { ApkAnalysis } from '../types.ts';

interface Props {
  onInvestigate: (q: string) => void;
}

const formatBytes = (bytes: number): string => {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
};

export default function ApkView({ onInvestigate }: Props) {
  const { t } = useI18n();
  const [file, setFile] = useState<File | null>(null);
  const [hostedOn, setHostedOn] = useState('');
  const [dragOver, setDragOver] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<ApkAnalysis | null>(null);

  const pickFile = (f: File | undefined | null) => {
    if (!f) return;
    if (f.size > 50 * 1024 * 1024) {
      setErrorMsg('APK file exceeds 50 MB upload limit.');
      return;
    }
    setFile(f);
    setResult(null);
    setErrorMsg(null);
  };

  const handleDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setDragOver(false);
    pickFile(e.dataTransfer.files?.[0]);
  };

  const handleSubmit = async (e?: FormEvent) => {
    if (e) e.preventDefault();
    if (!file) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await analyzeApkApi(file, hostedOn.trim() || undefined);
      setResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'APK inspection failed.');
    } finally {
      setLoading(false);
    }
  };

  const levelTheme = result ? LEVEL_STYLE[result.level] : null;

  return (
    <div className="mx-auto w-full max-w-5xl p-4 sm:p-6">
      {/* Header */}
      <div className="mb-6">
        <h2 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-2xl">
          🤖 {t('apk.title')}
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          {t('apk.subtitle')}
        </p>
      </div>

      {/* Upload Form */}
      <form
        onSubmit={handleSubmit}
        className="mb-8 space-y-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 dark:border-slate-800 dark:bg-slate-900/60"
      >
        <label
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 text-center transition ${
            dragOver
              ? 'border-cyan-500 bg-cyan-50/70 dark:bg-cyan-950/30'
              : 'border-slate-300 bg-slate-50 hover:border-cyan-500 hover:bg-cyan-50/40 dark:border-slate-700 dark:bg-slate-950/70'
          }`}
        >
          <input
            type="file"
            accept=".apk,application/vnd.android.package-archive,application/octet-stream"
            className="hidden"
            onChange={(e) => pickFile(e.target.files?.[0])}
          />
          <span className="text-3xl">{file ? '📦' : '📱'}</span>
          <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">
            {file ? `${file.name} (${formatBytes(file.size)})` : t('apk.pick')}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {t('apk.hint')}
          </p>
        </label>

        <div>
          <label className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-200">
            🌐 {t('apk.source_label')}
          </label>
          <input
            type="text"
            value={hostedOn}
            onChange={(e) => setHostedOn(e.target.value)}
            placeholder={t('apk.source_placeholder')}
            className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2 text-sm text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
        </div>

        {errorMsg && (
          <div className="rounded-lg border border-rose-300 bg-rose-50 p-3 text-xs text-rose-700 dark:border-rose-900/50 dark:bg-rose-950/30 dark:text-rose-300">
            {errorMsg}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            🛡️ Passive static inspection only — code is never executed.
          </span>
          <div className="flex items-center gap-2">
            {(file || result) && (
              <button
                type="button"
                onClick={() => { setFile(null); setHostedOn(''); setResult(null); setErrorMsg(null); }}
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium text-slate-600 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300"
              >
                Clear
              </button>
            )}
            <button
              type="submit"
              disabled={!file || loading}
              className="rounded-lg bg-cyan-600 px-5 py-2 text-xs font-semibold text-white shadow-md transition hover:bg-cyan-500 disabled:opacity-50"
            >
              {loading ? t('apk.busy') : `🔍 ${t('apk.button')}`}
            </button>
          </div>
        </div>
      </form>

      {/* Static Analysis Report */}
      {result && levelTheme && (
        <div className="space-y-6">
          {/* Verdict Banner */}
          <div className={`rounded-xl border-2 bg-white p-5 shadow-sm dark:bg-slate-900/70 ${levelTheme.border}`}>
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1 text-base font-bold ${levelTheme.badge}`}>
                  <span>{levelTheme.icon}</span>
                  <span>{t(`level.${result.level}`)}</span>
                </div>
                <p className="mt-2 font-mono text-sm font-semibold text-slate-900 dark:text-white">
                  {result.packageName || result.filename}
                </p>
              </div>

              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="text-[11px] font-medium uppercase text-slate-500 dark:text-slate-400">
                    Static Risk Score
                  </div>
                  <div className={`text-2xl font-bold ${levelTheme.text}`}>
                    {result.riskScore} <span className="text-xs font-normal text-slate-500">/ 100</span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => onInvestigate(result.sha256)}
                  className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white shadow transition hover:bg-cyan-500"
                >
                  🌐 {t('apk.investigate')}
                </button>
              </div>
            </div>

            <div className="mt-4 border-t border-slate-200 pt-3 dark:border-slate-800">
              <div className="mb-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                Analysis Findings:
              </div>
              <ul className="space-y-1 text-xs text-slate-700 dark:text-slate-300">
                {result.reasons.map((r, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <span className="text-cyan-600 dark:text-cyan-400">•</span>
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Prior Database & Signer Intelligence */}
          {result.relatedScan && (
            <div className="rounded-xl border border-cyan-200 bg-cyan-50/50 p-5 shadow-sm dark:border-cyan-800/60 dark:bg-cyan-950/20">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  🗂️ Prior Database & Developer Certificate Intelligence
                </h3>
                {result.relatedScan.scannedBefore || result.relatedScan.foundInGraph || (result.signerRelatedAssets ?? 0) > 0 ? (
                  <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800 dark:bg-emerald-950/80 dark:text-emerald-300">
                    ✓ Known in Threat Database
                  </span>
                ) : (
                  <span className="rounded-full bg-slate-200 px-3 py-1 text-xs font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                    ℹ️ New APK Sample (Indexed Now)
                  </span>
                )}
              </div>
              <p className="mt-2 text-xs text-slate-700 dark:text-slate-300">
                {result.relatedScan.summaryNote}
                {(result.signerRelatedAssets ?? 0) > 0 && (
                  <> Additionally, <strong>{result.signerRelatedAssets}</strong> asset(s) in the graph share this same developer signing certificate.</>
                )}
              </p>
            </div>
          )}

          {/* Cryptographic Fingerprints & Certificate */}
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/60">
            <h4 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
              🔑 {t('apk.fingerprint')}
            </h4>
            <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <dt className="font-medium text-slate-500">Package Name</dt>
                <dd className="mt-0.5 break-all font-mono font-semibold text-slate-900 dark:text-white">
                  {result.packageName || 'Not resolved'}
                </dd>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <dt className="font-medium text-slate-500">Signature Scheme & Archive</dt>
                <dd className="mt-0.5 font-semibold text-slate-900 dark:text-white">
                  {result.signatureScheme} · {formatBytes(result.sizeBytes)} · {result.dexCount} DEX · {result.entryCount} files
                </dd>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 sm:col-span-2 dark:border-slate-800 dark:bg-slate-950">
                <dt className="font-medium text-slate-500">APK File SHA-256</dt>
                <dd className="mt-0.5 break-all font-mono text-cyan-700 dark:text-cyan-300">{result.sha256}</dd>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 sm:col-span-2 dark:border-slate-800 dark:bg-slate-950">
                <dt className="font-medium text-slate-500">
                  Developer Signing Certificate SHA-256 {result.isDebugSigned && '(Android Debug Key)'}
                </dt>
                <dd className="mt-0.5 break-all font-mono text-slate-800 dark:text-slate-200">
                  {result.signerSha256 || 'No signing certificate found'}
                </dd>
                {result.signerSubject && (
                  <dd className="mt-1 text-[11px] text-slate-500">Subject: {result.signerSubject}</dd>
                )}
              </div>
            </dl>
          </div>

          {/* Dangerous Permissions */}
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/60">
            <h4 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
              🚨 {t('apk.permissions')} ({result.dangerousPermissions.length} flagged / {result.permissions.length} total)
            </h4>
            {result.dangerousPermissions.length === 0 ? (
              <p className="text-xs italic text-slate-500">No high-risk OTP/spyware permissions requested in manifest.</p>
            ) : (
              <div className="space-y-2">
                {result.dangerousPermissions.map((perm) => (
                  <div
                    key={perm.permission}
                    className={`rounded-lg border p-3 text-xs ${
                      perm.severity === 'critical'
                        ? 'border-rose-300 bg-rose-50/70 dark:border-rose-800/60 dark:bg-rose-950/30'
                        : perm.severity === 'high'
                        ? 'border-amber-300 bg-amber-50/70 dark:border-amber-800/60 dark:bg-amber-950/30'
                        : 'border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-slate-900 dark:text-white">{perm.permission}</span>
                      <span className="rounded px-2 py-0.5 text-[10px] font-bold uppercase text-rose-700 dark:text-rose-300">
                        {perm.severity}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-700 dark:text-slate-300">{perm.impact}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Extracted Embedded Domains, Wallets, Phones */}
          {(result.extractedDomains.length > 0 || result.extractedWallets.length > 0 || result.extractedPhones.length > 0) && (
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/60">
              <h4 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
                🔗 Extracted Infrastructure & C2 Pivots
              </h4>
              <div className="flex flex-wrap gap-2">
                {result.extractedDomains.map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => onInvestigate(d)}
                    className="flex items-center gap-2 rounded-lg border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-mono font-semibold text-cyan-800 transition hover:bg-cyan-100 dark:border-cyan-500/30 dark:bg-slate-950 dark:text-cyan-300"
                  >
                    <span>🌐 {d}</span>
                    <span className="rounded bg-cyan-600 px-1.5 py-0.5 text-[10px] font-sans text-white">Check</span>
                  </button>
                ))}
                {result.extractedWallets.map((w) => (
                  <button
                    key={w}
                    type="button"
                    onClick={() => onInvestigate(w)}
                    className="flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-mono font-semibold text-amber-800 transition hover:bg-amber-100 dark:border-amber-500/30 dark:bg-slate-950 dark:text-amber-300"
                  >
                    <span>💰 {w}</span>
                    <span className="rounded bg-amber-600 px-1.5 py-0.5 text-[10px] font-sans text-white">Check</span>
                  </button>
                ))}
                {result.extractedPhones.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => onInvestigate(p)}
                    className="flex items-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-mono font-semibold text-emerald-800 transition hover:bg-emerald-100 dark:border-emerald-500/30 dark:bg-slate-950 dark:text-emerald-300"
                  >
                    <span>📱 {p}</span>
                    <span className="rounded bg-emerald-600 px-1.5 py-0.5 text-[10px] font-sans text-white">Check</span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
