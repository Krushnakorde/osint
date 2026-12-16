import { useI18n } from '../I18n.tsx';
import { capitalize, daysSince } from '../explain.ts';
import type { Facts, PlayAppFacts } from '../types.ts';

interface Props {
  facts: Facts | null;
  playAppFacts?: PlayAppFacts | null;
  onCheck?: (q: string) => void;
}

export default function FactsCard({ facts, playAppFacts, onCheck }: Props) {
  const { t, lang } = useI18n();
  if (playAppFacts) {
    const appRows: Array<{ label: string; value: string; clickable?: boolean }> = [];
    if (playAppFacts.title) appRows.push({ label: 'App', value: playAppFacts.title });
    appRows.push({ label: t('facts.package'), value: playAppFacts.packageName });
    if (playAppFacts.developer) appRows.push({ label: t('facts.developer'), value: playAppFacts.developer });
    if (playAppFacts.installs) appRows.push({ label: t('facts.installs'), value: playAppFacts.installs });
    if (playAppFacts.officialBrand) {
      appRows.push({ label: t('facts.official_pkg'), value: capitalize(playAppFacts.officialBrand) });
    } else if (playAppFacts.impersonatesBrand) {
      appRows.push({ label: t('facts.imitates'), value: capitalize(playAppFacts.impersonatesBrand) });
    }
    if (playAppFacts.developerEmail) {
      appRows.push({ label: t('facts.dev_email'), value: playAppFacts.developerEmail, clickable: true });
    }
    if (playAppFacts.developerDomain) {
      appRows.push({ label: t('facts.dev_domain'), value: playAppFacts.developerDomain, clickable: true });
    }
    if (playAppFacts.privacyDomain && playAppFacts.privacyDomain !== playAppFacts.developerDomain) {
      appRows.push({ label: t('facts.privacy_domain'), value: playAppFacts.privacyDomain, clickable: true });
    }
    if (playAppFacts.linkedApks > 0) {
      appRows.push({ label: t('facts.linked_apks'), value: String(playAppFacts.linkedApks) });
    }
    return (
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <h2 className="mb-2 text-sm font-semibold text-slate-200">{t('facts.play_title')}</h2>
        <dl className="space-y-1.5 text-sm">
          {appRows.map((r) => (
            <div key={r.label} className="grid grid-cols-[9rem_1fr] gap-2">
              <dt className="text-slate-400">{r.label}</dt>
              <dd className="break-all text-slate-100">
                {r.clickable && onCheck ? (
                  <button
                    type="button"
                    onClick={() => onCheck(r.value)}
                    className="text-left text-cyan-300 underline decoration-cyan-700 hover:text-cyan-200"
                  >
                    {r.value}
                  </button>
                ) : (
                  r.value
                )}
              </dd>
            </div>
          ))}
        </dl>
      </section>
    );
  }
  if (!facts) return null;
  const rows: Array<[string, string]> = [];
  if (facts.registered) rows.push([t('facts.registered'), `${new Date(facts.registered).toLocaleDateString(lang === 'mr' ? 'mr-IN' : 'en-IN', { day: 'numeric', month: 'short', year: 'numeric' })} (${t('facts.age', { days: daysSince(facts.registered) })})`]);
  if (facts.registrar) rows.push([t('facts.registrar'), capitalize(facts.registrar)]);
  if (facts.ips.length) rows.push([t('facts.server'), facts.ips.join(', ')]);
  if (facts.nameservers.length) rows.push([t('facts.dns'), facts.nameservers.join(', ')]);
  if (facts.brand) rows.push([t('facts.imitates'), capitalize(facts.brand)]);
  if (facts.blocklists.length) rows.push([t('facts.listed'), facts.blocklists.join(', ')]);
  if (facts.reports.length) rows.push([t('facts.reports'), String(facts.reports.length)]);
  if (facts.certificates) rows.push([t('facts.cert'), String(facts.certificates)]);
  if (rows.length === 0) return null;
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <h2 className="mb-2 text-sm font-semibold text-slate-200">{t('facts.title')}</h2>
      <dl className="space-y-1.5 text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="grid grid-cols-[9rem_1fr] gap-2"><dt className="text-slate-400">{k}</dt><dd className="break-all text-slate-100">{v}</dd></div>
        ))}
      </dl>
    </section>
  );
}
