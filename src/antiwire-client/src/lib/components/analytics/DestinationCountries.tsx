import { memo, useMemo, useState, type CSSProperties } from 'react';
import Button from '#lib/components/ui/Button.tsx';
import { m } from '#lib/i18n/messages.ts';
import { getLocale } from '#lib/paraglide/runtime.js';
import type { AnalyticsCountryShare } from '#lib/utils/analytics-aggregates.ts';
import styles from './DestinationCountries.module.css';

interface Props {
  countryCounts: Record<string, number>;
  unknownCount: number;
  totalCount: number;
  unknownPct: number;
  /** Every known country across retained connection history, ranked by count. */
  countries?: AnalyticsCountryShare[];
}

const NO_COUNTRIES: AnalyticsCountryShare[] = [];
/** Countries listed by name; the rest share one row until the user asks for all of them. */
const LISTED_COUNTRIES = 6;

export const DestinationCountries = memo(function DestinationCountries({
  countryCounts,
  unknownCount,
  totalCount,
  unknownPct,
  countries = NO_COUNTRIES,
}: Props) {
  const locale = getLocale();
  const [showAll, setShowAll] = useState(false);
  const regionNames = useMemo(
    () =>
      typeof Intl.DisplayNames === 'function'
        ? new Intl.DisplayNames([locale], { type: 'region' })
        : null,
    [locale],
  );
  const shareFormatter = useMemo(
    () => new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 1 }),
    [locale],
  );

  /** Bars scale against the busiest country so small spreads stay readable. */
  const topShare = countries.reduce((max, country) => Math.max(max, country.share), 0) || 1;

  function countryShare(share: number): string {
    return share > 0 && share < 0.1
      ? '<' + shareFormatter.format(0.001)
      : shareFormatter.format(share / 100);
  }

  function countryName(code: string): string {
    try {
      return regionNames?.of(code) ?? code;
    } catch {
      return code;
    }
  }

  const knownCount = totalCount - unknownCount;
  const countryCount = Object.keys(countryCounts).length;
  const geoMissing = totalCount > 0 && knownCount === 0;
  // One country alone is not folded: its own row says more than "1 other country".
  const foldable = countries.length > LISTED_COUNTRIES + 1;
  const listed = foldable && !showAll ? countries.slice(0, LISTED_COUNTRIES) : countries;
  const folded = countries.slice(listed.length);
  const foldedShare = folded.reduce((sum, country) => sum + country.share, 0);

  return (
    <div className={styles.countriesCard}>
      <div className={styles.head}>
        <h2>{m.analytics_region_title()}</h2>
        <span className={styles.dim}>
          {m.analytics_region_meta({
            known: knownCount.toLocaleString(locale),
            countries: countryCount.toLocaleString(locale),
          })}
        </span>
      </div>

      {geoMissing && <p className={styles.geoHint}>{m.analytics_geo_missing_hint()}</p>}

      {countries.length > 0 && (
        <ol className={styles.countries}>
          {listed.map((country) => (
            <li key={country.code}>
              <span className={styles.code}>{country.code}</span>
              <span className={styles.name}>{countryName(country.code)}</span>
              <span className={styles.bar}>
                <span style={{ '--pct': country.share / topShare } as CSSProperties}></span>
              </span>
              <span className={styles.share}>{countryShare(country.share)}</span>
            </li>
          ))}
          {folded.length > 0 && (
            <li className={styles.folded}>
              <span></span>
              <span className={styles.name}>
                {m.analytics_region_other_countries({ count: folded.length })}
              </span>
              <span className={styles.bar}>
                <span style={{ '--pct': foldedShare / topShare } as CSSProperties}></span>
              </span>
              <span className={styles.share}>{countryShare(foldedShare)}</span>
            </li>
          )}
        </ol>
      )}

      {foldable && (
        <Button
          variant="ghost"
          size="sm"
          className={styles.toggle}
          aria-expanded={showAll}
          onClick={() => setShowAll(!showAll)}
        >
          {showAll ? m.common_show_fewer() : m.common_show_all({ count: countries.length })}
        </Button>
      )}

      <div className={styles.unknownRow}>
        <div className={styles.unknownLabel}>
          <span>{m.analytics_unknown_label()}</span>
          <span className={styles.dim}>
            {m.analytics_unknown_meta({
              count: unknownCount.toLocaleString(locale),
              pct: unknownPct,
            })}
          </span>
        </div>
        <div className={styles.unknownBar}>
          <div
            className={styles.unknownFill}
            style={{ '--pct': unknownPct / 100 } as CSSProperties}
          ></div>
        </div>
      </div>
    </div>
  );
});

export default DestinationCountries;
