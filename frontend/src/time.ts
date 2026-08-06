// Operator time-display preference — 12/24-hour + timezone — shared by the UI (audit
// log, dates) and threaded into server-rendered reports. Stored in localStorage like the
// theme/intro prefs; changes broadcast a window event so mounted views re-render live.
import { useEffect, useState } from 'react';

export type HourFormat = '12' | '24';
export type DateFormat = 'medium' | 'long' | 'iso' | 'us' | 'eu';

const HOUR_KEY = 'redteam.hourFormat';
const ZONE_KEY = 'redteam.timeZone';
const DATE_KEY = 'redteam.dateFormat';
export const TIME_PREF_EVENT = 'redteam:timeprefchange';

// Date-display formats. Labels use a sample date so the picker previews the shape.
export const DATE_FORMATS: { id: DateFormat; label: string }[] = [
  { id: 'medium', label: 'Aug 3, 2026' },
  { id: 'long',   label: 'August 3, 2026' },
  { id: 'iso',    label: '2026-08-03' },
  { id: 'us',     label: '08/03/2026 (M/D/Y)' },
  { id: 'eu',     label: '03/08/2026 (D/M/Y)' },
];
const _DATE_IDS: DateFormat[] = ['medium', 'long', 'iso', 'us', 'eu'];

// Curated zones (id = IANA name / 'UTC' / 'local'); each auto-handles daylight saving.
export const TIMEZONES: { id: string; label: string }[] = [
  { id: 'local', label: 'Local (browser)' },
  { id: 'UTC', label: 'UTC' },
  { id: 'America/New_York', label: 'Eastern (EST/EDT)' },
  { id: 'America/Chicago', label: 'Central (CST/CDT)' },
  { id: 'America/Denver', label: 'Mountain (MST/MDT)' },
  { id: 'America/Los_Angeles', label: 'Pacific (PST/PDT)' },
  { id: 'America/Anchorage', label: 'Alaska (AKST/AKDT)' },
  { id: 'Pacific/Honolulu', label: 'Hawaii (HST)' },
];

// Audit-log page size — how many entries the audit log loads per page (and per "Load more").
// A display pref like the others, so it lives here and broadcasts the same change event.
const AUDIT_PAGE_KEY = 'redteam.auditPageSize';
export const AUDIT_PAGE_SIZES = [15, 30, 50, 100, 200];
const AUDIT_PAGE_DEFAULT = 30;

export function getAuditPageSize(): number {
  try {
    const v = parseInt(localStorage.getItem(AUDIT_PAGE_KEY) || '', 10);
    return AUDIT_PAGE_SIZES.includes(v) ? v : AUDIT_PAGE_DEFAULT;
  } catch { return AUDIT_PAGE_DEFAULT; }
}

export function setAuditPageSize(n: number): void {
  try { localStorage.setItem(AUDIT_PAGE_KEY, String(n)); } catch { /* ignore */ }
  window.dispatchEvent(new Event(TIME_PREF_EVENT));
}

export function getHourFormat(): HourFormat {
  try { return (localStorage.getItem(HOUR_KEY) as HourFormat) === '24' ? '24' : '12'; }
  catch { return '12'; }
}

export function getTimeZone(): string {
  try { return localStorage.getItem(ZONE_KEY) || 'local'; } catch { return 'local'; }
}

export function getDateFormat(): DateFormat {
  try {
    const v = localStorage.getItem(DATE_KEY) as DateFormat;
    return _DATE_IDS.includes(v) ? v : 'medium';
  } catch { return 'medium'; }
}

export function setDateFormat(f: DateFormat): void {
  try { localStorage.setItem(DATE_KEY, f); } catch { /* ignore */ }
  window.dispatchEvent(new Event(TIME_PREF_EVENT));
}

export function setHourFormat(h: HourFormat): void {
  try { localStorage.setItem(HOUR_KEY, h); } catch { /* ignore */ }
  window.dispatchEvent(new Event(TIME_PREF_EVENT));
}

export function setTimeZone(z: string): void {
  try { localStorage.setItem(ZONE_KEY, z); } catch { /* ignore */ }
  window.dispatchEvent(new Event(TIME_PREF_EVENT));
}

/** Resolve 'local' to the browser's concrete IANA zone — the server report can't know
 *  the browser's zone, so we send a real one. */
export function resolvedZone(): string {
  const z = getTimeZone();
  if (z !== 'local') return z;
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; }
}

/** Render just the date part in the chosen zone + date format. Numeric formats pull the
 *  zone-correct Y/M/D via formatToParts so a timezone day-rollover is respected. */
function formatDatePart(d: Date, zone: string, fmt: DateFormat): string {
  const tz = zone !== 'local' ? { timeZone: zone } : {};
  if (fmt === 'medium' || fmt === 'long') {
    return new Intl.DateTimeFormat(undefined, {
      year: 'numeric', month: fmt === 'long' ? 'long' : 'short', day: 'numeric', ...tz,
    }).format(d);
  }
  const parts = new Intl.DateTimeFormat('en-CA', {
    year: 'numeric', month: '2-digit', day: '2-digit', ...tz,
  }).formatToParts(d);
  const g = (t: string) => parts.find(p => p.type === t)?.value ?? '';
  const y = g('year'), m = g('month'), day = g('day');
  if (fmt === 'iso') return `${y}-${m}-${day}`;
  if (fmt === 'us') return `${m}/${day}/${y}`;
  return `${day}/${m}/${y}`;   // eu
}

/** Format a UTC ISO timestamp for display in the chosen zone + date + hour format. */
export function formatTs(iso: string, opts: { dateOnly?: boolean } = {}): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const zone = getTimeZone();
  const date = formatDatePart(d, zone, getDateFormat());
  if (opts.dateOnly) return date;
  const time = new Intl.DateTimeFormat(undefined, {
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    hour12: getHourFormat() === '12',
    timeZoneName: 'short',
    ...(zone !== 'local' ? { timeZone: zone } : {}),
  }).format(d);
  return `${date}, ${time}`;
}

/** Bump a counter whenever the time pref changes, so a component re-renders. */
export function useTimePrefVersion(): number {
  const [v, setV] = useState(0);
  useEffect(() => {
    const on = () => setV(x => x + 1);
    window.addEventListener(TIME_PREF_EVENT, on);
    window.addEventListener('storage', on);   // reflect changes from another tab
    return () => {
      window.removeEventListener(TIME_PREF_EVENT, on);
      window.removeEventListener('storage', on);
    };
  }, []);
  return v;
}
