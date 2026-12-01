export const IST_TIMEZONE = 'Asia/Kolkata';
export const IST_OFFSET_MS = 19_800_000; // UTC+05:30

function toEpochMs(input?: string | number | Date): number | null {
  if (input === undefined || input === null || input === '') return null;
  if (typeof input === 'number') return Number.isFinite(input) ? input : null;
  if (input instanceof Date) {
    const t = input.getTime();
    return Number.isNaN(t) ? null : t;
  }
  const t = Date.parse(input);
  return Number.isNaN(t) ? null : t;
}

export function formatIstIso(nowMs: number = Date.now()): string {
  const ist = new Date(nowMs + IST_OFFSET_MS);
  const y = ist.getUTCFullYear();
  const m = String(ist.getUTCMonth() + 1).padStart(2, '0');
  const d = String(ist.getUTCDate()).padStart(2, '0');
  const hh = String(ist.getUTCHours()).padStart(2, '0');
  const mm = String(ist.getUTCMinutes()).padStart(2, '0');
  const ss = String(ist.getUTCSeconds()).padStart(2, '0');
  const ms = String(ist.getUTCMilliseconds()).padStart(3, '0');
  return `${y}-${m}-${d}T${hh}:${mm}:${ss}.${ms}+05:30`;
}

export function formatIstTimestamp(input?: string | number | Date): string {
  const epoch = toEpochMs(input);
  if (epoch === null) return typeof input === 'string' && input ? input : '—';
  const ist = new Date(epoch + IST_OFFSET_MS);
  const y = ist.getUTCFullYear();
  const m = String(ist.getUTCMonth() + 1).padStart(2, '0');
  const d = String(ist.getUTCDate()).padStart(2, '0');
  const hh = String(ist.getUTCHours()).padStart(2, '0');
  const mm = String(ist.getUTCMinutes()).padStart(2, '0');
  const ss = String(ist.getUTCSeconds()).padStart(2, '0');
  return `${y}-${m}-${d} ${hh}:${mm}:${ss} IST`;
}

export function formatIstTimeOnly(input?: string | number | Date): string {
  const epoch = toEpochMs(input);
  if (epoch === null) return '—';
  const ist = new Date(epoch + IST_OFFSET_MS);
  const hh = String(ist.getUTCHours()).padStart(2, '0');
  const mm = String(ist.getUTCMinutes()).padStart(2, '0');
  const ss = String(ist.getUTCSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss} IST`;
}

export function parseIstDateTimeToIso(dateStr: string, timeStr: string): string {
  const cleanDate = dateStr.trim();
  const cleanTime = timeStr.trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(cleanDate) || !/^\d{2}:\d{2}(:\d{2})?$/.test(cleanTime)) {
    throw new Error('Invalid IST date or time format');
  }
  const timeWithSec = cleanTime.length === 5 ? `${cleanTime}:00` : cleanTime;
  const parsed = Date.parse(`${cleanDate}T${timeWithSec}+05:30`);
  if (Number.isNaN(parsed)) {
    throw new Error('Invalid IST date or time value');
  }
  return formatIstIso(parsed);
}

export function getServerTimeSnapshot(nowMs: number = Date.now()) {
  return {
    serverUtc: new Date(nowMs).toISOString(),
    serverIst: formatIstTimestamp(nowMs),
    serverIstIso: formatIstIso(nowMs),
    serverEpochMs: nowMs,
    timezone: IST_TIMEZONE,
  };
}
