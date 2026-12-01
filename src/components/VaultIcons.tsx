import React from 'react';

export function TripleVaultMark({ className = 'w-6 h-6' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M16 2.5L28 8.5V16.8C28 23.4 22.9 28.4 16 30C9.1 28.4 4 23.4 4 16.8V8.5L16 2.5Z"
        stroke="currentColor"
        strokeWidth="1.75"
        className="text-slate-300"
      />
      <path
        d="M16 7L23.5 10.75V16.6C23.5 21 20.3 24.4 16 25.6C11.7 24.4 8.5 21 8.5 16.6V10.75L16 7Z"
        stroke="currentColor"
        strokeWidth="1.4"
        className="text-emerald-400"
      />
      <rect x="13.5" y="13.5" width="5" height="5" rx="1" fill="currentColor" className="text-emerald-400" />
    </svg>
  );
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatRemaining(seconds: number): string {
  if (seconds <= 0) return '0s';
  const days = Math.floor(seconds / 86400);
  const hrs = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (days > 0) return `${days}d ${hrs}h`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export const IST_OFFSET_MS = 19_800_000; // UTC+05:30

export function formatIstTimestamp(iso?: string): string {
  if (!iso) return '—';
  const epoch = Date.parse(iso);
  if (Number.isNaN(epoch)) return iso;
  const ist = new Date(epoch + IST_OFFSET_MS);
  const y = ist.getUTCFullYear();
  const m = String(ist.getUTCMonth() + 1).padStart(2, '0');
  const d = String(ist.getUTCDate()).padStart(2, '0');
  const hh = String(ist.getUTCHours()).padStart(2, '0');
  const mm = String(ist.getUTCMinutes()).padStart(2, '0');
  const ss = String(ist.getUTCSeconds()).padStart(2, '0');
  return `${y}-${m}-${d} ${hh}:${mm}:${ss} IST`;
}

export function formatIstShort(iso?: string): string {
  const full = formatIstTimestamp(iso);
  if (full === '—' || full.length < 16) return full;
  return `${full.slice(0, 16)} IST`;
}

export function formatIstTimeOnly(iso?: string): string {
  const full = formatIstTimestamp(iso);
  if (full === '—' || full.length < 19) return full;
  return `${full.slice(11, 19)} IST`;
}

export function toIstDateTimeInputs(epochMs: number = Date.now()): { dateStr: string; timeStr: string } {
  const ist = new Date(epochMs + IST_OFFSET_MS);
  const y = ist.getUTCFullYear();
  const m = String(ist.getUTCMonth() + 1).padStart(2, '0');
  const d = String(ist.getUTCDate()).padStart(2, '0');
  const hh = String(ist.getUTCHours()).padStart(2, '0');
  const mm = String(ist.getUTCMinutes()).padStart(2, '0');
  return {
    dateStr: `${y}-${m}-${d}`,
    timeStr: `${hh}:${mm}`,
  };
}

export function parseIstInputsToIso(dateStr: string, timeStr: string): string {
  const parsed = Date.parse(`${dateStr}T${timeStr}:00+05:30`);
  if (Number.isNaN(parsed)) {
    throw new Error('Invalid IST date or time selection.');
  }
  return new Date(parsed).toISOString();
}

export function statusTextColor(status: string): string {
  switch (status) {
    case 'active':
    case 'verified':
    case 'encrypted':
    case 'success':
      return 'text-emerald-400';
    case 'scheduled':
    case 'warning':
      return 'text-amber-400';
    case 'revoked':
    case 'tampered':
    case 'critical':
    case 'failed':
    case 'terminated':
      return 'text-red-400';
    default:
      return 'text-slate-400';
  }
}

export function statusLabelText(status: string): string {
  switch (status) {
    case 'one_time':
      return 'One-Time';
    case 'multi_use':
      return 'Multi-Use';
    case 'master_decrypt':
      return 'Master Decrypt';
    case 'tamper_check':
      return 'Tamper Check';
    default:
      return status.charAt(0).toUpperCase() + status.slice(1);
  }
}
