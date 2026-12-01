import React, { useEffect, useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { AuditLogEntry, EncryptionOpEntry, vaultApi } from '../lib/api.ts';
import { formatIstTimestamp, statusLabelText, statusTextColor } from '../components/VaultIcons.tsx';

export function SecurityLogsPage() {
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [operations, setOperations] = useState<EncryptionOpEntry[]>([]);
  const [tab, setTab] = useState<'audit' | 'operations'>('audit');
  const [severityFilter, setSeverityFilter] = useState<'all' | 'info' | 'warning' | 'critical'>('all');
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    vaultApi
      .getLogs()
      .then((res) => {
        setAuditLogs(res.auditLogs);
        setOperations(res.encryptionOperations);
      })
      .finally(() => setLoading(false));
  }, []);

  const filteredAudit = useMemo(() => {
    const q = query.trim().toLowerCase();
    return auditLogs.filter((l) => {
      if (severityFilter !== 'all' && l.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        l.eventType.toLowerCase().includes(q) ||
        l.message.toLowerCase().includes(q) ||
        (l.appId || '').toLowerCase().includes(q)
      );
    });
  }, [auditLogs, severityFilter, query]);

  const filteredOps = useMemo(() => {
    const q = query.trim().toLowerCase();
    return operations.filter((op) => {
      if (!q) return true;
      return (
        op.operationType.toLowerCase().includes(q) ||
        op.detail.toLowerCase().includes(q) ||
        (op.appId || '').toLowerCase().includes(q)
      );
    });
  }, [operations, query]);

  return (
    <div className="space-y-6">
      <div className="border-b border-[#1A1F2B] pb-6 space-y-1">
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          Security Audit Logs &amp; Operations
        </h1>
        <p className="text-sm text-slate-400">
          Tamper alerts, key lifecycle events, session authorizations, and cryptographic operation timings. Plaintext secrets are never logged.
        </p>
      </div>

      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="inline-flex bg-[#0C0E13] border border-[#1E2430] rounded-lg p-1 gap-1 self-start">
          <button
            type="button"
            onClick={() => setTab('audit')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'audit' ? 'bg-[#191E28] text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Security Audit Logs ({auditLogs.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('operations')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'operations' ? 'bg-[#191E28] text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Encryption Operations ({operations.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {tab === 'audit' && (
            <select
              aria-label="Filter logs by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'all' | 'info' | 'warning' | 'critical')}
              className="bg-[#0C0E13] border border-[#1E2430] rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
            >
              <option value="all">Severity: All</option>
              <option value="info">Info</option>
              <option value="warning">Warning</option>
              <option value="critical">Critical</option>
            </select>
          )}
          <div className="relative min-w-[240px]">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              aria-label="Filter security logs"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search logs..."
              className="w-full bg-[#0C0E13] border border-[#1E2430] rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
        </div>
      </div>

      <div className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5">
        {loading ? (
          <div className="h-48 bg-[#07080B] rounded-lg animate-pulse" />
        ) : tab === 'audit' ? (
          filteredAudit.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-400">No matching security audit logs.</p>
          ) : (
            <div className="divide-y divide-[#181D27] text-xs">
              {filteredAudit.map((l) => (
                <div key={l.logId} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 font-mono">
                      <span className={statusTextColor(l.severity)}>{l.severity.toUpperCase()}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-200">{l.eventType}</span>
                      {l.appId && (
                        <>
                          <span aria-hidden="true" className="text-slate-600">·</span>
                          <span className="text-slate-400">{l.appId}</span>
                        </>
                      )}
                    </div>
                    <p className="text-slate-300">{l.message}</p>
                  </div>
                  <span className="font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                    {formatIstTimestamp(l.timestamp)}
                  </span>
                </div>
              ))}
            </div>
          )
        ) : filteredOps.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-400">No matching encryption operations.</p>
        ) : (
          <div className="divide-y divide-[#181D27] text-xs">
            {filteredOps.map((op) => (
              <div key={op.opId} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
                    <span className={statusTextColor(op.status)}>{statusLabelText(op.operationType)}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-slate-300">{op.durationMs} ms</span>
                    {op.appId && (
                      <>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="text-slate-400">{op.appId}</span>
                      </>
                    )}
                  </div>
                  <p className="text-slate-300">{op.detail}</p>
                </div>
                <span className="font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                  {formatIstTimestamp(op.timestamp)}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
