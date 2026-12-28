import { useState } from 'react';
import type { ComplianceAlert } from '../types.ts';
import { downloadFile, formatDateTime } from '../utils.ts';

interface AlertsViewProps {
  alerts: ComplianceAlert[];
  onRefresh: () => Promise<void>;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

const SEVERITY_STYLE: Record<ComplianceAlert['severity'], string> = {
  critical: 'text-red-700 dark:text-red-400 font-semibold',
  high: 'text-red-600 dark:text-red-400 font-medium',
  medium: 'text-amber-700 dark:text-amber-400 font-medium',
  low: 'text-slate-600 dark:text-slate-400',
};

export default function AlertsView({ alerts, onRefresh, onNotify }: AlertsViewProps) {
  const [filter, setFilter] = useState<'active' | 'all'>('active');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const visible = filter === 'all' ? alerts : alerts.filter((a) => !a.acknowledged);
  const activeCount = alerts.filter((a) => !a.acknowledged).length;

  const handleAck = async (alertId: string) => {
    setBusyId(alertId);
    try {
      const res = await fetch(`/api/v1/alerts/${encodeURIComponent(alertId)}/ack`, {
        method: 'POST',
      });
      if (!res.ok) throw new Error('Could not acknowledge alert');
      await onRefresh();
      onNotify('ok', 'Alert acknowledged.');
    } catch {
      onNotify('error', 'Failed to acknowledge alert.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDownloadReport = async () => {
    setDownloading(true);
    try {
      const res = await fetch('/api/v1/reports/executive');
      if (!res.ok) throw new Error('Report export failed');
      const html = await res.text();
      downloadFile('evidenceops_executive_report.html', html, 'text/html');
      onNotify('ok', 'Downloaded printable executive report (open in browser to Print / Save as PDF).');
    } catch {
      onNotify('error', 'Could not generate executive report.');
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setFilter('active')}
            className={`rounded px-3 py-1.5 font-medium whitespace-nowrap tabular-nums ${
              filter === 'active'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            Active ({activeCount})
          </button>
          <button
            type="button"
            onClick={() => setFilter('all')}
            className={`rounded px-3 py-1.5 font-medium whitespace-nowrap tabular-nums ${
              filter === 'all'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            All ({alerts.length})
          </button>
        </div>

        <button
          type="button"
          disabled={downloading}
          onClick={() => void handleDownloadReport()}
          className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 disabled:opacity-50 whitespace-nowrap"
        >
          {downloading ? 'Preparing Report…' : 'Download Printable Report'}
        </button>
      </div>

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        {visible.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-white">
              No {filter === 'active' ? 'active ' : ''}compliance alerts
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Evaluated deterministically across integrity checks, key status, control freshness, expiration dates, requests, findings, risks, and collector runs.
            </p>
          </div>
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {visible.map((alert) => (
              <li
                key={alert.alert_id}
                className="flex flex-wrap items-start justify-between gap-4 px-6 py-4"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                    <span className={`uppercase tracking-wide ${SEVERITY_STYLE[alert.severity]}`}>
                      {alert.severity}
                    </span>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                    <span className="capitalize text-slate-500 dark:text-slate-400">{alert.category}</span>
                    {alert.acknowledged && alert.acknowledged_at && (
                      <>
                        <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                        <span className="tabular-nums text-emerald-700 dark:text-emerald-400">
                          Acknowledged {formatDateTime(alert.acknowledged_at)}
                        </span>
                      </>
                    )}
                  </div>
                  <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                    {alert.title}
                  </div>
                  <p className="mt-0.5 max-w-3xl text-xs text-slate-600 dark:text-slate-300">
                    {alert.detail}
                  </p>
                </div>

                {!alert.acknowledged && (
                  <button
                    type="button"
                    disabled={busyId === alert.alert_id}
                    onClick={() => void handleAck(alert.alert_id)}
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50 whitespace-nowrap"
                  >
                    {busyId === alert.alert_id ? 'Saving…' : 'Acknowledge'}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
