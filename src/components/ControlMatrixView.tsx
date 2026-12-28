import { useState } from 'react';
import type { ControlMatrixRow, ReviewCadence } from '../types.ts';
import { downloadFile, escapeCsvCell, formatDate } from '../utils.ts';

interface ControlMatrixViewProps {
  matrix: ControlMatrixRow[];
  onCollectForControl: (control: ControlMatrixRow) => void;
  onFilterLedger: (controlId: string) => void;
  onRefresh: () => Promise<void>;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

export default function ControlMatrixView({
  matrix,
  onCollectForControl,
  onFilterLedger,
  onRefresh,
  onNotify,
}: ControlMatrixViewProps) {
  const [framework, setFramework] = useState<'ALL' | 'SOC2' | 'ISO27001'>('ALL');
  const [statusFilter, setStatusFilter] = useState<'all' | 'current' | 'aging' | 'missing'>('all');
  const [search, setSearch] = useState('');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editOwner, setEditOwner] = useState('');
  const [editEmail, setEditEmail] = useState('');
  const [editCadence, setEditCadence] = useState<ReviewCadence>('quarterly');
  const [saving, setSaving] = useState(false);

  const filtered = matrix.filter((row) => {
    if (framework !== 'ALL' && row.framework !== framework && row.framework !== 'BOTH') {
      return false;
    }
    if (statusFilter !== 'all' && row.freshness !== statusFilter) {
      return false;
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        row.id.toLowerCase().includes(q) ||
        row.title.toLowerCase().includes(q) ||
        row.owner.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const startEdit = (row: ControlMatrixRow) => {
    setEditingId(row.id);
    setEditOwner(row.owner);
    setEditEmail(row.owner_email);
    setEditCadence(row.cadence);
  };

  const handleSaveGovernance = async (controlId: string) => {
    setSaving(true);
    try {
      const res = await fetch(`/api/controls/${encodeURIComponent(controlId)}/governance`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          owner: editOwner,
          owner_email: editEmail,
          cadence: editCadence,
        }),
      });
      if (!res.ok) throw new Error('Failed to update control owner');
      setEditingId(null);
      await onRefresh();
      onNotify('ok', `Updated governance for ${controlId}.`);
    } catch {
      onNotify('error', `Could not update governance for ${controlId}.`);
    } finally {
      setSaving(false);
    }
  };

  const handleExportCsv = () => {
    const header = [
      'Control ID',
      'Framework',
      'Title',
      'Owner',
      'Owner Email',
      'Cadence',
      'Freshness',
      'Evidence Count',
      'Latest Collected At',
      'Open Requests',
    ];
    const rows = filtered.map((r) => [
      r.id,
      r.framework,
      r.title,
      r.owner,
      r.owner_email,
      r.cadence,
      r.freshness,
      r.evidence_count,
      r.latest_collected_at ?? '',
      r.open_requests,
    ]);
    const csv = [header, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\n');
    downloadFile('evidenceops_control_matrix.csv', csv, 'text/csv');
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 p-0.5 text-xs">
            {(['ALL', 'SOC2', 'ISO27001'] as const).map((fw) => (
              <button
                key={fw}
                type="button"
                onClick={() => setFramework(fw)}
                className={`rounded px-3 py-1 font-medium whitespace-nowrap transition-colors ${
                  framework === fw
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {fw === 'ALL' ? 'All Frameworks' : fw === 'SOC2' ? 'SOC 2' : 'ISO 27001'}
              </button>
            ))}
          </div>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
            className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs text-slate-700 dark:text-slate-200"
          >
            <option value="all">All Freshness</option>
            <option value="current">Current</option>
            <option value="aging">Aging / Overdue</option>
            <option value="missing">Gap (Missing)</option>
          </select>

          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search control or owner…"
            className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 placeholder-slate-400"
          />
        </div>

        <button
          type="button"
          onClick={handleExportCsv}
          className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
        >
          Export CSV
        </button>
      </div>

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 text-xs text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-5 py-3 font-medium">Control</th>
                <th className="px-4 py-3 font-medium">Owner &amp; Cadence</th>
                <th className="px-4 py-3 font-medium">Coverage Status</th>
                <th className="px-4 py-3 text-right font-medium">Artifacts</th>
                <th className="px-5 py-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {filtered.map((row) => {
                const isEditing = editingId === row.id;
                return (
                  <tr key={row.id} className="align-top hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-medium text-[#1E3A5F] dark:text-sky-400">
                          {row.id}
                        </span>
                        <span className="text-xs text-slate-400">·</span>
                        <span className="text-xs text-slate-500 dark:text-slate-400">
                          {row.framework === 'SOC2' ? 'SOC 2' : 'ISO 27001'}
                        </span>
                      </div>
                      <div className="mt-0.5 font-medium text-slate-900 dark:text-white">{row.title}</div>
                      <div className="mt-0.5 max-w-md text-xs text-slate-500 dark:text-slate-400">
                        {row.description}
                      </div>
                      {row.cross_mappings && row.cross_mappings.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-x-2.5 gap-y-0.5 font-mono text-[11px] text-slate-400 dark:text-slate-500">
                          {row.cross_mappings.map((ref) => (
                            <span key={`${ref.framework}-${ref.reference}`} title={ref.note}>
                              {ref.framework.replace('_', ' ')} {ref.reference}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>

                    <td className="px-4 py-3.5 text-xs">
                      {isEditing ? (
                        <div className="space-y-1.5">
                          <input
                            type="text"
                            value={editOwner}
                            onChange={(e) => setEditOwner(e.target.value)}
                            className="w-40 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs text-slate-900 dark:text-slate-100"
                            placeholder="Owner name"
                          />
                          <input
                            type="email"
                            value={editEmail}
                            onChange={(e) => setEditEmail(e.target.value)}
                            className="w-40 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs text-slate-900 dark:text-slate-100"
                            placeholder="Owner email"
                          />
                          <select
                            value={editCadence}
                            onChange={(e) => setEditCadence(e.target.value as ReviewCadence)}
                            className="w-40 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs text-slate-900 dark:text-slate-100"
                          >
                            <option value="continuous">Continuous (14d)</option>
                            <option value="monthly">Monthly (35d)</option>
                            <option value="quarterly">Quarterly (100d)</option>
                            <option value="annual">Annual (380d)</option>
                          </select>
                          <div className="flex gap-2 pt-0.5">
                            <button
                              type="button"
                              disabled={saving}
                              onClick={() => void handleSaveGovernance(row.id)}
                              className="font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline"
                            >
                              Save
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditingId(null)}
                              className="text-slate-500 dark:text-slate-400"
                            >
                              Cancel
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div>
                          <div className="font-medium text-slate-800 dark:text-slate-200">{row.owner}</div>
                          <div className="mt-0.5 text-slate-500 dark:text-slate-400 capitalize">
                            {row.cadence} ({row.max_age_days}d window)
                          </div>
                          <button
                            type="button"
                            onClick={() => startEdit(row)}
                            className="mt-1 text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline"
                          >
                            Assign owner
                          </button>
                        </div>
                      )}
                    </td>

                    <td className="px-4 py-3.5 text-xs">
                      <div
                        className={`font-medium ${
                          row.freshness === 'current'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : row.freshness === 'aging'
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-red-700 dark:text-red-400'
                        }`}
                      >
                        {row.freshness === 'current'
                          ? 'Current'
                          : row.freshness === 'aging'
                            ? 'Aging'
                            : 'Missing'}
                      </div>
                      <div className="mt-0.5 text-slate-500 dark:text-slate-400 tabular-nums">
                        {row.latest_collected_at
                          ? `Last ${formatDate(row.latest_collected_at)}`
                          : 'No artifact yet'}
                      </div>
                      {row.open_requests > 0 && (
                        <div className="mt-0.5 text-amber-700 dark:text-amber-400 tabular-nums">
                          {row.open_requests} open request{row.open_requests === 1 ? '' : 's'}
                        </div>
                      )}
                    </td>

                    <td className="px-4 py-3.5 text-right text-xs tabular-nums">
                      {row.evidence_count > 0 ? (
                        <button
                          type="button"
                          onClick={() => onFilterLedger(row.id)}
                          className="font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline"
                        >
                          {row.evidence_count}
                        </button>
                      ) : (
                        <span className="text-slate-400">0</span>
                      )}
                    </td>

                    <td className="px-5 py-3.5 text-right">
                      <button
                        type="button"
                        onClick={() => onCollectForControl(row)}
                        className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
                      >
                        Collect
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
