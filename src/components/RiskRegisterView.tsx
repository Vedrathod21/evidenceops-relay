import { useState, type FormEvent } from 'react';
import type { ControlMatrixRow, RiskItem, RiskStatus } from '../types.ts';
import { downloadFile, escapeCsvCell, formatDate } from '../utils.ts';

interface RiskRegisterViewProps {
  risks: RiskItem[];
  controls: ControlMatrixRow[];
  onRefresh: () => Promise<void>;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

export default function RiskRegisterView({
  risks,
  controls,
  onRefresh,
  onNotify,
}: RiskRegisterViewProps) {
  const [showForm, setShowForm] = useState(false);
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('Access Control');
  const [description, setDescription] = useState('');
  const [likelihood, setLikelihood] = useState(3);
  const [impact, setImpact] = useState(4);
  const [owner, setOwner] = useState('');
  const [treatmentPlan, setTreatmentPlan] = useState('');
  const [reviewDate, setReviewDate] = useState('2027-03-31');
  const [selectedControls, setSelectedControls] = useState<string[]>(['CC6.1']);
  const [saving, setSaving] = useState(false);

  const toggleControl = (id: string) => {
    setSelectedControls((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await fetch('/api/risks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title,
          category,
          description,
          likelihood,
          impact,
          owner,
          treatment_plan: treatmentPlan,
          control_ids: selectedControls,
          review_date: reviewDate,
        }),
      });
      const data = (await res.json()) as { error?: string };
      if (!res.ok) throw new Error(data.error || 'Could not create risk');
      setTitle('');
      setDescription('');
      setTreatmentPlan('');
      setShowForm(false);
      await onRefresh();
      onNotify('ok', `Added risk "${title}" to the register.`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Failed to log risk.');
    } finally {
      setSaving(false);
    }
  };

  const handleStatusChange = async (riskId: string, status: RiskStatus) => {
    try {
      const res = await fetch(`/api/risks/${encodeURIComponent(riskId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status }),
      });
      if (!res.ok) throw new Error('Update failed');
      await onRefresh();
      onNotify('ok', `Updated risk status to ${status}.`);
    } catch {
      onNotify('error', 'Failed to update risk status.');
    }
  };

  const handleDelete = async (riskId: string) => {
    try {
      const res = await fetch(`/api/risks/${encodeURIComponent(riskId)}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Delete failed');
      await onRefresh();
      onNotify('ok', 'Risk removed from register.');
    } catch {
      onNotify('error', 'Failed to delete risk.');
    }
  };

  const handleExportCsv = () => {
    const header = [
      'Risk ID',
      'Title',
      'Category',
      'Severity',
      'Inherent Score',
      'Residual Score',
      'Status',
      'Owner',
      'Controls',
      'Review Date',
    ];
    const rows = risks.map((r) => [
      r.risk_id,
      r.title,
      r.category,
      r.severity,
      r.inherent_score,
      r.residual_score,
      r.status,
      r.owner,
      r.control_ids.join('; '),
      r.review_date,
    ]);
    const csv = [header, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\n');
    downloadFile('evidenceops_risk_register.csv', csv, 'text/csv');
  };

  const severityColor = (sev: RiskItem['severity']) => {
    if (sev === 'critical') return 'text-red-700 dark:text-red-400';
    if (sev === 'high') return 'text-amber-700 dark:text-amber-400';
    if (sev === 'medium') return 'text-sky-700 dark:text-sky-400';
    return 'text-emerald-700 dark:text-emerald-400';
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          {risks.length} tracked risk{risks.length === 1 ? '' : 's'} · Likelihood × Impact (1–25 scale)
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={handleExportCsv}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => setShowForm((v) => !v)}
            className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 whitespace-nowrap"
          >
            {showForm ? 'Cancel' : 'Add Risk'}
          </button>
        </div>
      </div>

      {showForm && (
        <form
          onSubmit={(e) => void handleCreate(e)}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6"
        >
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Log Enterprise Risk
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Risk Title</span>
              <input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Unreviewed privileged production access"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Category</span>
              <input
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Risk Owner</span>
              <input
                required
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                placeholder="Priya Nair"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Likelihood (1–5): {likelihood}
              </span>
              <input
                type="range"
                min={1}
                max={5}
                value={likelihood}
                onChange={(e) => setLikelihood(Number(e.target.value))}
                className="mt-2 w-full"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Impact (1–5): {impact}
              </span>
              <input
                type="range"
                min={1}
                max={5}
                value={impact}
                onChange={(e) => setImpact(Number(e.target.value))}
                className="mt-2 w-full"
              />
            </label>
            <label className="block sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Description</span>
              <textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2.5 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Treatment Plan</span>
              <input
                value={treatmentPlan}
                onChange={(e) => setTreatmentPlan(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Next Review Date</span>
              <input
                type="date"
                value={reviewDate}
                onChange={(e) => setReviewDate(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 tabular-nums"
              />
            </label>
          </div>
          <div className="mt-4">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Mitigating Controls
            </span>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {controls.map((c) => {
                const active = selectedControls.includes(c.id);
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => toggleControl(c.id)}
                    className={`rounded-md border px-2.5 py-1 font-mono text-xs whitespace-nowrap ${
                      active
                        ? 'border-[#1E3A5F] bg-[#1E3A5F] dark:border-sky-500 dark:bg-sky-600 text-white'
                        : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    {c.id}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="mt-5 flex justify-end gap-2">
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-4 py-2 text-xs font-medium text-white disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save Risk'}
            </button>
          </div>
        </form>
      )}

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        {risks.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No risks logged. Click “Add Risk” to track likelihood, impact, and treatment plans.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 text-xs text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3 font-medium">Risk &amp; Treatment</th>
                  <th className="px-4 py-3 font-medium">Score</th>
                  <th className="px-4 py-3 font-medium">Owner / Review</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {risks.map((risk) => (
                  <tr key={risk.risk_id} className="align-top hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                    <td className="px-5 py-4">
                      <div className="text-xs text-slate-500 dark:text-slate-400">
                        <span>{risk.category}</span>
                        <span className="mx-1.5">·</span>
                        <span className="font-mono text-[#1E3A5F] dark:text-sky-400">
                          {risk.control_ids.join(', ') || 'Unmapped'}
                        </span>
                      </div>
                      <div className="mt-0.5 font-medium text-slate-900 dark:text-white">
                        {risk.title}
                      </div>
                      <p className="mt-1 max-w-lg text-xs text-slate-500 dark:text-slate-400">
                        {risk.treatment_plan || risk.description}
                      </p>
                    </td>
                    <td className="px-4 py-4 text-xs tabular-nums">
                      <div className={`font-semibold capitalize ${severityColor(risk.severity)}`}>
                        {risk.severity} ({risk.inherent_score})
                      </div>
                      <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                        Residual {risk.residual_score}
                      </div>
                    </td>
                    <td className="px-4 py-4 text-xs">
                      <div className="font-medium text-slate-800 dark:text-slate-200">{risk.owner}</div>
                      <div className="mt-0.5 tabular-nums text-slate-500 dark:text-slate-400">
                        Review {formatDate(risk.review_date)}
                      </div>
                    </td>
                    <td className="px-4 py-4">
                      <select
                        value={risk.status}
                        onChange={(e) => void handleStatusChange(risk.risk_id, e.target.value as RiskStatus)}
                        className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs capitalize text-slate-800 dark:text-slate-200"
                      >
                        <option value="open">open</option>
                        <option value="mitigating">mitigating</option>
                        <option value="accepted">accepted</option>
                        <option value="closed">closed</option>
                      </select>
                    </td>
                    <td className="px-5 py-4 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDelete(risk.risk_id)}
                        className="text-xs text-slate-500 hover:text-red-700 dark:text-slate-400 dark:hover:text-red-400"
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
