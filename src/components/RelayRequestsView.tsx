import { useState, type FormEvent } from 'react';
import type { ControlMatrixRow, RelayRequest, ReviewCadence } from '../types.ts';
import { formatDate } from '../utils.ts';

interface RelayRequestsViewProps {
  requests: RelayRequest[];
  controls: ControlMatrixRow[];
  onFulfill: (req: RelayRequest) => void;
  onRefresh: () => Promise<void>;
  onInspectEvidence: (evidenceId: string) => void;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

export default function RelayRequestsView({
  requests,
  controls,
  onFulfill,
  onRefresh,
  onInspectEvidence,
  onNotify,
}: RelayRequestsViewProps) {
  const [filter, setFilter] = useState<'all' | 'open' | 'fulfilled'>('open');
  const [showForm, setShowForm] = useState(false);

  const [title, setTitle] = useState('');
  const [selectedControls, setSelectedControls] = useState<string[]>(['CC6.3']);
  const [owner, setOwner] = useState('');
  const [ownerEmail, setOwnerEmail] = useState('');
  const [evidenceType, setEvidenceType] = useState('offboarding');
  const [dueDate, setDueDate] = useState('2027-01-15');
  const [cadence, setCadence] = useState<ReviewCadence>('quarterly');
  const [instructions, setInstructions] = useState('');
  const [saving, setSaving] = useState(false);

  const filtered =
    filter === 'all' ? requests : requests.filter((r) => r.status === filter);

  const openCount = requests.filter((r) => r.status === 'open').length;
  const fulfilledCount = requests.filter((r) => r.status === 'fulfilled').length;

  const toggleControl = (id: string) => {
    setSelectedControls((prev) => {
      const next = prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id];
      if (next.length === 1) {
        const matched = controls.find((c) => c.id === next[0]);
        if (matched && !owner) {
          setOwner(matched.owner);
          setOwnerEmail(matched.owner_email);
          setCadence(matched.cadence);
        }
      }
      return next;
    });
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (selectedControls.length === 0) {
      onNotify('error', 'Select at least one control ID.');
      return;
    }
    setSaving(true);
    try {
      const res = await fetch('/api/requests', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title,
          control_ids: selectedControls,
          owner,
          owner_email: ownerEmail,
          evidence_type: evidenceType,
          due_date: dueDate,
          cadence,
          instructions,
        }),
      });
      const data = (await res.json()) as { error?: string };
      if (!res.ok) throw new Error(data.error || 'Could not create request');
      setTitle('');
      setInstructions('');
      setShowForm(false);
      setFilter('open');
      await onRefresh();
      onNotify('ok', `Collection request created for ${owner}.`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Failed to create request.');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (reqId: string) => {
    try {
      const res = await fetch(`/api/requests/${encodeURIComponent(reqId)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error('Delete failed');
      await onRefresh();
      onNotify('ok', 'Collection request removed.');
    } catch {
      onNotify('error', 'Failed to remove request.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 p-0.5 text-xs">
          {(
            [
              ['open', `Open (${openCount})`],
              ['fulfilled', `Fulfilled (${fulfilledCount})`],
              ['all', `All (${requests.length})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`rounded px-3 py-1.5 font-medium whitespace-nowrap tabular-nums transition-colors ${
                filter === key
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => setShowForm((prev) => !prev)}
          className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 whitespace-nowrap"
        >
          {showForm ? 'Cancel Request' : 'New Collection Request'}
        </button>
      </div>

      {showForm && (
        <form
          onSubmit={(e) => void handleCreate(e)}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6"
        >
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Request Evidence from Control Owner
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Replace email and spreadsheet chasing with a tracked, signable handoff directly into the
            evidence chain.
          </p>

          <div className="mt-5 grid gap-4 sm:grid-cols-2">
            <label className="block sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Deliverable Title</span>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="January Production Access Review Export"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Control Owner</span>
              <input
                type="text"
                required
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                placeholder="Marcus Chen"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Owner Email</span>
              <input
                type="email"
                value={ownerEmail}
                onChange={(e) => setOwnerEmail(e.target.value)}
                placeholder="marcus.chen@company.com"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Evidence Type</span>
              <input
                type="text"
                required
                value={evidenceType}
                onChange={(e) => setEvidenceType(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
              />
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Due Date</span>
                <input
                  type="date"
                  required
                  value={dueDate}
                  onChange={(e) => setDueDate(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 tabular-nums focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
                />
              </label>
              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Cadence</span>
                <select
                  value={cadence}
                  onChange={(e) => setCadence(e.target.value as ReviewCadence)}
                  className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
                >
                  <option value="continuous">Continuous</option>
                  <option value="monthly">Monthly</option>
                  <option value="quarterly">Quarterly</option>
                  <option value="annual">Annual</option>
                </select>
              </label>
            </div>
          </div>

          <div className="mt-4">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Mapped Controls</span>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {controls.map((c) => {
                const active = selectedControls.includes(c.id);
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => toggleControl(c.id)}
                    className={`rounded-md border px-2.5 py-1 font-mono text-xs whitespace-nowrap transition-colors ${
                      active
                        ? 'border-[#1E3A5F] bg-[#1E3A5F] dark:border-sky-600 dark:bg-sky-600 text-white'
                        : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:border-slate-400 dark:hover:border-slate-500'
                    }`}
                  >
                    {c.id}
                  </button>
                );
              })}
            </div>
          </div>

          <label className="mt-4 block">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Artifact Instructions</span>
            <textarea
              rows={2}
              value={instructions}
              onChange={(e) => setInstructions(e.target.value)}
              placeholder="Specify exact raw export format (CSV, JSON, policy PDF) instead of screenshots."
              className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-3 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-[#1E3A5F] dark:focus:border-sky-500 focus:outline-none"
            />
          </label>

          <div className="mt-5 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 disabled:opacity-50"
            >
              {saving ? 'Creating…' : 'Create Request'}
            </button>
          </div>
        </form>
      )}

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        {filtered.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-white">
              No {filter === 'all' ? '' : filter} collection requests
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Create a request to assign a control owner and collect raw, signable evidence.
            </p>
          </div>
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {filtered.map((req) => (
              <li
                key={req.request_id}
                className="flex flex-wrap items-start justify-between gap-4 px-6 py-5 hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
              >
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-slate-900 dark:text-white">{req.title}</div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono text-slate-700 dark:text-slate-200">{req.control_ids.join(', ')}</span>
                    <span aria-hidden="true">·</span>
                    <span>Owner: {req.owner}</span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">Due {formatDate(req.due_date)}</span>
                    <span aria-hidden="true">·</span>
                    <span className="capitalize">{req.cadence}</span>
                    <span aria-hidden="true">·</span>
                    <span
                      className={
                        req.status === 'fulfilled'
                          ? 'font-medium text-emerald-700 dark:text-emerald-400'
                          : 'font-medium text-amber-700 dark:text-amber-400'
                      }
                    >
                      {req.status === 'fulfilled' ? 'Fulfilled' : 'Awaiting Evidence'}
                    </span>
                  </div>
                  {req.instructions && (
                    <p className="mt-2 max-w-2xl text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                      {req.instructions}
                    </p>
                  )}
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {req.status === 'open' ? (
                    <>
                      <button
                        type="button"
                        onClick={() => onFulfill(req)}
                        className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 whitespace-nowrap"
                      >
                        Fulfill &amp; Sign
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(req.request_id)}
                        className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs text-slate-500 dark:text-slate-300 hover:border-red-200 dark:hover:border-red-800 hover:text-red-700 dark:hover:text-red-400 whitespace-nowrap"
                      >
                        Remove
                      </button>
                    </>
                  ) : (
                    req.fulfilled_evidence_id && (
                      <button
                        type="button"
                        onClick={() => onInspectEvidence(req.fulfilled_evidence_id!)}
                        className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 whitespace-nowrap"
                      >
                        View Signed Artifact
                      </button>
                    )
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
