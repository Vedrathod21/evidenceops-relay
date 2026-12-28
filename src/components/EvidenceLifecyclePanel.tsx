import { useEffect, useState, type FormEvent } from 'react';
import type { EvidenceLifecycleRecord, LifecycleStatus } from '../types.ts';
import { formatDateTime } from '../utils.ts';

interface EvidenceLifecyclePanelProps {
  lifecycle: EvidenceLifecycleRecord;
  onUpdated: (next: EvidenceLifecycleRecord) => void;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

const STATUS_LABEL: Record<LifecycleStatus, string> = {
  pending_review: 'Pending Review',
  approved: 'Approved',
  needs_update: 'Needs Update',
  archived: 'Archived',
};

export default function EvidenceLifecyclePanel({
  lifecycle,
  onUpdated,
  onNotify,
}: EvidenceLifecyclePanelProps) {
  const [status, setStatus] = useState<LifecycleStatus>(lifecycle.status);
  const [category, setCategory] = useState(lifecycle.category);
  const [owner, setOwner] = useState(lifecycle.owner);
  const [expiresAt, setExpiresAt] = useState(lifecycle.expires_at ?? '');
  const [retention, setRetention] = useState(lifecycle.retention_policy);
  const [tagsText, setTagsText] = useState(lifecycle.tags.join(', '));
  const [reviewer, setReviewer] = useState('');
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setStatus(lifecycle.status);
    setCategory(lifecycle.category);
    setOwner(lifecycle.owner);
    setExpiresAt(lifecycle.expires_at ?? '');
    setRetention(lifecycle.retention_policy);
    setTagsText(lifecycle.tags.join(', '));
    setNote('');
  }, [lifecycle]);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const tags = tagsText
        .split(',')
        .map((t) => t.trim())
        .filter((t) => t.length > 0);
      const res = await fetch(
        `/api/v1/evidence/${encodeURIComponent(lifecycle.evidence_id)}/lifecycle`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            status,
            category,
            owner,
            expires_at: expiresAt.trim() || null,
            retention_policy: retention,
            tags,
            reviewer: reviewer.trim() || undefined,
            note: note.trim() || undefined,
          }),
        },
      );
      const data = (await res.json()) as EvidenceLifecycleRecord & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Could not update lifecycle metadata');
      onUpdated(data);
      setNote('');
      onNotify('ok', `Lifecycle overlay updated (${STATUS_LABEL[data.status]}). Signed artifact untouched.`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Lifecycle update failed.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="mt-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
          Lifecycle &amp; Review Overlay
        </h3>
        <span className="text-[11px] text-slate-500 dark:text-slate-400">
          Stored separately — signed bytes &amp; hashes stay immutable
        </span>
      </div>

      <form onSubmit={(e) => void handleSave(e)} className="mt-3 grid gap-3 text-xs sm:grid-cols-2">
        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Review Status</span>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value as LifecycleStatus)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          >
            <option value="pending_review">Pending Review</option>
            <option value="approved">Approved</option>
            <option value="needs_update">Needs Update</option>
            <option value="archived">Archived</option>
          </select>
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Category</span>
          <input
            type="text"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          />
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Evidence Owner</span>
          <input
            type="text"
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          />
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Expiration Date</span>
          <input
            type="date"
            value={expiresAt}
            onChange={(e) => setExpiresAt(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 tabular-nums text-slate-900 dark:text-slate-100"
          />
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Retention Policy</span>
          <input
            type="text"
            value={retention}
            onChange={(e) => setRetention(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          />
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Tags (comma-separated)</span>
          <input
            type="text"
            value={tagsText}
            onChange={(e) => setTagsText(e.target.value)}
            placeholder="soc2, q4-review"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          />
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Reviewer Name</span>
          <input
            type="text"
            value={reviewer}
            onChange={(e) => setReviewer(e.target.value)}
            placeholder="Optional reviewer"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          />
        </label>

        <label className="block">
          <span className="text-slate-500 dark:text-slate-400">Review Note</span>
          <input
            type="text"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="e.g. Verified raw export completeness"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
          />
        </label>

        <div className="flex justify-end sm:col-span-2">
          <button
            type="submit"
            disabled={saving}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            {saving ? 'Saving…' : 'Save Lifecycle Metadata'}
          </button>
        </div>
      </form>

      {lifecycle.review_history.length > 0 && (
        <div className="mt-4 border-t border-slate-200 dark:border-slate-800 pt-3">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Review History ({lifecycle.review_history.length})
          </div>
          <ul className="mt-1.5 space-y-1 text-[11px] text-slate-600 dark:text-slate-300">
            {[...lifecycle.review_history].reverse().slice(0, 5).map((entry, idx) => (
              <li key={`${entry.timestamp}-${idx}`} className="flex flex-wrap gap-x-2">
                <span className="font-mono tabular-nums text-slate-400">
                  {formatDateTime(entry.timestamp)}
                </span>
                <span className="font-medium">{STATUS_LABEL[entry.status]}</span>
                <span>({entry.reviewer}): {entry.note}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
