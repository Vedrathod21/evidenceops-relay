import { useState, type FormEvent } from 'react';
import type {
  AuditEngagement,
  AuditStatus,
  ControlMatrixRow,
  FindingSeverity,
  FindingStatus,
} from '../types.ts';
import { formatDate } from '../utils.ts';

interface AuditsViewProps {
  audits: AuditEngagement[];
  controls: ControlMatrixRow[];
  onRefresh: () => Promise<void>;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

export default function AuditsView({ audits, controls, onRefresh, onNotify }: AuditsViewProps) {
  const [showAuditForm, setShowAuditForm] = useState(false);
  const [name, setName] = useState('');
  const [framework, setFramework] = useState<'SOC2' | 'ISO27001' | 'SOC2 + ISO27001'>('SOC2 + ISO27001');
  const [auditorFirm, setAuditorFirm] = useState('');
  const [periodStart, setPeriodStart] = useState('2026-01-01');
  const [periodEnd, setPeriodEnd] = useState('2026-12-31');
  const [scope, setScope] = useState('');

  const [findingAuditId, setFindingAuditId] = useState<string | null>(null);
  const [fControl, setFControl] = useState('CC6.3');
  const [fTitle, setFTitle] = useState('');
  const [fSeverity, setFSeverity] = useState<FindingSeverity>('medium');
  const [fOwner, setFOwner] = useState('');
  const [fAction, setFAction] = useState('');
  const [fDue, setFDue] = useState('2027-01-31');

  const handleCreateAudit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/audits', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          framework,
          auditor_firm: auditorFirm,
          period_start: periodStart,
          period_end: periodEnd,
          scope,
        }),
      });
      if (!res.ok) throw new Error('Failed to create audit');
      setName('');
      setAuditorFirm('');
      setScope('');
      setShowAuditForm(false);
      await onRefresh();
      onNotify('ok', `Created audit engagement "${name}".`);
    } catch {
      onNotify('error', 'Failed to create audit engagement.');
    }
  };

  const handleAuditStatus = async (auditId: string, status: AuditStatus) => {
    try {
      const res = await fetch(`/api/audits/${encodeURIComponent(auditId)}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status }),
      });
      if (!res.ok) throw new Error('Status update failed');
      await onRefresh();
      onNotify('ok', `Audit engagement moved to ${status}.`);
    } catch {
      onNotify('error', 'Failed to update audit status.');
    }
  };

  const handleAddFinding = async (e: FormEvent, auditId: string) => {
    e.preventDefault();
    try {
      const res = await fetch(`/api/audits/${encodeURIComponent(auditId)}/findings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          control_id: fControl,
          title: fTitle,
          severity: fSeverity,
          owner: fOwner || 'Unassigned',
          corrective_action: fAction,
          due_date: fDue,
        }),
      });
      if (!res.ok) throw new Error('Failed to log finding');
      setFTitle('');
      setFAction('');
      setFindingAuditId(null);
      await onRefresh();
      onNotify('ok', `Logged audit finding on ${fControl}.`);
    } catch {
      onNotify('error', 'Failed to add audit finding.');
    }
  };

  const handleFindingStatus = async (
    auditId: string,
    findingId: string,
    status: FindingStatus,
  ) => {
    try {
      const res = await fetch(
        `/api/audits/${encodeURIComponent(auditId)}/findings/${encodeURIComponent(findingId)}`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status }),
        },
      );
      if (!res.ok) throw new Error('Failed to update finding');
      await onRefresh();
      onNotify('ok', `Finding marked ${status.replace('_', ' ')}.`);
    } catch {
      onNotify('error', 'Failed to update finding status.');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          {audits.length} audit engagement{audits.length === 1 ? '' : 's'} tracked
        </div>
        <button
          type="button"
          onClick={() => setShowAuditForm((v) => !v)}
          className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 whitespace-nowrap"
        >
          {showAuditForm ? 'Cancel' : 'New Audit Engagement'}
        </button>
      </div>

      {showAuditForm && (
        <form
          onSubmit={(e) => void handleCreateAudit(e)}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6"
        >
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Create Audit Engagement
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Engagement Name</span>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="FY 2027 SOC 2 Type II"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Framework</span>
              <select
                value={framework}
                onChange={(e) => setFramework(e.target.value as typeof framework)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              >
                <option value="SOC2 + ISO27001">SOC 2 + ISO 27001</option>
                <option value="SOC2">SOC 2</option>
                <option value="ISO27001">ISO 27001</option>
              </select>
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Auditor Firm</span>
              <input
                value={auditorFirm}
                onChange={(e) => setAuditorFirm(e.target.value)}
                placeholder="Assurance Firm LLP"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Period Start</span>
              <input
                type="date"
                value={periodStart}
                onChange={(e) => setPeriodStart(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 tabular-nums"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Period End</span>
              <input
                type="date"
                value={periodEnd}
                onChange={(e) => setPeriodEnd(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 tabular-nums"
              />
            </label>
            <label className="block sm:col-span-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Scope</span>
              <input
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                placeholder="Systems, teams, and locations in scope"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
          </div>
          <div className="mt-5 flex justify-end">
            <button
              type="submit"
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-4 py-2 text-xs font-medium text-white"
            >
              Create Engagement
            </button>
          </div>
        </form>
      )}

      {audits.length === 0 ? (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
          No audit engagements yet.
        </div>
      ) : (
        audits.map((audit) => (
          <section
            key={audit.audit_id}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900"
          >
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 px-6 py-4">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  <span>{audit.framework}</span>
                  <span className="mx-1.5">·</span>
                  <span className="tabular-nums">
                    {formatDate(audit.period_start)} – {formatDate(audit.period_end)}
                  </span>
                  <span className="mx-1.5">·</span>
                  <span>{audit.auditor_firm}</span>
                </div>
                <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-white">
                  {audit.name}
                </h2>
                {audit.scope && (
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{audit.scope}</p>
                )}
              </div>
              <div className="flex items-center gap-2">
                <select
                  value={audit.status}
                  onChange={(e) => void handleAuditStatus(audit.audit_id, e.target.value as AuditStatus)}
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-xs capitalize text-slate-800 dark:text-slate-200"
                >
                  <option value="planning">planning</option>
                  <option value="fieldwork">fieldwork</option>
                  <option value="review">review</option>
                  <option value="completed">completed</option>
                </select>
                <button
                  type="button"
                  onClick={() =>
                    setFindingAuditId((prev) => (prev === audit.audit_id ? null : audit.audit_id))
                  }
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  Log Finding
                </button>
              </div>
            </div>

            {findingAuditId === audit.audit_id && (
              <form
                onSubmit={(e) => void handleAddFinding(e, audit.audit_id)}
                className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-6 py-4"
              >
                <div className="grid gap-3 sm:grid-cols-3">
                  <select
                    value={fControl}
                    onChange={(e) => setFControl(e.target.value)}
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100"
                  >
                    {controls.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.id}
                      </option>
                    ))}
                  </select>
                  <select
                    value={fSeverity}
                    onChange={(e) => setFSeverity(e.target.value as FindingSeverity)}
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs capitalize text-slate-900 dark:text-slate-100"
                  >
                    <option value="observation">observation</option>
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                  </select>
                  <input
                    type="date"
                    value={fDue}
                    onChange={(e) => setFDue(e.target.value)}
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100 tabular-nums"
                  />
                  <input
                    required
                    value={fTitle}
                    onChange={(e) => setFTitle(e.target.value)}
                    placeholder="Finding summary"
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 sm:col-span-2"
                  />
                  <input
                    value={fOwner}
                    onChange={(e) => setFOwner(e.target.value)}
                    placeholder="Owner"
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                  />
                  <input
                    value={fAction}
                    onChange={(e) => setFAction(e.target.value)}
                    placeholder="Corrective action plan"
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 sm:col-span-3"
                  />
                </div>
                <div className="mt-3 flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setFindingAuditId(null)}
                    className="px-3 py-1 text-xs text-slate-600 dark:text-slate-400"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
                  >
                    Save Finding
                  </button>
                </div>
              </form>
            )}

            {audit.findings.length === 0 ? (
              <div className="px-6 py-6 text-xs text-slate-500 dark:text-slate-400">
                No findings logged for this engagement.
              </div>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {audit.findings.map((f) => (
                  <li
                    key={f.finding_id}
                    className="flex flex-wrap items-start justify-between gap-4 px-6 py-4"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="text-xs text-slate-500 dark:text-slate-400">
                        <span className="font-mono text-[#1E3A5F] dark:text-sky-400">
                          {f.control_id}
                        </span>
                        <span className="mx-1.5">·</span>
                        <span
                          className={`font-medium capitalize ${
                            f.severity === 'high'
                              ? 'text-red-700 dark:text-red-400'
                              : f.severity === 'medium'
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-slate-600 dark:text-slate-300'
                          }`}
                        >
                          {f.severity}
                        </span>
                        <span className="mx-1.5">·</span>
                        <span>Owner: {f.owner}</span>
                        <span className="mx-1.5">·</span>
                        <span className="tabular-nums">Due {formatDate(f.due_date)}</span>
                      </div>
                      <div className="mt-0.5 text-sm font-medium text-slate-900 dark:text-white">
                        {f.title}
                      </div>
                      {f.corrective_action && (
                        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                          Corrective action: {f.corrective_action}
                        </div>
                      )}
                    </div>
                    <select
                      value={f.status}
                      onChange={(e) =>
                        void handleFindingStatus(
                          audit.audit_id,
                          f.finding_id,
                          e.target.value as FindingStatus,
                        )
                      }
                      className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs text-slate-800 dark:text-slate-200"
                    >
                      <option value="open">Open</option>
                      <option value="in_progress">In progress</option>
                      <option value="remediated">Remediated</option>
                      <option value="accepted">Accepted</option>
                    </select>
                  </li>
                ))}
              </ul>
            )}
          </section>
        ))
      )}
    </div>
  );
}
