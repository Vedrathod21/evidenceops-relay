import { useState, type FormEvent } from 'react';
import type {
  CollectorPluginMeta,
  CollectorRunRecord,
  ControlMatrixRow,
  EvidenceRecord,
} from '../types.ts';
import { formatDateTime, shortHash } from '../utils.ts';

interface CollectorsViewProps {
  collectors: CollectorPluginMeta[];
  runs: CollectorRunRecord[];
  controls: ControlMatrixRow[];
  onRefresh: () => Promise<void>;
  onInspectEvidence: (evidenceId: string) => void;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

const DEFAULT_SAMPLE: Record<string, { filename: string; evidenceType: string; content: string }> = {
  file_artifact: {
    filename: 'security_attestation.txt',
    evidenceType: 'policy',
    content: 'Annual security control attestation approved by leadership.\n',
  },
  json_snapshot: {
    filename: 'iam_policy_snapshot.json',
    evidenceType: 'config',
    content: JSON.stringify({ mfa_enforced: true, sso_provider: 'Okta', review_quarter: '2026-Q4' }, null, 2),
  },
  csv_export: {
    filename: 'offboarding_export.csv',
    evidenceType: 'offboarding',
    content: 'user,deactivated_at,ticket\nalice.w,2026-12-20,SEC-412\nbob.r,2026-12-23,SEC-419\n',
  },
  config_snapshot: {
    filename: 'log_retention.yaml',
    evidenceType: 'log_retention',
    content: 'retention_days: 365\nimmutable_lock: true\nencryption: AES-256\n',
  },
  system_log: {
    filename: 'audit_excerpt.log',
    evidenceType: 'log',
    content: '2026-12-28T09:00:00Z INFO auth service=sso mfa=verified user=admin\n2026-12-28T09:02:14Z INFO config_check status=drift_free\n',
  },
};

export default function CollectorsView({
  collectors,
  runs,
  controls,
  onRefresh,
  onInspectEvidence,
  onNotify,
}: CollectorsViewProps) {
  const [selectedId, setSelectedId] = useState<string>(collectors[0]?.collectorId ?? 'json_snapshot');
  const [title, setTitle] = useState('');
  const [evidenceType, setEvidenceType] = useState(
    DEFAULT_SAMPLE[selectedId]?.evidenceType ?? 'config',
  );
  const [filename, setFilename] = useState(
    DEFAULT_SAMPLE[selectedId]?.filename ?? 'snapshot.json',
  );
  const [selectedControls, setSelectedControls] = useState<string[]>(['CC6.1']);
  const [content, setContent] = useState(DEFAULT_SAMPLE[selectedId]?.content ?? '');
  const [running, setRunning] = useState(false);

  const handleSelectCollector = (id: string) => {
    setSelectedId(id);
    const preset = DEFAULT_SAMPLE[id];
    if (preset) {
      setFilename(preset.filename);
      setEvidenceType(preset.evidenceType);
      setContent(preset.content);
    }
  };

  const toggleControl = (id: string) => {
    setSelectedControls((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  };

  const handleRun = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    if (selectedControls.length === 0) {
      onNotify('error', 'Select at least one control ID.');
      return;
    }
    setRunning(true);
    try {
      const payload: Record<string, unknown> = {
        control_ids: selectedControls,
        evidence_type: evidenceType.trim() || 'config',
        title: title.trim() || `${selectedId} capture`,
        filename: filename.trim() || undefined,
      };
      if (selectedId === 'json_snapshot') {
        payload.content = content;
      } else {
        payload.content = content;
      }
      const res = await fetch(`/api/v1/collectors/${encodeURIComponent(selectedId)}/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as {
        error?: string;
        evidence?: EvidenceRecord;
        run?: CollectorRunRecord;
      };
      if (!res.ok) {
        await onRefresh();
        throw new Error(data.error || 'Collector execution failed');
      }
      setTitle('');
      await onRefresh();
      onNotify(
        'ok',
        `Collector "${selectedId}" signed "${data.evidence?.title ?? 'artifact'}" and verified SHA-256 integrity.`,
      );
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Collector run failed.');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Registered Collector Plugins */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {collectors.map((plugin) => {
          const active = plugin.collectorId === selectedId;
          return (
            <button
              key={plugin.collectorId}
              type="button"
              onClick={() => handleSelectCollector(plugin.collectorId)}
              className={`rounded-lg border p-4 text-left transition-colors ${
                active
                  ? 'border-[#1E3A5F] dark:border-sky-500 bg-slate-50 dark:bg-slate-800/80'
                  : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-medium text-[#1E3A5F] dark:text-sky-400">
                  {plugin.collectorId}
                </span>
                <span className="text-[11px] uppercase tracking-wide text-slate-400 dark:text-slate-500">
                  {plugin.mode}
                </span>
              </div>
              <div className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-white">
                {plugin.displayName}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                {plugin.description}
              </p>
              <div className="mt-2 font-mono text-[11px] text-slate-400 dark:text-slate-500">
                Formats: {plugin.supportedFormats.join(', ')}
              </div>
            </button>
          );
        })}
      </section>

      {/* Run Collector Form */}
      <form
        onSubmit={(e) => void handleRun(e)}
        className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Execute Collector: <span className="font-mono text-[#1E3A5F] dark:text-sky-400">{selectedId}</span>
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Validates structure, computes SHA-256, signs onto the hash chain, verifies stored bytes, and records run telemetry.
            </p>
          </div>
        </div>

        <div className="mt-4 grid gap-4 sm:grid-cols-3">
          <label className="block sm:col-span-2">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Artifact Title</span>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Q4 Production IAM Snapshot"
              className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
            />
          </label>
          <label className="block">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Source Filename</span>
            <input
              type="text"
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100"
            />
          </label>
          <label className="block">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Evidence Type</span>
            <input
              type="text"
              value={evidenceType}
              onChange={(e) => setEvidenceType(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
          </label>
          <div className="sm:col-span-2">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Mapped Controls</span>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {controls.map((c) => {
                const active = selectedControls.includes(c.id);
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => toggleControl(c.id)}
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] whitespace-nowrap transition-colors ${
                      active
                        ? 'border-[#1E3A5F] bg-[#1E3A5F] dark:border-sky-600 dark:bg-sky-600 text-white'
                        : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    {c.id}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <label className="mt-4 block">
          <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Payload Content</span>
          <textarea
            rows={5}
            required
            value={content}
            onChange={(e) => setContent(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs text-slate-900 dark:text-slate-100"
          />
        </label>

        <div className="mt-4 flex justify-end">
          <button
            type="submit"
            disabled={running}
            className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 disabled:opacity-50"
          >
            {running ? 'Running Collector…' : 'Run & Sign Evidence'}
          </button>
        </div>
      </form>

      {/* Execution History */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Collector Execution Log ({runs.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Persisted in <span className="font-mono">collector_runs.json</span> with post-ingestion SHA-256 verification status.
          </p>
        </div>

        {runs.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No plugin collector runs recorded yet. Execute a collector above to verify ingestion logging.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3 font-medium">Collector</th>
                  <th className="px-4 py-3 font-medium">Source &amp; Controls</th>
                  <th className="px-4 py-3 font-medium">Timestamp</th>
                  <th className="px-4 py-3 font-medium">Status &amp; Proof</th>
                  <th className="px-5 py-3 text-right font-medium">Artifact</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {runs.map((run) => (
                  <tr key={run.run_id} className="align-top hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                    <td className="px-5 py-3 font-mono text-[#1E3A5F] dark:text-sky-400">
                      {run.collector_id}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-mono text-slate-800 dark:text-slate-200">{run.source}</div>
                      <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                        {run.control_ids.join(', ')}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {formatDateTime(run.completed_at)}
                    </td>
                    <td className="px-4 py-3">
                      <div
                        className={`font-medium ${
                          run.status === 'succeeded' && run.integrity_verified
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-red-700 dark:text-red-400'
                        }`}
                      >
                        {run.status === 'succeeded'
                          ? run.integrity_verified
                            ? 'Succeeded · Verified'
                            : 'Integrity Mismatch'
                          : 'Failed'}
                      </div>
                      {run.content_hash && (
                        <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                          SHA-256 {shortHash(run.content_hash, 6, 4)}
                        </div>
                      )}
                      {run.error && (
                        <div className="mt-0.5 text-red-600 dark:text-red-400">{run.error}</div>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right">
                      {run.evidence_id ? (
                        <button
                          type="button"
                          onClick={() => onInspectEvidence(run.evidence_id!)}
                          className="font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline whitespace-nowrap"
                        >
                          Inspect
                        </button>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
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
