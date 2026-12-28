import { useState, type ChangeEvent, type FormEvent } from 'react';
import type {
  ArtifactAnalysisResult,
  ControlMatrixRow,
  EvidenceRecord,
  RelayRequest,
} from '../types.ts';
import { fileToBase64 } from '../utils.ts';

export interface CollectContext {
  controlIds?: string[];
  evidenceType?: string;
  title?: string;
  description?: string;
  request?: RelayRequest | null;
  supersedes?: EvidenceRecord | null;
}

interface CollectModalProps {
  controls: ControlMatrixRow[];
  existingEvidence: EvidenceRecord[];
  context: CollectContext;
  onClose: () => void;
  onSuccess: (created: EvidenceRecord) => void;
}

type IngestMode = 'file' | 'metadata';

export default function CollectModal({
  controls,
  existingEvidence,
  context,
  onClose,
  onSuccess,
}: CollectModalProps) {
  const initialControls =
    context.request?.control_ids ??
    context.supersedes?.control_ids ??
    context.controlIds ??
    [];

  const [mode, setMode] = useState<IngestMode>('file');
  const [title, setTitle] = useState(
    context.request?.title ??
      (context.supersedes ? `${context.supersedes.title} (Updated)` : context.title ?? ''),
  );
  const [evidenceType, setEvidenceType] = useState(
    context.request?.evidence_type ??
      context.supersedes?.evidence_type ??
      context.evidenceType ??
      'policy',
  );
  const [description, setDescription] = useState(
    context.request?.instructions ?? context.description ?? '',
  );
  const [selectedControls, setSelectedControls] = useState<string[]>(initialControls);
  const [supersedesId, setSupersedesId] = useState<string>(
    context.supersedes?.evidence_id ?? '',
  );
  const [filename, setFilename] = useState('evidence.txt');
  const [fileContent, setFileContent] = useState('');
  const [fileBase64, setFileBase64] = useState<string | null>(null);
  const [metadataSource, setMetadataSource] = useState('idp-export');
  const [metadataJson, setMetadataJson] = useState(
    '{\n  "review_period": "2026-Q4",\n  "mfa_enforced": true,\n  "exceptions_open": 0\n}',
  );
  const [analysis, setAnalysis] = useState<ArtifactAnalysisResult | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const toggleControl = (id: string) => {
    setSelectedControls((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleAnalyzeLocal = async () => {
    setError(null);
    const contentToCheck = mode === 'metadata' ? metadataJson : fileContent;
    if (!fileBase64 && !contentToCheck.trim()) {
      setError('Add content or pick a file before running the local check.');
      return;
    }
    setAnalyzing(true);
    try {
      const res = await fetch('/api/intelligence/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: mode === 'metadata' ? `${metadataSource}.json` : filename,
          ...(mode === 'file' && fileBase64
            ? { contentBase64: fileBase64 }
            : { content: contentToCheck }),
        }),
      });
      if (!res.ok) throw new Error('Analysis failed');
      const data = (await res.json()) as ArtifactAnalysisResult;
      setAnalysis(data);
    } catch {
      setError('Local compliance check failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleFilePick = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    setAnalysis(null);
    if (!title.trim()) {
      setTitle(file.name.replace(/\.[^.]+$/, ''));
    }
    try {
      const b64 = await fileToBase64(file);
      setFileBase64(b64);
      if (file.type.startsWith('text/') || /\.(txt|json|csv|md|log|ya?ml|xml)$/i.test(file.name)) {
        setFileContent(await file.text());
      } else {
        setFileContent(`Binary file attached: ${file.name} (${file.size} bytes)`);
      }
      setError(null);
    } catch {
      setError('Could not read the selected file.');
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (selectedControls.length === 0) {
      setError('Select at least one SOC 2 or ISO 27001 control.');
      return;
    }
    if (!title.trim()) {
      setError('Provide a concise evidence title.');
      return;
    }

    let payload: Record<string, unknown>;
    if (mode === 'metadata') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(metadataJson);
      } catch {
        setError('Structured snapshot must be valid JSON.');
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setError('Structured snapshot must be a JSON object.');
        return;
      }
      payload = {
        mode: 'metadata',
        data: parsed,
        source: metadataSource.trim() || 'metadata',
        control_ids: selectedControls,
        evidence_type: evidenceType.trim(),
        title: title.trim(),
        description: description.trim(),
        supersedes_id: supersedesId || undefined,
        request_id: context.request?.request_id ?? undefined,
      };
    } else {
      if (!fileBase64 && !fileContent.trim()) {
        setError('Upload a file or paste the raw evidence artifact.');
        return;
      }
      payload = {
        mode: 'file',
        filename: filename.trim() || 'evidence.txt',
        ...(fileBase64 ? { contentBase64: fileBase64 } : { content: fileContent }),
        control_ids: selectedControls,
        evidence_type: evidenceType.trim(),
        title: title.trim(),
        description: description.trim(),
        supersedes_id: supersedesId || undefined,
        request_id: context.request?.request_id ?? undefined,
      };
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as EvidenceRecord & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Failed to collect evidence');
      }
      onSuccess(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to collect evidence');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="collect-dialog-title"
    >
      <div className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <div>
            <h2 id="collect-dialog-title" className="text-lg font-semibold text-slate-900 dark:text-white">
              {context.request
                ? 'Fulfill Collection Request'
                : context.supersedes
                  ? 'Collect Updated Version'
                  : 'Collect Evidence'}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Artifacts are hashed (SHA-256), chained, and signed with Ed25519 on ingestion.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md px-2 py-1 text-sm text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white whitespace-nowrap shrink-0"
          >
            Close
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-5 px-6 py-5">
          {context.request && (
            <div className="rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
              <div className="font-medium text-slate-900 dark:text-white">
                Fulfilling request for {context.request.owner} · Due {context.request.due_date}
              </div>
              {context.request.instructions && (
                <p className="mt-1 text-slate-600 dark:text-slate-400">{context.request.instructions}</p>
              )}
            </div>
          )}

          {error && (
            <div className="rounded-md border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-4 py-2.5 text-sm text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between gap-4">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Collection Method</span>
            <div className="flex rounded-md border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-950 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setMode('file')}
                className={`rounded px-3 py-1 font-medium whitespace-nowrap transition-colors ${
                  mode === 'file'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                File or Export
              </button>
              <button
                type="button"
                onClick={() => setMode('metadata')}
                className={`rounded px-3 py-1 font-medium whitespace-nowrap transition-colors ${
                  mode === 'metadata'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                Structured JSON Snapshot
              </button>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Evidence Title</span>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Q4 Access Review Export"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Evidence Type</span>
              <input
                type="text"
                required
                value={evidenceType}
                onChange={(e) => setEvidenceType(e.target.value)}
                placeholder="policy, access_review, config, log"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Description or Audit Note</span>
              <input
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Context for external auditors"
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Supersedes Previous Version</span>
              <select
                value={supersedesId}
                onChange={(e) => setSupersedesId(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              >
                <option value="">New evidence lineage (v1.0)</option>
                {existingEvidence.map((item) => (
                  <option key={item.evidence_id} value={item.evidence_id}>
                    {item.title} (v{item.version})
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div>
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Mapped Controls</span>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {controls.map((control) => {
                const active = selectedControls.includes(control.id);
                return (
                  <button
                    key={control.id}
                    type="button"
                    onClick={() => toggleControl(control.id)}
                    title={control.title}
                    className={`rounded-md border px-2.5 py-1 font-mono text-xs transition-colors whitespace-nowrap ${
                      active
                        ? 'border-[#1E3A5F] bg-[#1E3A5F] dark:border-sky-500 dark:bg-sky-600 text-white'
                        : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    {control.id}
                  </button>
                );
              })}
            </div>
          </div>

          {mode === 'file' ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <label className="cursor-pointer rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap">
                  Choose File
                  <input type="file" onChange={(e) => void handleFilePick(e)} className="hidden" />
                </label>
                <input
                  type="text"
                  value={filename}
                  onChange={(e) => {
                    setFilename(e.target.value);
                    setFileBase64(null);
                  }}
                  placeholder="artifact.json"
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-800 dark:text-slate-200"
                />
                <button
                  type="button"
                  disabled={analyzing}
                  onClick={() => void handleAnalyzeLocal()}
                  className="ml-auto rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  {analyzing ? 'Checking…' : 'Run Local Check'}
                </button>
              </div>
              <textarea
                rows={6}
                value={fileContent}
                onChange={(e) => {
                  setFileContent(e.target.value);
                  setFileBase64(null);
                }}
                placeholder="Paste raw policy text, CSV export, JSON config, or select a file above..."
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-end justify-between gap-3">
                <label className="block flex-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Source System</span>
                  <input
                    type="text"
                    value={metadataSource}
                    onChange={(e) => setMetadataSource(e.target.value)}
                    className="mt-1 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100"
                  />
                </label>
                <button
                  type="button"
                  disabled={analyzing}
                  onClick={() => void handleAnalyzeLocal()}
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  {analyzing ? 'Checking…' : 'Run Local Check'}
                </button>
              </div>
              <textarea
                rows={6}
                value={metadataJson}
                onChange={(e) => setMetadataJson(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
          )}

          {analysis && (
            <div className="rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-4 py-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 font-medium text-slate-900 dark:text-white">
                <span>Local Compliance Pre-Check (0 external calls)</span>
                {analysis.suggested_controls.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedControls((prev) =>
                        Array.from(new Set([...prev, ...analysis.suggested_controls])),
                      );
                      setEvidenceType(analysis.suggested_evidence_type);
                    }}
                    className="text-[#1E3A5F] dark:text-sky-400 hover:underline"
                  >
                    Apply suggested controls ({analysis.suggested_controls.join(', ')})
                  </button>
                )}
              </div>
              {analysis.findings.length === 0 ? (
                <p className="mt-1.5 text-slate-600 dark:text-slate-400">
                  No duplicate content or formatting warnings found. Human review required before
                  signing.
                </p>
              ) : (
                <ul className="mt-2 space-y-1.5">
                  {analysis.findings.map((f, i) => (
                    <li
                      key={i}
                      className={
                        f.severity === 'warning'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-slate-600 dark:text-slate-300'
                      }
                    >
                      <span className="font-medium">{f.title}</span> ({f.confidence} confidence) —{' '}
                      {f.explanation}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-slate-200 dark:border-slate-800 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 disabled:opacity-50"
            >
              {submitting ? 'Signing…' : 'Hash, Chain & Sign'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
