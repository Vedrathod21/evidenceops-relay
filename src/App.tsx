import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import type {
  AuditPackage,
  ControlItem,
  EvidenceRecord,
  HashChainEntry,
  SingleVerificationResult,
  VerificationResult,
} from './types.ts';

type TabKey = 'evidence' | 'ingest' | 'controls' | 'verify';
type IngestMode = 'file' | 'metadata';

function shortHash(hash: string | null | undefined, len = 14): string {
  if (!hash) return '—';
  if (hash.length <= len * 2) return hash;
  return `${hash.slice(0, len)}…${hash.slice(-8)}`;
}

function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const idx = result.indexOf(',');
      resolve(idx >= 0 ? result.slice(idx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Failed to read selected file'));
    reader.readAsDataURL(file);
  });
}

export default function App() {
  const [tab, setTab] = useState<TabKey>('evidence');
  const [controls, setControls] = useState<ControlItem[]>([]);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [chainEntries, setChainEntries] = useState<HashChainEntry[]>([]);
  const [publicKey, setPublicKey] = useState<string>('');
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [controlFilter, setControlFilter] = useState<string>('');
  const [frameworkFilter, setFrameworkFilter] = useState<string>('ALL');

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<EvidenceRecord | null>(null);
  const [selectedPreview, setSelectedPreview] = useState<string | null>(null);
  const [selectedVerify, setSelectedVerify] = useState<SingleVerificationResult | null>(null);

  const [auditPackage, setAuditPackage] = useState<AuditPackage | null>(null);
  const [confirmInit, setConfirmInit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  // Ingest form state
  const [ingestMode, setIngestMode] = useState<IngestMode>('file');
  const [title, setTitle] = useState('');
  const [evidenceType, setEvidenceType] = useState('policy');
  const [selectedControls, setSelectedControls] = useState<string[]>(['A.5.1', 'CC6.1']);
  const [description, setDescription] = useState('');
  const [filename, setFilename] = useState('evidence.txt');
  const [fileContent, setFileContent] = useState('');
  const [fileBase64, setFileBase64] = useState<string | null>(null);
  const [metadataSource, setMetadataSource] = useState('metadata');
  const [metadataJson, setMetadataJson] = useState('{\n  "mfa_enabled": true,\n  "reviewed_by": "Security Team"\n}');

  const loadAll = useCallback(async (filterControl = controlFilter) => {
    try {
      const evQuery = filterControl ? `?control=${encodeURIComponent(filterControl)}` : '';
      const [ctrlRes, evRes, chainRes] = await Promise.all([
        fetch('/api/controls'),
        fetch(`/api/evidence${evQuery}`),
        fetch('/api/chain'),
      ]);
      if (!ctrlRes.ok || !evRes.ok || !chainRes.ok) {
        throw new Error('Failed to load EvidenceOps store data');
      }
      const ctrlData = (await ctrlRes.json()) as { controls: ControlItem[] };
      const evData = (await evRes.json()) as { evidence: EvidenceRecord[] };
      const chainData = (await chainRes.json()) as {
        public_key: string;
        chain: HashChainEntry[];
        verification: VerificationResult;
      };
      setControls(ctrlData.controls);
      setEvidence(evData.evidence);
      setPublicKey(chainData.public_key);
      setChainEntries(chainData.chain);
      setVerification(chainData.verification);

      setSelectedId((prev) => {
        if (prev && evData.evidence.some((e) => e.evidence_id === prev)) {
          return prev;
        }
        return evData.evidence.length > 0 ? evData.evidence[0].evidence_id : null;
      });
    } catch (err) {
      setNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Unable to reach server',
      });
    }
  }, [controlFilter]);

  useEffect(() => {
    void loadAll(controlFilter);
  }, [controlFilter, loadAll]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedDetail(null);
      setSelectedPreview(null);
      setSelectedVerify(null);
      return;
    }
    let cancelled = false;
    setSelectedVerify(null);
    void (async () => {
      try {
        const res = await fetch(`/api/evidence/${encodeURIComponent(selectedId)}`);
        if (!res.ok) return;
        const data = (await res.json()) as {
          evidence: EvidenceRecord;
          content_preview: string | null;
        };
        if (!cancelled) {
          setSelectedDetail(data.evidence);
          setSelectedPreview(data.content_preview);
        }
      } catch {
        // ignore transient fetch errors on selection switch
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  const handleVerifyStore = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await fetch('/api/verify');
      const data = (await res.json()) as VerificationResult;
      setVerification(data);
      setTab('verify');
      setNotice({
        kind: data.overall ? 'ok' : 'error',
        text: data.overall
          ? `Verification passed for ${data.count} evidence object(s).`
          : `Verification failed: ${data.details.join(', ')}`,
      });
    } catch {
      setNotice({ kind: 'error', text: 'Verification request failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifySingle = async (evidenceId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await fetch(`/api/verify/${encodeURIComponent(evidenceId)}`);
      const data = (await res.json()) as SingleVerificationResult;
      setSelectedVerify(data);
      const ok = Boolean(data.found && data.content_integrity && data.signature_valid);
      setNotice({
        kind: ok ? 'ok' : 'error',
        text: ok
          ? `Evidence ${evidenceId.slice(0, 8)} verified (SHA-256 + Ed25519).`
          : `Evidence ${evidenceId.slice(0, 8)} failed verification.`,
      });
    } catch {
      setNotice({ kind: 'error', text: 'Single-evidence verification failed.' });
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await fetch('/api/export');
      if (!res.ok) throw new Error('Export failed');
      const pkg = (await res.json()) as AuditPackage;
      setAuditPackage(pkg);
      setTab('verify');
      setNotice({
        kind: 'ok',
        text: `Audit package generated (${pkg.audit_report.evidence_count} evidence items, ${pkg.audit_report.controls_covered.length} controls covered).`,
      });
    } catch {
      setNotice({ kind: 'error', text: 'Failed to export audit package.' });
    } finally {
      setBusy(false);
    }
  };

  const handleInitStore = async () => {
    setBusy(true);
    setConfirmInit(false);
    setNotice(null);
    try {
      const res = await fetch('/api/init', { method: 'POST' });
      if (!res.ok) throw new Error('Init failed');
      const data = (await res.json()) as { public_key: string };
      setAuditPackage(null);
      setSelectedId(null);
      await loadAll('');
      setControlFilter('');
      setNotice({
        kind: 'ok',
        text: `Initialized new store with Ed25519 key ${shortHash(data.public_key, 10)}.`,
      });
    } catch {
      setNotice({ kind: 'error', text: 'Failed to initialize store.' });
    } finally {
      setBusy(false);
    }
  };

  const handleFilePick = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    if (!title) {
      setTitle(file.name.replace(/\.[^.]+$/, ''));
    }
    try {
      const b64 = await fileToBase64(file);
      setFileBase64(b64);
      if (file.type.startsWith('text/') || /\.(txt|json|csv|md|log|ya?ml|xml)$/i.test(file.name)) {
        const text = await file.text();
        setFileContent(text);
      } else {
        setFileContent(`[Binary file loaded: ${file.name} (${file.size} bytes)]`);
      }
    } catch {
      setNotice({ kind: 'error', text: 'Could not read selected file.' });
    }
  };

  const toggleControl = (id: string) => {
    setSelectedControls((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleIngest = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);

    if (selectedControls.length === 0) {
      setNotice({ kind: 'error', text: 'Select at least one SOC 2 or ISO 27001 control.' });
      return;
    }

    let payload: Record<string, unknown>;
    if (ingestMode === 'metadata') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(metadataJson);
      } catch {
        setNotice({ kind: 'error', text: 'Metadata payload must be valid JSON.' });
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setNotice({ kind: 'error', text: 'Metadata JSON must be an object.' });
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
      };
    } else {
      if (!fileBase64 && !fileContent.trim()) {
        setNotice({ kind: 'error', text: 'Choose a file or enter evidence content.' });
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
      };
    }

    setBusy(true);
    try {
      const res = await fetch('/api/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as EvidenceRecord & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Failed to ingest evidence');
      }
      setTitle('');
      setDescription('');
      setFileContent('');
      setFileBase64(null);
      setAuditPackage(null);
      await loadAll('');
      setControlFilter('');
      setSelectedId(data.evidence_id);
      setTab('evidence');
      setNotice({
        kind: 'ok',
        text: `Ingested "${data.title}" (chain hash ${shortHash(data.chain_hash, 8)}).`,
      });
    } catch (err) {
      setNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to ingest evidence',
      });
    } finally {
      setBusy(false);
    }
  };

  const filteredControls =
    frameworkFilter === 'ALL'
      ? controls
      : controls.filter((c) => c.framework === frameworkFilter || c.framework === 'BOTH');

  const controlCounts = new Map<string, number>();
  for (const item of evidence) {
    for (const cid of item.control_ids) {
      controlCounts.set(cid, (controlCounts.get(cid) ?? 0) + 1);
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/80">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-xl font-semibold tracking-tight text-white">EvidenceOps Relay</h1>
              {verification && (
                <span
                  className={`rounded border px-2 py-0.5 text-xs font-medium ${
                    verification.overall
                      ? 'border-emerald-700 bg-emerald-950/60 text-emerald-300'
                      : 'border-rose-700 bg-rose-950/60 text-rose-300'
                  }`}
                >
                  {verification.overall ? 'Chain Verified' : 'Integrity Issue'}
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              Cloud Dynasty × Infinity Dynasty — Beyond Boundaries. Beyond Time.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleVerifyStore()}
              className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50"
            >
              Verify Store
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleExport()}
              className="rounded border border-indigo-600 bg-indigo-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              Export Package
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => setConfirmInit(true)}
              className="rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-300 hover:border-rose-700 hover:text-rose-200 disabled:opacity-50"
            >
              Init Store
            </button>
          </div>
        </div>

        <div className="mx-auto max-w-6xl border-t border-slate-800/80 px-6">
          <nav className="flex gap-6 overflow-x-auto text-sm">
            {(
              [
                ['evidence', `Evidence Chain (${verification?.count ?? evidence.length})`],
                ['ingest', 'Ingest Evidence'],
                ['controls', `Controls Registry (${controls.length})`],
                ['verify', 'Verification & Export'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className={`border-b-2 px-1 py-3 whitespace-nowrap font-medium transition-colors ${
                  tab === key
                    ? 'border-indigo-400 text-indigo-300'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-6">
        {confirmInit && (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded border border-rose-800 bg-rose-950/40 px-4 py-3 text-sm text-rose-100">
            <span>
              Initialize a new store? This clears the current chain and generates a new Ed25519
              signing keypair.
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => void handleInitStore()}
                className="rounded bg-rose-700 px-3 py-1 text-xs font-medium text-white hover:bg-rose-600"
              >
                Confirm Init
              </button>
              <button
                type="button"
                onClick={() => setConfirmInit(false)}
                className="rounded border border-slate-700 bg-slate-900 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {notice && (
          <div
            className={`mb-4 flex items-center justify-between rounded border px-4 py-2.5 text-sm ${
              notice.kind === 'ok'
                ? 'border-emerald-800 bg-emerald-950/40 text-emerald-200'
                : 'border-rose-800 bg-rose-950/40 text-rose-200'
            }`}
          >
            <span>{notice.text}</span>
            <button
              type="button"
              onClick={() => setNotice(null)}
              className="ml-4 text-xs opacity-70 hover:opacity-100"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="mb-6 grid gap-3 sm:grid-cols-3">
          <div className="rounded border border-slate-800 bg-slate-900/60 px-4 py-3">
            <div className="text-xs text-slate-400">Evidence Objects</div>
            <div className="mt-1 text-lg font-semibold text-white">
              {verification?.count ?? evidence.length}
            </div>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/60 px-4 py-3">
            <div className="text-xs text-slate-400">Chain Tip (SHA-256)</div>
            <div className="mt-1 font-mono text-xs text-indigo-300" title={verification?.tip ?? ''}>
              {shortHash(verification?.tip)}
            </div>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/60 px-4 py-3">
            <div className="text-xs text-slate-400">Active Signer (Ed25519)</div>
            <div className="mt-1 font-mono text-xs text-slate-200" title={publicKey}>
              {shortHash(publicKey)}
            </div>
          </div>
        </div>

        {tab === 'evidence' && (
          <div className="grid gap-6 lg:grid-cols-12">
            <section className="lg:col-span-5">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-200">Evidence Objects</h2>
                <select
                  value={controlFilter}
                  onChange={(e) => setControlFilter(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
                >
                  <option value="">All controls</option>
                  {controls.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.id} ({c.framework})
                    </option>
                  ))}
                </select>
              </div>

              {evidence.length === 0 ? (
                <div className="rounded border border-dashed border-slate-700 bg-slate-900/40 p-6 text-center text-sm text-slate-400">
                  No evidence objects found. Ingest evidence from the Ingest tab.
                </div>
              ) : (
                <div className="space-y-2">
                  {evidence.map((item) => {
                    const active = item.evidence_id === selectedId;
                    return (
                      <button
                        key={item.evidence_id}
                        type="button"
                        onClick={() => setSelectedId(item.evidence_id)}
                        className={`w-full rounded border px-4 py-3 text-left transition-colors ${
                          active
                            ? 'border-indigo-500 bg-indigo-950/30'
                            : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-medium text-white">{item.title}</span>
                          <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                            {item.evidence_type}
                          </span>
                        </div>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {item.control_ids.map((cid) => (
                            <span
                              key={cid}
                              className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[11px] text-indigo-300"
                            >
                              {cid}
                            </span>
                          ))}
                        </div>
                        <div className="mt-2 font-mono text-[11px] text-slate-400">
                          {new Date(item.collected_at).toLocaleString()} · {shortHash(item.chain_hash, 8)}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </section>

            <section className="lg:col-span-7">
              {selectedDetail ? (
                <div className="rounded border border-slate-800 bg-slate-900/60 p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                    <div>
                      <h2 className="text-lg font-semibold text-white">{selectedDetail.title}</h2>
                      <p className="mt-1 text-sm text-slate-400">{selectedDetail.description}</p>
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleVerifySingle(selectedDetail.evidence_id)}
                      className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50"
                    >
                      Verify Object
                    </button>
                  </div>

                  {selectedVerify && (
                    <div
                      className={`mt-4 rounded border px-3 py-2 text-xs ${
                        selectedVerify.content_integrity && selectedVerify.signature_valid
                          ? 'border-emerald-800 bg-emerald-950/40 text-emerald-200'
                          : 'border-rose-800 bg-rose-950/40 text-rose-200'
                      }`}
                    >
                      Content Integrity: {String(selectedVerify.content_integrity)} · Signature Valid:{' '}
                      {String(selectedVerify.signature_valid)}
                    </div>
                  )}

                  <dl className="mt-4 grid gap-3 text-xs sm:grid-cols-2">
                    <div>
                      <dt className="text-slate-400">Evidence ID</dt>
                      <dd className="mt-0.5 break-all font-mono text-slate-200">
                        {selectedDetail.evidence_id}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Collector / Source</dt>
                      <dd className="mt-0.5 text-slate-200">
                        {selectedDetail.collector} — {selectedDetail.source}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Content Hash (SHA-256)</dt>
                      <dd className="mt-0.5 break-all font-mono text-indigo-300">
                        {selectedDetail.content_hash}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Chain Hash</dt>
                      <dd className="mt-0.5 break-all font-mono text-indigo-300">
                        {selectedDetail.chain_hash ?? '—'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Previous Chain Hash</dt>
                      <dd className="mt-0.5 break-all font-mono text-slate-300">
                        {selectedDetail.previous_chain_hash ?? 'Genesis (0x00…00)'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Size / Version</dt>
                      <dd className="mt-0.5 text-slate-200">
                        {selectedDetail.content_size} bytes · v{selectedDetail.version}
                      </dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="text-slate-400">Ed25519 Public Key</dt>
                      <dd className="mt-0.5 break-all font-mono text-slate-300">
                        {selectedDetail.public_key ?? '—'}
                      </dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="text-slate-400">Ed25519 Signature</dt>
                      <dd className="mt-0.5 break-all font-mono text-slate-400">
                        {selectedDetail.signature ?? '—'}
                      </dd>
                    </div>
                  </dl>

                  <div className="mt-5">
                    <h3 className="mb-2 text-xs font-medium text-slate-400">Stored Content Preview</h3>
                    <pre className="max-h-72 overflow-auto rounded border border-slate-800 bg-slate-950 p-3 font-mono text-xs whitespace-pre-wrap text-slate-200">
                      {selectedPreview ?? 'Binary content stored (not previewable as UTF-8 text).'}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="rounded border border-dashed border-slate-800 bg-slate-900/30 p-8 text-center text-sm text-slate-400">
                  Select an evidence object to inspect hashes, signature, and stored content.
                </div>
              )}
            </section>
          </div>
        )}

        {tab === 'ingest' && (
          <form
            onSubmit={(e) => void handleIngest(e)}
            className="mx-auto max-w-3xl rounded border border-slate-800 bg-slate-900/60 p-6"
          >
            <div className="mb-5 flex items-center justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <h2 className="text-base font-semibold text-white">Ingest Evidence</h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Hash with SHA-256, append to the hash chain, and sign with Ed25519.
                </p>
              </div>
              <div className="flex rounded border border-slate-700 bg-slate-950 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setIngestMode('file')}
                  className={`rounded px-3 py-1 font-medium ${
                    ingestMode === 'file' ? 'bg-indigo-600 text-white' : 'text-slate-400'
                  }`}
                >
                  FileCollector
                </button>
                <button
                  type="button"
                  onClick={() => setIngestMode('metadata')}
                  className={`rounded px-3 py-1 font-medium ${
                    ingestMode === 'metadata' ? 'bg-indigo-600 text-white' : 'text-slate-400'
                  }`}
                >
                  MetadataCollector
                </button>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block text-sm">
                <span className="text-xs font-medium text-slate-300">Title</span>
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Information Security Policy v2"
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </label>

              <label className="block text-sm">
                <span className="text-xs font-medium text-slate-300">Evidence Type</span>
                <input
                  type="text"
                  required
                  value={evidenceType}
                  onChange={(e) => setEvidenceType(e.target.value)}
                  placeholder="policy, access_review, change_request, log"
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </label>
            </div>

            <label className="mt-4 block text-sm">
              <span className="text-xs font-medium text-slate-300">Description</span>
              <input
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Optional summary for auditors"
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </label>

            <div className="mt-4">
              <span className="text-xs font-medium text-slate-300">Control IDs</span>
              <div className="mt-2 flex flex-wrap gap-2">
                {controls.map((c) => {
                  const active = selectedControls.includes(c.id);
                  return (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => toggleControl(c.id)}
                      title={c.title}
                      className={`rounded border px-2.5 py-1 font-mono text-xs transition-colors ${
                        active
                          ? 'border-indigo-500 bg-indigo-600/20 text-indigo-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400 hover:border-slate-600'
                      }`}
                    >
                      {c.id}
                    </button>
                  );
                })}
              </div>
            </div>

            {ingestMode === 'file' ? (
              <div className="mt-5 space-y-3">
                <div className="flex flex-wrap items-center gap-3">
                  <label className="cursor-pointer rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700">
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
                    placeholder="filename.txt"
                    className="rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200"
                  />
                </div>
                <textarea
                  rows={7}
                  value={fileContent}
                  onChange={(e) => {
                    setFileContent(e.target.value);
                    setFileBase64(null);
                  }}
                  placeholder="Paste evidence file text or select a local file above..."
                  className="w-full rounded border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            ) : (
              <div className="mt-5 space-y-3">
                <label className="block text-sm">
                  <span className="text-xs font-medium text-slate-300">Source</span>
                  <input
                    type="text"
                    value={metadataSource}
                    onChange={(e) => setMetadataSource(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white"
                  />
                </label>
                <label className="block text-sm">
                  <span className="text-xs font-medium text-slate-300">JSON Snapshot</span>
                  <textarea
                    rows={7}
                    value={metadataJson}
                    onChange={(e) => setMetadataJson(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                  />
                </label>
              </div>
            )}

            <div className="mt-6 flex justify-end">
              <button
                type="submit"
                disabled={busy}
                className="rounded bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                Ingest &amp; Sign Evidence
              </button>
            </div>
          </form>
        )}

        {tab === 'controls' && (
          <div className="rounded border border-slate-800 bg-slate-900/60">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-3">
              <h2 className="text-sm font-semibold text-white">SOC 2 &amp; ISO 27001 Control Registry</h2>
              <div className="flex gap-1 text-xs">
                {['ALL', 'SOC2', 'ISO27001'].map((fw) => (
                  <button
                    key={fw}
                    type="button"
                    onClick={() => setFrameworkFilter(fw)}
                    className={`rounded border px-2.5 py-1 ${
                      frameworkFilter === fw
                        ? 'border-indigo-500 bg-indigo-600/20 text-indigo-200'
                        : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {fw}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                  <tr>
                    <th className="px-5 py-3 font-medium">Control</th>
                    <th className="px-5 py-3 font-medium">Framework</th>
                    <th className="px-5 py-3 font-medium">Title &amp; Description</th>
                    <th className="px-5 py-3 font-medium">Evidence Types</th>
                    <th className="px-5 py-3 font-medium text-right">Linked</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {filteredControls.map((c) => {
                    const count = controlCounts.get(c.id) ?? 0;
                    return (
                      <tr key={c.id} className="hover:bg-slate-800/30">
                        <td className="px-5 py-3 font-mono text-xs font-medium text-indigo-300">
                          {c.id}
                        </td>
                        <td className="px-5 py-3 text-xs text-slate-300">{c.framework}</td>
                        <td className="px-5 py-3">
                          <div className="font-medium text-white">{c.title}</div>
                          <div className="mt-0.5 text-xs text-slate-400">{c.description}</div>
                        </td>
                        <td className="px-5 py-3 font-mono text-[11px] text-slate-400">
                          {c.evidence_types.join(', ')}
                        </td>
                        <td className="px-5 py-3 text-right">
                          {count > 0 ? (
                            <button
                              type="button"
                              onClick={() => {
                                setControlFilter(c.id);
                                setTab('evidence');
                              }}
                              className="rounded border border-emerald-700 bg-emerald-950/50 px-2 py-0.5 text-xs font-medium text-emerald-300 hover:bg-emerald-900/50"
                            >
                              {count} item{count === 1 ? '' : 's'}
                            </button>
                          ) : (
                            <span className="text-xs text-slate-500">0</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'verify' && (
          <div className="space-y-6">
            <div className="rounded border border-slate-800 bg-slate-900/60 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
                <h2 className="text-base font-semibold text-white">Store Verification Report</h2>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleVerifyStore()}
                    className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
                  >
                    Re-run Verify
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleExport()}
                    className="rounded bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
                  >
                    Build Audit Package
                  </button>
                </div>
              </div>

              {verification && (
                <div className="mt-4 grid gap-3 sm:grid-cols-4">
                  {[
                    ['Overall', verification.overall],
                    ['Chain Integrity', verification.chain_integrity],
                    ['Signatures Valid', verification.signatures_valid],
                    ['Content Integrity', verification.content_integrity],
                  ].map(([label, ok]) => (
                    <div
                      key={String(label)}
                      className={`rounded border px-3 py-2 text-xs ${
                        ok
                          ? 'border-emerald-800 bg-emerald-950/30 text-emerald-200'
                          : 'border-rose-800 bg-rose-950/30 text-rose-200'
                      }`}
                    >
                      <div className="opacity-75">{String(label)}</div>
                      <div className="mt-0.5 font-mono text-sm font-semibold">
                        {ok ? 'PASS' : 'FAIL'}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {verification && (
                <pre className="mt-4 overflow-auto rounded border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
                  {JSON.stringify(verification, null, 2)}
                </pre>
              )}
            </div>

            {auditPackage && (
              <div className="rounded border border-slate-800 bg-slate-900/60 p-5">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
                  <div>
                    <h2 className="text-base font-semibold text-white">Exported Audit Package</h2>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Generated {new Date(auditPackage.audit_report.generated_at).toLocaleString()}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => downloadJson('audit_report.json', auditPackage.audit_report)}
                      className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-100 hover:bg-slate-700"
                    >
                      Download audit_report.json
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadJson('chain.json', auditPackage.chain)}
                      className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-100 hover:bg-slate-700"
                    >
                      Download chain.json
                    </button>
                  </div>
                </div>
                <pre className="mt-4 max-h-64 overflow-auto rounded border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
                  {JSON.stringify(auditPackage.audit_report, null, 2)}
                </pre>
              </div>
            )}

            <div className="rounded border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="mb-3 text-base font-semibold text-white">
                Append-Only Hash Chain ({chainEntries.length})
              </h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-4 font-medium">#</th>
                      <th className="py-2 pr-4 font-medium">Timestamp</th>
                      <th className="py-2 pr-4 font-medium">Previous Hash</th>
                      <th className="py-2 pr-4 font-medium">Payload Hash</th>
                      <th className="py-2 font-medium">Chain Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 text-slate-300">
                    {chainEntries.map((entry) => (
                      <tr key={entry.chain_hash}>
                        <td className="py-2 pr-4 text-slate-400">{entry.index}</td>
                        <td className="py-2 pr-4 whitespace-nowrap">
                          {new Date(entry.timestamp).toLocaleString()}
                        </td>
                        <td className="py-2 pr-4" title={entry.prev_hash}>
                          {shortHash(entry.prev_hash, 8)}
                        </td>
                        <td className="py-2 pr-4" title={entry.payload_hash}>
                          {shortHash(entry.payload_hash, 8)}
                        </td>
                        <td className="py-2 text-indigo-300" title={entry.chain_hash}>
                          {shortHash(entry.chain_hash, 8)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
