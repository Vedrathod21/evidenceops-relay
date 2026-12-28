import { useCallback, useEffect, useState } from 'react';
import AlertsView from './components/AlertsView.tsx';
import AuditsView from './components/AuditsView.tsx';
import CloudDynastyMark from './components/CloudDynastyMark.tsx';
import CollectModal, { type CollectContext } from './components/CollectModal.tsx';
import CollectorsView from './components/CollectorsView.tsx';
import ControlMatrixView from './components/ControlMatrixView.tsx';
import EvidenceLifecyclePanel from './components/EvidenceLifecyclePanel.tsx';
import KeysSecurityView from './components/KeysSecurityView.tsx';
import RelayRequestsView from './components/RelayRequestsView.tsx';
import RiskRegisterView from './components/RiskRegisterView.tsx';
import VerifierView from './components/VerifierView.tsx';
import type {
  ActivityEvent,
  AuditEngagement,
  CollectorPluginMeta,
  CollectorRunRecord,
  ComplianceAlert,
  ControlMatrixRow,
  EvidenceLifecycleRecord,
  EvidenceLineage,
  EvidenceRecord,
  HashChainEntry,
  OverviewData,
  PublicKeyRecord,
  RelayRequest,
  RiskItem,
  SingleVerificationResult,
  VerificationResult,
} from './types.ts';
import {
  downloadFile,
  downloadJson,
  escapeCsvCell,
  formatBytes,
  formatDate,
  formatDateTime,
  shortHash,
} from './utils.ts';

type ViewKey =
  | 'overview'
  | 'alerts'
  | 'requests'
  | 'collectors'
  | 'ledger'
  | 'matrix'
  | 'risks'
  | 'audits'
  | 'security'
  | 'verifier';

const VIEW_TITLES: Record<ViewKey, string> = {
  overview: 'Overview',
  alerts: 'Compliance Alerts',
  requests: 'Relay Requests',
  collectors: 'Collectors',
  ledger: 'Evidence Ledger',
  matrix: 'Control Matrix',
  risks: 'Risk Register',
  audits: 'Audit Engagements',
  security: 'Keys & Activity',
  verifier: 'Verifier & Export',
};

export default function App() {
  const [view, setView] = useState<ViewKey>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('evidenceops-theme') !== 'light';
    } catch {
      return true;
    }
  });

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [matrix, setMatrix] = useState<ControlMatrixRow[]>([]);
  const [requests, setRequests] = useState<RelayRequest[]>([]);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [risks, setRisks] = useState<RiskItem[]>([]);
  const [audits, setAudits] = useState<AuditEngagement[]>([]);
  const [collectors, setCollectors] = useState<CollectorPluginMeta[]>([]);
  const [collectorRuns, setCollectorRuns] = useState<CollectorRunRecord[]>([]);
  const [alerts, setAlerts] = useState<ComplianceAlert[]>([]);
  const [keys, setKeys] = useState<PublicKeyRecord[]>([]);
  const [activeKeyId, setActiveKeyId] = useState<string | null>(null);
  const [activityEvents, setActivityEvents] = useState<ActivityEvent[]>([]);
  const [activityIntegrity, setActivityIntegrity] = useState<{
    valid: boolean;
    count: number;
    broken_at_index: number | null;
  }>({ valid: true, count: 0, broken_at_index: null });
  const [chainEntries, setChainEntries] = useState<HashChainEntry[]>([]);
  const [publicKey, setPublicKey] = useState('');
  const [verification, setVerification] = useState<VerificationResult | null>(null);

  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  // Evidence Ledger state
  const [ledgerControlFilter, setLedgerControlFilter] = useState('');
  const [ledgerCollectorFilter, setLedgerCollectorFilter] = useState('');
  const [ledgerSearch, setLedgerSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<EvidenceRecord | null>(null);
  const [selectedLifecycle, setSelectedLifecycle] = useState<EvidenceLifecycleRecord | null>(null);
  const [selectedPreview, setSelectedPreview] = useState<string | null>(null);
  const [selectedLineage, setSelectedLineage] = useState<EvidenceLineage | null>(null);
  const [selectedDuplicates, setSelectedDuplicates] = useState<
    Array<{ evidence_id: string; title: string; version: string }>
  >([]);
  const [selectedVerify, setSelectedVerify] = useState<SingleVerificationResult | null>(null);

  // Universal Collect Modal state
  const [collectContext, setCollectContext] = useState<CollectContext | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      localStorage.setItem('evidenceops-theme', darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage errors
    }
  }, [darkMode]);

  const notify = useCallback((kind: 'ok' | 'error', text: string) => {
    setNotice({ kind, text });
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [
        ovRes,
        matRes,
        reqRes,
        evRes,
        chainRes,
        riskRes,
        audRes,
        keyRes,
        actRes,
        colRes,
        colRunsRes,
        alertRes,
      ] = await Promise.all([
        fetch('/api/overview'),
        fetch('/api/matrix'),
        fetch('/api/requests'),
        fetch('/api/evidence'),
        fetch('/api/chain'),
        fetch('/api/risks'),
        fetch('/api/audits'),
        fetch('/api/keys'),
        fetch('/api/activity'),
        fetch('/api/v1/collectors'),
        fetch('/api/v1/collectors/runs'),
        fetch('/api/v1/alerts'),
      ]);
      const readError = async (res: Response, path: string): Promise<string> => {
        try {
          const data = (await res.json()) as { error?: string; detail?: string };
          const msg = [data.error, data.detail].filter(Boolean).join(': ');
          return `${path} (${res.status}${msg ? ` — ${msg}` : ''})`;
        } catch {
          return `${path} (${res.status})`;
        }
      };

      const requiredChecks: Array<[Response, string]> = [
        [ovRes, '/api/overview'],
        [matRes, '/api/matrix'],
        [reqRes, '/api/requests'],
        [evRes, '/api/evidence'],
        [chainRes, '/api/chain'],
      ];
      const failedRequired = requiredChecks.find(([res]) => !res.ok);
      if (failedRequired) {
        const detail = await readError(failedRequired[0], failedRequired[1]);
        throw new Error(`Unable to load EvidenceOps workspace data: ${detail}.`);
      }

      const ovData = (await ovRes.json()) as OverviewData;
      const matData = (await matRes.json()) as { matrix: ControlMatrixRow[] };
      const reqData = (await reqRes.json()) as { requests: RelayRequest[] };
      const evData = (await evRes.json()) as { evidence: EvidenceRecord[] };
      const chainData = (await chainRes.json()) as {
        public_key: string;
        chain: HashChainEntry[];
        verification: VerificationResult;
      };
      const riskData = riskRes.ok
        ? ((await riskRes.json()) as { risks: RiskItem[] })
        : { risks: [] };
      const audData = audRes.ok
        ? ((await audRes.json()) as { audits: AuditEngagement[] })
        : { audits: [] };
      const keyData = keyRes.ok
        ? ((await keyRes.json()) as {
            active_key_id: string | null;
            keys: PublicKeyRecord[];
          })
        : { active_key_id: null, keys: [] };
      const actData = actRes.ok
        ? ((await actRes.json()) as {
            integrity: { valid: boolean; count: number; broken_at_index: number | null };
            events: ActivityEvent[];
          })
        : { integrity: { valid: true, count: 0, broken_at_index: null }, events: [] };
      const colData = colRes.ok
        ? ((await colRes.json()) as { collectors: CollectorPluginMeta[] })
        : { collectors: [] };
      const colRunsData = colRunsRes.ok
        ? ((await colRunsRes.json()) as { runs: CollectorRunRecord[] })
        : { runs: [] };
      const alertData = alertRes.ok
        ? ((await alertRes.json()) as { alerts: ComplianceAlert[] })
        : { alerts: [] };

      setOverview(ovData);
      setMatrix(matData.matrix);
      setRequests(reqData.requests);
      setEvidence(evData.evidence);
      setChainEntries(chainData.chain);
      setPublicKey(chainData.public_key);
      setVerification(chainData.verification);
      setRisks(riskData.risks ?? []);
      setAudits(audData.audits ?? []);
      setCollectors(colData.collectors ?? []);
      setCollectorRuns(colRunsData.runs ?? []);
      setAlerts(alertData.alerts ?? []);
      setKeys(keyData.keys ?? []);
      setActiveKeyId(keyData.active_key_id ?? null);
      setActivityEvents(actData.events ?? []);
      setActivityIntegrity(actData.integrity);

      setSelectedId((prev) => {
        if (prev && evData.evidence.some((e) => e.evidence_id === prev)) return prev;
        return evData.evidence.length > 0
          ? evData.evidence[evData.evidence.length - 1].evidence_id
          : null;
      });
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Unable to reach server.');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedDetail(null);
      setSelectedLifecycle(null);
      setSelectedPreview(null);
      setSelectedLineage(null);
      setSelectedDuplicates([]);
      setSelectedVerify(null);
      return;
    }
    let cancelled = false;
    setSelectedVerify(null);
    void (async () => {
      try {
        const res = await fetch(`/api/v1/evidence/${encodeURIComponent(selectedId)}`);
        if (!res.ok) return;
        const data = (await res.json()) as {
          evidence: EvidenceRecord;
          lifecycle?: EvidenceLifecycleRecord;
          content_preview: string | null;
          lineage: EvidenceLineage;
          duplicates: Array<{ evidence_id: string; title: string; version: string }>;
        };
        if (!cancelled) {
          setSelectedDetail(data.evidence);
          setSelectedLifecycle(data.lifecycle ?? null);
          setSelectedPreview(data.content_preview);
          setSelectedLineage(data.lineage);
          setSelectedDuplicates(data.duplicates ?? []);
        }
      } catch {
        // ignore transient errors when switching selection
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  const handleRunVerify = async () => {
    try {
      const res = await fetch('/api/verify');
      const data = (await res.json()) as VerificationResult;
      setVerification(data);
      await refreshAll();
      notify(
        data.overall ? 'ok' : 'error',
        data.overall
          ? `Verified ${data.count} evidence object(s), chain links, signatures, and Merkle root.`
          : `Integrity issue detected: ${data.details.join(', ')}`,
      );
    } catch {
      notify('error', 'Verification request failed.');
    }
  };

  const handleVerifySingle = async (evidenceId: string) => {
    try {
      const res = await fetch(`/api/verify/${encodeURIComponent(evidenceId)}`);
      const data = (await res.json()) as SingleVerificationResult;
      setSelectedVerify(data);
      const ok = Boolean(data.found && data.content_integrity && data.signature_valid);
      notify(
        ok ? 'ok' : 'error',
        ok
          ? 'Artifact content SHA-256 and Ed25519 signature verified.'
          : 'Artifact failed cryptographic verification.',
      );
    } catch {
      notify('error', 'Verification failed.');
    }
  };

  const handleDownloadMerkleProof = async (evidenceId: string) => {
    try {
      const res = await fetch(`/api/v1/verify/${encodeURIComponent(evidenceId)}/proof`);
      const data = (await res.json()) as Record<string, unknown> & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Could not export Merkle proof');
      downloadJson(`merkle_proof_${evidenceId.slice(0, 8)}.json`, data);
      notify('ok', 'Merkle inclusion proof JSON downloaded for independent verification.');
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Merkle proof export failed.');
    }
  };

  const handleResetStore = async () => {
    setConfirmReset(false);
    try {
      const res = await fetch('/api/init', { method: 'POST' });
      if (!res.ok) throw new Error('Reset failed');
      setSelectedId(null);
      setLedgerControlFilter('');
      await refreshAll();
      notify('ok', 'Store initialized with a rotated Ed25519 signing key and empty chain.');
    } catch {
      notify('error', 'Failed to reset store.');
    }
  };

  const handleCollectSuccess = async (created: EvidenceRecord) => {
    const fulfilledRequest = Boolean(collectContext?.request);
    setCollectContext(null);
    await refreshAll();
    setSelectedId(created.evidence_id);
    setView('ledger');
    notify(
      'ok',
      fulfilledRequest
        ? `Request fulfilled and signed as "${created.title}" (v${created.version}).`
        : `Collected and signed "${created.title}" (v${created.version}).`,
    );
  };

  const handleExportLedgerCsv = () => {
    const header = [
      'Evidence ID',
      'Title',
      'Version',
      'Type',
      'Controls',
      'Collector',
      'Source',
      'Collected At',
      'SHA-256 Content Hash',
      'Chain Hash',
    ];
    const rows = filteredEvidence.map((item) => [
      item.evidence_id,
      item.title,
      item.version,
      item.evidence_type,
      item.control_ids.join('; '),
      item.collector,
      item.source,
      item.collected_at,
      item.content_hash,
      item.chain_hash ?? '',
    ]);
    const csv = [header, ...rows].map((r) => r.map(escapeCsvCell).join(',')).join('\n');
    downloadFile('evidenceops_ledger.csv', csv, 'text/csv');
  };

  const filteredEvidence = [...evidence].reverse().filter((item) => {
    if (ledgerControlFilter && !item.control_ids.includes(ledgerControlFilter)) return false;
    if (ledgerCollectorFilter && item.collector !== ledgerCollectorFilter) return false;
    if (ledgerSearch.trim()) {
      const q = ledgerSearch.toLowerCase();
      return (
        item.title.toLowerCase().includes(q) ||
        item.evidence_type.toLowerCase().includes(q) ||
        item.source.toLowerCase().includes(q) ||
        item.control_ids.some((c) => c.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const collectorOptions = Array.from(new Set(evidence.map((e) => e.collector))).sort();
  const openRequestsCount = requests.filter((r) => r.status === 'open').length;
  const activeAlertsCount = alerts.filter((a) => !a.acknowledged).length;

  const navItems: Array<{ key: ViewKey; label: string; count?: number }> = [
    { key: 'overview', label: 'Overview' },
    { key: 'alerts', label: 'Alerts & Report', count: activeAlertsCount },
    { key: 'requests', label: 'Relay Requests', count: openRequestsCount },
    { key: 'collectors', label: 'Collectors', count: collectors.length },
    { key: 'ledger', label: 'Evidence Ledger', count: evidence.length },
    { key: 'matrix', label: 'Control Matrix', count: matrix.length },
    { key: 'risks', label: 'Risk Register', count: risks.length },
    { key: 'audits', label: 'Audit Engagements', count: audits.length },
    { key: 'security', label: 'Keys & Activity', count: keys.length },
    { key: 'verifier', label: 'Verifier & Export' },
  ];

  const selectView = (next: ViewKey) => {
    setView(next);
    setMobileNavOpen(false);
  };

  return (
    <div className="cd-canvas min-h-screen bg-[#F4F3EF] dark:bg-[#030509] text-[#080F1D] dark:text-[#F4F3EF] lg:flex">
      {/* Sidebar — Midnight Glass */}
      <aside
        className={`no-print fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 dark:border-slate-800/90 bg-[#F4F3EF]/95 dark:bg-[#080F1D]/92 backdrop-blur-md transition-transform duration-150 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-[68px] items-center justify-between border-b border-slate-200 dark:border-slate-800/90 px-5">
          <button
            type="button"
            onClick={() => selectView('overview')}
            className="flex items-center gap-2.5 text-left text-[#080F1D] dark:text-[#D9E0E8] whitespace-nowrap shrink-0"
          >
            <CloudDynastyMark className="h-7 w-7 shrink-0 text-[#080F1D] dark:text-[#D9E0E8]" />
            <span
              className="text-xl font-semibold tracking-wide"
              style={{ fontFamily: 'var(--cd-heading)' }}
            >
              EvidenceOps Relay
            </span>
          </button>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="text-xs text-slate-500 dark:text-slate-400 lg:hidden"
          >
            Close
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 px-3 py-5" aria-label="Primary navigation">
          {navItems.map((item) => {
            const active = view === item.key;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => selectView(item.key)}
                className={`group flex w-full items-center justify-between rounded-[10px] px-3 py-2 text-left text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#EAE8E1] dark:bg-[#101827] text-[#1E3A5F] dark:text-[#C8A96B]'
                    : 'text-slate-600 dark:text-[#929CAB] hover:bg-[#EAE8E1]/60 dark:hover:bg-[#101827]/70 hover:text-[#080F1D] dark:hover:text-[#F4F3EF]'
                }`}
              >
                <span className={active ? 'border-b border-[#C8A96B]/70 pb-0.5' : ''}>
                  {item.label}
                </span>
                {typeof item.count === 'number' && (
                  <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-[#929CAB]">
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="space-y-3 border-t border-slate-200 dark:border-slate-800/90 px-5 py-4">
          <div className="text-xs text-slate-600 dark:text-[#929CAB]">
            <div className="font-medium text-[#080F1D] dark:text-[#D9E0E8]">Chain Integrity</div>
            <div
              className={`mt-0.5 font-medium ${
                verification?.overall
                  ? 'text-emerald-700 dark:text-[#C8A96B]'
                  : 'text-red-700 dark:text-red-400'
              }`}
            >
              {verification ? (verification.overall ? 'Verified & Intact' : 'Integrity Issue') : 'Checking…'}
            </div>
            <div className="mt-1 font-mono text-[11px] text-slate-500 dark:text-[#929CAB]">
              Tip {shortHash(verification?.tip, 6, 4)}
            </div>
          </div>

          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            className="cd-btn-outline w-full rounded-[10px] bg-white/70 dark:bg-[#101827] px-3 py-1.5 text-left text-xs text-[#080F1D] dark:text-[#D9E0E8]"
          >
            {darkMode ? 'Enter Light Realm' : 'Enter Celestial Dark'}
          </button>

          <button
            type="button"
            onClick={() => setConfirmReset(true)}
            className="w-full rounded-[10px] border border-slate-200 dark:border-slate-800 bg-transparent px-3 py-1.5 text-left text-xs text-slate-600 dark:text-[#929CAB] hover:border-red-300 hover:text-red-700 dark:hover:border-red-800 dark:hover:text-red-400 transition-colors"
          >
            Initialize New Store
          </button>
        </div>
      </aside>

      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-[#030509]/70 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="no-print sticky top-0 z-20 flex h-[68px] items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800/90 bg-[#F4F3EF]/85 dark:bg-[#080F1D]/80 backdrop-blur-md px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="cd-btn-outline rounded-[10px] px-2.5 py-1 text-xs font-medium text-[#080F1D] dark:text-[#D9E0E8] lg:hidden whitespace-nowrap"
            >
              Menu
            </button>
            <div className="flex items-baseline gap-2.5 truncate">
              <span className="hidden text-xs font-medium text-slate-500 dark:text-[#929CAB] sm:inline">
                Cloud Dynasty
              </span>
              <span className="hidden text-slate-300 dark:text-slate-700 sm:inline">/</span>
              <h1
                className="truncate text-2xl font-semibold tracking-wide text-[#080F1D] dark:text-[#F4F3EF]"
                style={{ fontFamily: 'var(--cd-heading)' }}
              >
                {VIEW_TITLES[view]}
              </h1>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => {
                void handleRunVerify();
                setView('verifier');
              }}
              className="cd-btn-outline hidden rounded-[10px] bg-white/60 dark:bg-[#101827]/80 px-4 py-2 text-xs font-medium text-[#080F1D] dark:text-[#D9E0E8] sm:inline-flex whitespace-nowrap shrink-0"
            >
              Verify Chain
            </button>
            <button
              type="button"
              onClick={() => setCollectContext({})}
              className="cd-btn-primary rounded-[10px] px-4 py-2 text-xs font-medium whitespace-nowrap shrink-0"
            >
              Collect Evidence
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1280px] flex-1 px-6 py-7">
          {confirmReset && (
            <div className="no-print mb-5 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-5 py-3 text-sm text-red-800 dark:text-red-200">
              <span>
                Initialize a new store? This clears the current chain, requests, risks, audits, and
                rotates to a fresh Ed25519 signing key.
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => void handleResetStore()}
                  className="rounded-md bg-red-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-800"
                >
                  Confirm Reset
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmReset(false)}
                  className="rounded-md border border-red-200 dark:border-red-800 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  Cancel
                </button>
              </div>
            </div>
          )}

          {notice && (
            <div
              className={`no-print mb-5 flex items-center justify-between gap-4 rounded-lg border px-4 py-2.5 text-sm ${
                notice.kind === 'ok'
                  ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-200'
                  : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-200'
              }`}
            >
              <span>{notice.text}</span>
              <button
                type="button"
                onClick={() => setNotice(null)}
                className="text-xs font-medium opacity-70 hover:opacity-100 whitespace-nowrap"
              >
                Dismiss
              </button>
            </div>
          )}

          {loading ? (
            <div className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-4">
                {[0, 1, 2, 3].map((i) => (
                  <div
                    key={i}
                    className="h-24 animate-pulse rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900"
                  />
                ))}
              </div>
              <div className="h-64 animate-pulse rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900" />
            </div>
          ) : view === 'overview' && overview ? (
            <div className="cd-view-enter space-y-6">
              <section className="rounded-[14px] border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-[#080F1D]/85 px-7 py-6 backdrop-blur-sm">
                <div className="flex flex-wrap items-end justify-between gap-6 border-b border-slate-200 dark:border-slate-800/80 pb-5">
                  <div className="max-w-2xl">
                    <p className="text-xs font-medium text-slate-500 dark:text-[#C8A96B]">
                      Cloud Dynasty · Sovereign Compliance Vault
                    </p>
                    <h2
                      className="mt-1 text-4xl font-semibold tracking-tight text-[#080F1D] dark:text-[#F4F3EF]"
                      style={{ fontFamily: 'var(--cd-heading)' }}
                    >
                      We were never made to fit the sky.
                    </h2>
                    <p className="mt-1.5 text-sm italic text-slate-600 dark:text-[#D9E0E8]">
                      Immutable, cryptographically signed SOC 2 and ISO 27001 evidence — built on
                      vision, preserved beyond time.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setView('verifier')}
                    className="cd-btn-outline rounded-[10px] bg-white/70 dark:bg-[#101827] px-4 py-2 text-xs font-medium text-[#080F1D] dark:text-[#D9E0E8] whitespace-nowrap shrink-0"
                  >
                    Open Verifier
                  </button>
                </div>

                <div className="grid divide-y divide-slate-200 dark:divide-slate-800/80 pt-1 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
                  <div className="px-5 py-5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">Controls Covered</div>
                    <div className="mt-1.5 flex items-baseline gap-1.5">
                      <span className="text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                        {overview.coverage.covered}
                      </span>
                      <span className="text-sm tabular-nums text-slate-400">
                        / {overview.coverage.total_controls}
                      </span>
                    </div>
                    <div className="mt-1 text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      SOC 2 {overview.coverage.soc2_covered}/{overview.coverage.soc2_total} · ISO{' '}
                      {overview.coverage.iso_covered}/{overview.coverage.iso_total}
                    </div>
                  </div>

                  <div className="px-5 py-5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">Evidence Gaps</div>
                    <div className="mt-1.5 text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                      {overview.coverage.missing}
                    </div>
                    <div className="mt-1 text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      {overview.coverage.aging} aging
                    </div>
                  </div>

                  <div className="px-5 py-5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">Open Risks</div>
                    <div className="mt-1.5 text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                      {overview.risk_summary.total}
                    </div>
                    <button
                      type="button"
                      onClick={() => setView('risks')}
                      className="mt-1 text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline tabular-nums"
                    >
                      {overview.risk_summary.high_or_critical} high/critical
                    </button>
                  </div>

                  <div className="px-5 py-5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">Audit Findings</div>
                    <div className="mt-1.5 text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                      {overview.audit_summary.open_findings}
                    </div>
                    <button
                      type="button"
                      onClick={() => setView('audits')}
                      className="mt-1 text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline tabular-nums"
                    >
                      {overview.audit_summary.engagements} engagement
                      {overview.audit_summary.engagements === 1 ? '' : 's'}
                    </button>
                  </div>

                  <div className="px-5 py-5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">Chain Proof</div>
                    <div
                      className={`mt-1.5 text-2xl font-semibold ${
                        overview.verification.overall
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-red-700 dark:text-red-400'
                      }`}
                    >
                      {overview.verification.overall ? 'Verified' : 'Failed'}
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      Merkle {shortHash(overview.verification.merkle_root, 6, 4)}
                    </div>
                  </div>
                </div>
              </section>

              <div className="grid gap-6 lg:grid-cols-12">
                <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 lg:col-span-7">
                  <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                        Pending Owner Requests
                      </h2>
                      <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                        Structured raw exports requested from control owners (no screenshot chasing).
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setView('requests')}
                      className="text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline whitespace-nowrap"
                    >
                      View all
                    </button>
                  </div>
                  {overview.open_requests.length === 0 ? (
                    <div className="px-6 py-8 text-center text-sm text-slate-500 dark:text-slate-400">
                      All collection requests fulfilled.
                    </div>
                  ) : (
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                      {overview.open_requests.map((req) => (
                        <li
                          key={req.request_id}
                          className="flex flex-wrap items-center justify-between gap-4 px-6 py-4"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-sm font-medium text-slate-900 dark:text-white">
                              {req.title}
                            </div>
                            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                              <span className="font-mono text-[#1E3A5F] dark:text-sky-400">
                                {req.control_ids.join(', ')}
                              </span>
                              <span className="mx-1.5">·</span>
                              <span>{req.owner}</span>
                              <span className="mx-1.5">·</span>
                              <span className="tabular-nums">Due {formatDate(req.due_date)}</span>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => setCollectContext({ request: req })}
                            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                          >
                            Fulfill
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 lg:col-span-5">
                  <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-6 py-4">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                        Gap Recommendations
                      </h2>
                      <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                        Local deterministic check · human review required.
                      </p>
                    </div>
                  </div>
                  {overview.gap_recommendations.length === 0 ? (
                    <div className="px-6 py-8 text-center text-sm text-emerald-700 dark:text-emerald-400">
                      All controls have current signed evidence.
                    </div>
                  ) : (
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                      {overview.gap_recommendations.map((rec) => (
                        <li key={rec.control_id} className="px-6 py-3.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-medium text-[#1E3A5F] dark:text-sky-400">
                              {rec.control_id} · {rec.title}
                            </span>
                            <button
                              type="button"
                              onClick={() =>
                                setCollectContext({
                                  controlIds: [rec.control_id],
                                  evidenceType: rec.recommended_evidence_types[0] ?? 'config',
                                })
                              }
                              className="text-xs font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline whitespace-nowrap"
                            >
                              Collect
                            </button>
                          </div>
                          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                            {rec.rationale}
                          </p>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>

              {/* Signature Light Realm / Celestial Contrast Band */}
              <section className="no-print rounded-[14px] border border-slate-200 dark:border-[#D9E0E8]/20 bg-[#080F1D] dark:bg-[#F4F3EF] px-7 py-6 text-[#F4F3EF] dark:text-[#080F1D]">
                <div className="flex flex-wrap items-center justify-between gap-6">
                  <div className="max-w-xl">
                    <div className="text-xs font-medium text-[#C8A96B] dark:text-[#315D91]">
                      A Different Dimension · 05
                    </div>
                    <h2
                      className="mt-1 text-3xl font-semibold leading-tight"
                      style={{ fontFamily: 'var(--cd-heading)' }}
                    >
                      Not everything extraordinary lives in darkness.
                    </h2>
                    <p className="mt-1 text-sm text-[#D9E0E8]/85 dark:text-[#4A5668]">
                      Some things are born in light. Switch seamlessly between Celestial Sovereignty
                      and the Light Realm while preserving every hash, proof, and audit record.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDarkMode((d) => !d)}
                    className="rounded-[10px] border border-[#C8A96B]/70 bg-transparent px-4 py-2 text-xs font-medium text-[#F4F3EF] dark:border-[#315D91] dark:text-[#080F1D] hover:opacity-85 transition-opacity whitespace-nowrap shrink-0"
                  >
                    {darkMode ? 'Switch to Light Realm' : 'Switch to Celestial Dark'}
                  </button>
                </div>
              </section>
            </div>
          ) : view === 'alerts' ? (
            <AlertsView alerts={alerts} onRefresh={refreshAll} onNotify={notify} />
          ) : view === 'requests' ? (
            <RelayRequestsView
              requests={requests}
              controls={matrix}
              onFulfill={(req) => setCollectContext({ request: req })}
              onRefresh={refreshAll}
              onInspectEvidence={(evidenceId) => {
                setSelectedId(evidenceId);
                setLedgerControlFilter('');
                setView('ledger');
              }}
              onNotify={notify}
            />
          ) : view === 'collectors' ? (
            <CollectorsView
              collectors={collectors}
              runs={collectorRuns}
              controls={matrix}
              onRefresh={refreshAll}
              onInspectEvidence={(evidenceId) => {
                setSelectedId(evidenceId);
                setLedgerControlFilter('');
                setView('ledger');
              }}
              onNotify={notify}
            />
          ) : view === 'matrix' ? (
            <ControlMatrixView
              matrix={matrix}
              onCollectForControl={(control) =>
                setCollectContext({
                  controlIds: [control.id],
                  evidenceType: control.evidence_types[0] ?? 'config',
                })
              }
              onFilterLedger={(controlId) => {
                setLedgerControlFilter(controlId);
                setView('ledger');
              }}
              onRefresh={refreshAll}
              onNotify={notify}
            />
          ) : view === 'risks' ? (
            <RiskRegisterView
              risks={risks}
              controls={matrix}
              onRefresh={refreshAll}
              onNotify={notify}
            />
          ) : view === 'audits' ? (
            <AuditsView
              audits={audits}
              controls={matrix}
              onRefresh={refreshAll}
              onNotify={notify}
            />
          ) : view === 'security' ? (
            <KeysSecurityView
              keys={keys}
              activeKeyId={activeKeyId}
              events={activityEvents}
              activityIntegrity={activityIntegrity}
              onRefresh={refreshAll}
              onNotify={notify}
            />
          ) : view === 'verifier' ? (
            <VerifierView
              verification={verification}
              chainEntries={chainEntries}
              publicKey={publicKey}
              onRunVerify={handleRunVerify}
              onNotify={notify}
            />
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="search"
                    value={ledgerSearch}
                    onChange={(e) => setLedgerSearch(e.target.value)}
                    placeholder="Search title, source, or control…"
                    className="w-60 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 placeholder-slate-400"
                  />
                  <select
                    value={ledgerControlFilter}
                    onChange={(e) => setLedgerControlFilter(e.target.value)}
                    className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs text-slate-700 dark:text-slate-200"
                  >
                    <option value="">All controls</option>
                    {matrix.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.id} — {c.title}
                      </option>
                    ))}
                  </select>
                  <select
                    value={ledgerCollectorFilter}
                    onChange={(e) => setLedgerCollectorFilter(e.target.value)}
                    className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs text-slate-700 dark:text-slate-200"
                  >
                    <option value="">All collectors</option>
                    {collectorOptions.map((col) => (
                      <option key={col} value={col}>
                        {col}
                      </option>
                    ))}
                  </select>
                </div>

                <button
                  type="button"
                  onClick={handleExportLedgerCsv}
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  Export CSV
                </button>
              </div>

              <div className="grid gap-6 lg:grid-cols-12">
                <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 lg:col-span-5">
                  <div className="border-b border-slate-200 dark:border-slate-800 px-5 py-3 text-xs font-medium text-slate-500 dark:text-slate-400">
                    {filteredEvidence.length} Immutable Artifact
                    {filteredEvidence.length === 1 ? '' : 's'}
                  </div>

                  {filteredEvidence.length === 0 ? (
                    <div className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                      No matching evidence artifacts.
                    </div>
                  ) : (
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                      {filteredEvidence.map((item) => {
                        const active = item.evidence_id === selectedId;
                        return (
                          <li key={item.evidence_id}>
                            <button
                              type="button"
                              onClick={() => setSelectedId(item.evidence_id)}
                              className={`block w-full px-5 py-3.5 text-left transition-colors ${
                                active
                                  ? 'bg-slate-100 dark:bg-slate-800'
                                  : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                              }`}
                            >
                              <div className="flex items-baseline justify-between gap-2">
                                <span className="font-medium text-slate-900 dark:text-white">
                                  {item.title}
                                </span>
                                <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                  v{item.version}
                                </span>
                              </div>
                              <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-slate-500 dark:text-slate-400">
                                <span className="font-mono text-[#1E3A5F] dark:text-sky-400">
                                  {item.control_ids.join(', ')}
                                </span>
                                <span aria-hidden="true">·</span>
                                <span>{item.evidence_type}</span>
                              </div>
                              <div className="mt-1 font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                                {formatDateTime(item.collected_at)} · {shortHash(item.chain_hash, 6, 4)}
                              </div>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </section>

                <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 lg:col-span-7">
                  {selectedDetail ? (
                    <div>
                      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
                        <div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            <span className="font-mono text-[#1E3A5F] dark:text-sky-400">
                              {selectedDetail.control_ids.join(', ')}
                            </span>
                            <span className="mx-1.5">·</span>
                            <span>Version {selectedDetail.version}</span>
                            <span className="mx-1.5">·</span>
                            <span>{selectedDetail.collector}</span>
                          </div>
                          <h2 className="mt-1 text-lg font-semibold text-slate-900 dark:text-white">
                            {selectedDetail.title}
                          </h2>
                          <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-400">
                            {selectedDetail.description}
                          </p>
                        </div>

                        <div className="flex shrink-0 flex-wrap gap-2">
                          <button
                            type="button"
                            onClick={() => setCollectContext({ supersedes: selectedDetail })}
                            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
                          >
                            New Version
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDownloadMerkleProof(selectedDetail.evidence_id)}
                            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
                          >
                            Merkle Proof
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleVerifySingle(selectedDetail.evidence_id)}
                            className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white whitespace-nowrap"
                          >
                            Verify Proof
                          </button>
                        </div>
                      </div>

                      {selectedVerify && (
                        <div
                          className={`mt-4 rounded-md border px-3.5 py-2.5 text-xs ${
                            selectedVerify.content_integrity && selectedVerify.signature_valid
                              ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-200'
                              : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-200'
                          }`}
                        >
                          Content SHA-256:{' '}
                          <span className="font-semibold">
                            {selectedVerify.content_integrity ? 'Matched' : 'Mismatch'}
                          </span>
                          <span className="mx-2 opacity-40">·</span>
                          Ed25519 Signature:{' '}
                          <span className="font-semibold">
                            {selectedVerify.signature_valid ? 'Valid' : 'Invalid'}
                          </span>
                        </div>
                      )}

                      {selectedDuplicates.length > 0 && (
                        <div className="mt-4 rounded-md border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-200">
                          Identical SHA-256 content also exists in:{' '}
                          {selectedDuplicates.map((d) => `${d.title} (v${d.version})`).join(', ')}
                        </div>
                      )}

                      {selectedLineage &&
                        (selectedLineage.supersedes_id || selectedLineage.superseded_by_id) && (
                          <div className="mt-4 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-xs text-slate-700 dark:text-slate-300">
                            {selectedLineage.supersedes_id && (
                              <div>
                                Supersedes:{' '}
                                <button
                                  type="button"
                                  onClick={() => setSelectedId(selectedLineage.supersedes_id)}
                                  className="font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline"
                                >
                                  {selectedLineage.supersedes_title ??
                                    shortHash(selectedLineage.supersedes_id, 8, 4)}
                                </button>
                              </div>
                            )}
                            {selectedLineage.superseded_by_id && (
                              <div className="mt-1">
                                Superseded by:{' '}
                                <button
                                  type="button"
                                  onClick={() => setSelectedId(selectedLineage.superseded_by_id)}
                                  className="font-medium text-[#1E3A5F] dark:text-sky-400 hover:underline"
                                >
                                  {selectedLineage.superseded_by_title ??
                                    shortHash(selectedLineage.superseded_by_id, 8, 4)}
                                </button>
                              </div>
                            )}
                          </div>
                        )}

                      <dl className="mt-5 grid gap-3 text-xs sm:grid-cols-2">
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Evidence ID</dt>
                          <dd className="mt-0.5 break-all font-mono text-slate-800 dark:text-slate-200">
                            {selectedDetail.evidence_id}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Source &amp; Size</dt>
                          <dd className="mt-0.5 tabular-nums text-slate-800 dark:text-slate-200">
                            {selectedDetail.source} ({formatBytes(selectedDetail.content_size)})
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Content Hash (SHA-256)</dt>
                          <dd className="mt-0.5 break-all font-mono text-slate-800 dark:text-slate-200">
                            {selectedDetail.content_hash}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Chain Hash</dt>
                          <dd className="mt-0.5 break-all font-mono text-[#1E3A5F] dark:text-sky-400">
                            {selectedDetail.chain_hash ?? '—'}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="text-slate-500 dark:text-slate-400">Previous Chain Hash</dt>
                          <dd className="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-300">
                            {selectedDetail.previous_chain_hash ?? 'Genesis (0000…0000)'}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="text-slate-500 dark:text-slate-400">Ed25519 Public Key</dt>
                          <dd className="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-300">
                            {selectedDetail.public_key ?? '—'}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="text-slate-500 dark:text-slate-400">Ed25519 Signature</dt>
                          <dd className="mt-0.5 break-all font-mono text-slate-500 dark:text-slate-400">
                            {selectedDetail.signature ?? '—'}
                          </dd>
                        </div>
                      </dl>

                      <div className="mt-5">
                        <h3 className="mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                          Stored Artifact Content
                        </h3>
                        <pre className="max-h-72 overflow-auto rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5 font-mono text-xs whitespace-pre-wrap text-slate-800 dark:text-slate-200">
                          {selectedPreview ?? 'Binary content stored (not previewable as UTF-8 text).'}
                        </pre>
                      </div>

                      {selectedLifecycle && (
                        <EvidenceLifecyclePanel
                          lifecycle={selectedLifecycle}
                          onUpdated={(next) => {
                            setSelectedLifecycle(next);
                            void refreshAll();
                          }}
                          onNotify={notify}
                        />
                      )}
                    </div>
                  ) : (
                    <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                      Select an evidence artifact to inspect its cryptographic proof and version
                      lineage.
                    </div>
                  )}
                </section>
              </div>
            </div>
          )}
        </main>

        {/* Monumental Cloud Dynasty Footer */}
        <footer className="no-print border-t border-slate-200 dark:border-slate-800/90 bg-[#F4F3EF]/80 dark:bg-[#030509]/90 px-6 py-8">
          <div className="mx-auto flex w-full max-w-[1280px] flex-wrap items-center justify-between gap-6">
            <div className="flex items-center gap-3.5">
              <CloudDynastyMark className="h-9 w-9 shrink-0 text-[#080F1D] dark:text-[#D9E0E8]" />
              <div>
                <div
                  className="text-2xl font-semibold tracking-[0.14em] text-[#080F1D] dark:text-[#F4F3EF]"
                  style={{ fontFamily: 'var(--cd-heading)' }}
                >
                  CLOUD DYNASTY
                </div>
                <p className="text-xs italic text-slate-600 dark:text-[#929CAB]">
                  Built on Vision. United by Purpose. Defined by Infinity.
                </p>
              </div>
            </div>
            <div className="text-right text-xs text-slate-500 dark:text-[#929CAB]">
              <div>EvidenceOps Relay · Beyond Boundaries. Beyond Time.</div>
              <div className="mt-0.5 font-mono tabular-nums">
                SOC 2 · ISO 27001 · Ed25519 · SHA-256 Merkle Chain
              </div>
            </div>
          </div>
        </footer>
      </div>

      {collectContext && (
        <CollectModal
          controls={matrix}
          existingEvidence={evidence}
          context={collectContext}
          onClose={() => setCollectContext(null)}
          onSuccess={(created) => void handleCollectSuccess(created)}
        />
      )}
    </div>
  );
}
