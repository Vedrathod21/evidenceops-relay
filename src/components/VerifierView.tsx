import { useState, type ChangeEvent } from 'react';
import type {
  AuditPackage,
  HashChainEntry,
  PackageVerificationResult,
  VerificationResult,
} from '../types.ts';
import { downloadJson, formatDateTime, shortHash } from '../utils.ts';

interface VerifierViewProps {
  verification: VerificationResult | null;
  chainEntries: HashChainEntry[];
  publicKey: string;
  onRunVerify: () => Promise<void>;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

interface BackupCheckResult {
  valid: boolean;
  format_valid: boolean;
  manifest_complete: boolean;
  hashes_valid: boolean;
  no_private_keys: boolean;
  files_count: number;
  total_bytes: number;
  errors: string[];
}

interface MerkleProofCheckResult {
  valid: boolean;
  computed_root: string | null;
  expected_root: string | null;
  error?: string;
}

export default function VerifierView({
  verification,
  chainEntries,
  publicKey,
  onRunVerify,
  onNotify,
}: VerifierViewProps) {
  const [auditPackage, setAuditPackage] = useState<AuditPackage | null>(null);
  const [packageInput, setPackageInput] = useState('');
  const [packageResult, setPackageResult] = useState<PackageVerificationResult | null>(null);
  const [backupResult, setBackupResult] = useState<BackupCheckResult | null>(null);
  const [proofResult, setProofResult] = useState<MerkleProofCheckResult | null>(null);
  const [busy, setBusy] = useState(false);

  const handleBuildPackage = async () => {
    setBusy(true);
    try {
      const res = await fetch('/api/export');
      if (!res.ok) throw new Error('Export failed');
      const pkg = (await res.json()) as AuditPackage;
      setAuditPackage(pkg);
      setPackageInput(JSON.stringify(pkg.chain, null, 2));
      onNotify(
        'ok',
        `Audit package generated (${pkg.audit_report.evidence_count} evidence objects, ${pkg.audit_report.controls_covered.length} controls covered).`,
      );
    } catch {
      onNotify('error', 'Failed to build audit package.');
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadBackup = async () => {
    setBusy(true);
    try {
      const res = await fetch('/api/v1/backup');
      if (!res.ok) throw new Error('Backup export failed');
      const bundle = (await res.json()) as { files?: unknown[]; format?: string };
      downloadJson('evidenceops_backup.json', bundle);
      onNotify(
        'ok',
        `Public-safe backup downloaded (${bundle.files?.length ?? 0} files, private keys excluded).`,
      );
    } catch {
      onNotify('error', 'Failed to export full store backup.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyPastedPackage = async () => {
    if (!packageInput.trim()) {
      onNotify('error', 'Paste a chain.json, audit package, or backup bundle JSON to verify.');
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(packageInput);
    } catch {
      onNotify('error', 'Input is not valid JSON.');
      return;
    }

    const obj =
      parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    const isBackupBundle = obj?.format === 'evidenceops-backup-v1';
    const candidateProof =
      obj?.proof && typeof obj.proof === 'object' && !Array.isArray(obj.proof)
        ? (obj.proof as Record<string, unknown>)
        : obj;
    const isMerkleProof =
      candidateProof !== null &&
      typeof candidateProof.leaf_hash === 'string' &&
      typeof candidateProof.merkle_root === 'string' &&
      Array.isArray(candidateProof.steps);

    setBusy(true);
    try {
      if (isBackupBundle) {
        const res = await fetch('/api/v1/backup/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ backup: parsed }),
        });
        const result = (await res.json()) as BackupCheckResult;
        setPackageResult(null);
        setProofResult(null);
        setBackupResult(result);
        onNotify(
          result.valid ? 'ok' : 'error',
          result.valid
            ? `Backup manifest verified: ${result.files_count} files passed SHA-256 checks.`
            : `Backup check detected ${result.errors.length} integrity issue(s).`,
        );
        return;
      }

      if (isMerkleProof) {
        const res = await fetch('/api/v1/verify/proof', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ proof: candidateProof }),
        });
        const result = (await res.json()) as MerkleProofCheckResult;
        setPackageResult(null);
        setBackupResult(null);
        setProofResult(result);
        onNotify(
          result.valid ? 'ok' : 'error',
          result.valid
            ? 'Merkle inclusion proof matches expected root.'
            : result.error || 'Merkle inclusion proof failed verification.',
        );
        return;
      }

      const res = await fetch('/api/verify/package', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ package: parsed }),
      });
      const result = (await res.json()) as PackageVerificationResult;
      setBackupResult(null);
      setProofResult(null);
      setPackageResult(result);
      onNotify(
        result.valid ? 'ok' : 'error',
        result.valid
          ? `Independent check passed: ${result.chain_entries_count} chain entries verified.`
          : `Independent check detected ${result.errors.length} integrity issue(s).`,
      );
    } catch {
      onNotify('error', 'Verification request failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleUploadPackage = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setPackageInput(text);
      setPackageResult(null);
      setBackupResult(null);
      setProofResult(null);
    } catch {
      onNotify('error', 'Unable to read uploaded JSON file.');
    }
  };

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Live Store Integrity Verification
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Recomputes every SHA-256 content hash, hash-chain link, and Ed25519 signature.
            </p>
          </div>
          <div className="no-print flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void onRunVerify()}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              Re-verify Store
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleBuildPackage()}
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 disabled:opacity-50 whitespace-nowrap"
            >
              Build Audit Package
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleDownloadBackup()}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              Download Full Backup
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Print Report
            </button>
          </div>
        </div>

        <div className="grid divide-y divide-slate-200 dark:divide-slate-800 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
          {[
            ['Overall', verification?.overall ? 'Verified' : 'Failed', verification?.overall],
            ['Hash Chain', verification?.chain_integrity ? 'Intact' : 'Broken', verification?.chain_integrity],
            ['Chain Binding', verification?.chain_object_consistency ? 'Consistent' : 'Mismatch', verification?.chain_object_consistency],
            ['Ed25519 Sigs', verification?.signatures_valid ? 'Valid' : 'Invalid', verification?.signatures_valid],
            ['Content SHA-256', verification?.content_integrity ? 'Matched' : 'Mismatch', verification?.content_integrity],
          ].map(([label, text, ok]) => (
            <div key={String(label)} className="px-5 py-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">{String(label)}</div>
              <div
                className={`mt-1 text-sm font-semibold ${
                  verification === null
                    ? 'text-slate-400'
                    : ok
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-red-700 dark:text-red-400'
                }`}
              >
                {verification === null ? '—' : String(text)}
              </div>
            </div>
          ))}
        </div>

        <div className="space-y-1 border-t border-slate-200 dark:border-slate-800 px-6 py-3 text-xs text-slate-600 dark:text-slate-400">
          <div className="break-all">
            <span className="font-medium text-slate-700 dark:text-slate-300">Merkle root:</span>{' '}
            <span className="font-mono text-slate-900 dark:text-slate-100">{verification?.merkle_root ?? '—'}</span>
          </div>
          <div>
            <span className="font-medium text-slate-700 dark:text-slate-300">Chain tip:</span>{' '}
            <span className="font-mono text-slate-900 dark:text-slate-100">{shortHash(verification?.tip, 12, 8)}</span>
            <span className="mx-2 text-slate-300 dark:text-slate-700">·</span>
            <span className="font-medium text-slate-700 dark:text-slate-300">Active signer:</span>{' '}
            <span className="font-mono text-slate-900 dark:text-slate-100">{shortHash(publicKey, 12, 8)}</span>
          </div>
        </div>

        {verification && verification.warnings.length > 0 && (
          <div className="border-t border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 px-6 py-3 text-xs text-amber-800 dark:text-amber-200">
            Warnings: {verification.warnings.join(' · ')}
          </div>
        )}

        {verification && verification.details.length > 0 && (
          <div className="border-t border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-6 py-3 text-xs text-red-700 dark:text-red-300">
            {verification.details.join(' · ')}
          </div>
        )}
      </section>

      {auditPackage && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 py-5">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Exportable Auditor Package Ready
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Generated {formatDateTime(auditPackage.audit_report.generated_at)} ·{' '}
                {auditPackage.audit_report.evidence_count} evidence items ·{' '}
                {auditPackage.audit_report.controls_covered.length} controls covered
              </p>
            </div>
            <div className="no-print flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => downloadJson('audit_report.json', auditPackage.audit_report)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
              >
                Download audit_report.json
              </button>
              <button
                type="button"
                onClick={() => downloadJson('chain.json', auditPackage.chain)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
              >
                Download chain.json
              </button>
              <button
                type="button"
                onClick={() => downloadJson('evidenceops_audit_package.json', auditPackage)}
                className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white whitespace-nowrap"
              >
                Download Combined Bundle
              </button>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-600 dark:text-slate-400">
            External auditors can verify this bundle offline without access to your internal systems
            by pasting <span className="font-mono">chain.json</span> into the independent verifier
            below.
          </p>
        </section>
      )}

      <section className="no-print rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 py-5">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-white">
              Independent Package Verifier
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Upload or paste an exported <span className="font-mono">chain.json</span>,{' '}
              <span className="font-mono">evidenceops_backup.json</span>, or single-item{' '}
              <span className="font-mono">merkle_proof_*.json</span> to verify independently.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <label className="cursor-pointer rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap">
              Load JSON File
              <input
                type="file"
                accept=".json,application/json"
                onChange={(e) => void handleUploadPackage(e)}
                className="hidden"
              />
            </label>
            <button
              type="button"
              onClick={() => void handleBuildPackage()}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap"
            >
              Load Current Chain
            </button>
            <button
              type="button"
              disabled={busy || !packageInput.trim()}
              onClick={() => void handleVerifyPastedPackage()}
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50 whitespace-nowrap"
            >
              Verify Package
            </button>
          </div>
        </div>

        <textarea
          rows={7}
          value={packageInput}
          onChange={(e) => setPackageInput(e.target.value)}
          placeholder='Paste chain.json, evidenceops_backup.json, or merkle_proof_*.json...'
          className="mt-4 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs text-slate-900 dark:text-slate-100"
        />

        {proofResult && (
          <div
            className={`mt-4 rounded-md border px-4 py-3 text-xs ${
              proofResult.valid
                ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-200'
                : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-200'
            }`}
          >
            <div className="text-sm font-semibold">
              {proofResult.valid ? 'Merkle Inclusion Proof Valid' : 'Merkle Inclusion Proof Invalid'}
            </div>
            <div className="mt-1 break-all font-mono">
              Computed: {proofResult.computed_root ?? '—'}
            </div>
            <div className="mt-0.5 break-all font-mono">
              Expected: {proofResult.expected_root ?? '—'}
            </div>
            {proofResult.error && <div className="mt-1">{proofResult.error}</div>}
          </div>
        )}

        {backupResult && (
          <div
            className={`mt-4 rounded-md border px-4 py-3 text-sm ${
              backupResult.valid
                ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-200'
                : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-200'
            }`}
          >
            <span className="font-semibold">
              {backupResult.valid ? 'Backup Integrity Verified' : 'Backup Integrity Error Detected'}
            </span>
            <span className="mx-2 opacity-40">·</span>
            <span className="tabular-nums">
              {backupResult.files_count} files · {backupResult.total_bytes.toLocaleString()} bytes
            </span>
            <span className="mx-2 opacity-40">·</span>
            <span className="text-xs">
              {backupResult.no_private_keys ? 'No private keys included' : 'Disallowed path or key detected'}
            </span>
            {backupResult.errors.length > 0 && (
              <ul className="mt-2 list-disc pl-5 text-xs">
                {backupResult.errors.map((err, i) => (
                  <li key={i}>{err}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {packageResult && (
          <div className="mt-4 space-y-3">
            <div
              className={`rounded-md border px-4 py-3 text-sm ${
                packageResult.valid
                  ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-200'
                  : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-200'
              }`}
            >
              <span className="font-semibold">
                {packageResult.valid ? 'Verification Passed' : 'Tampering or Integrity Error Detected'}
              </span>
              <span className="mx-2 opacity-40">·</span>
              <span className="tabular-nums">
                {packageResult.chain_entries_count} chain entries · {packageResult.objects_count} objects
              </span>
              {packageResult.errors.length > 0 && (
                <ul className="mt-2 list-disc pl-5 text-xs">
                  {packageResult.errors.map((err, i) => (
                    <li key={i}>{err}</li>
                  ))}
                </ul>
              )}
            </div>

            {packageResult.entries.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <tr>
                      <th className="py-2 pr-4 font-medium">Index</th>
                      <th className="py-2 pr-4 font-medium">Evidence</th>
                      <th className="py-2 pr-4 font-medium">Prev Link</th>
                      <th className="py-2 pr-4 font-medium">Chain Hash</th>
                      <th className="py-2 pr-4 font-medium">Payload</th>
                      <th className="py-2 font-medium">Ed25519</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono tabular-nums">
                    {packageResult.entries.map((entry) => (
                      <tr key={entry.chain_hash}>
                        <td className="py-2 pr-4 text-slate-500">{entry.index}</td>
                        <td className="py-2 pr-4 font-sans text-slate-900 dark:text-slate-100">
                          {entry.title ?? shortHash(entry.chain_hash, 8, 4)}
                        </td>
                        <td className={`py-2 pr-4 ${entry.prev_hash_valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'}`}>
                          {entry.prev_hash_valid ? 'Pass' : 'Fail'}
                        </td>
                        <td className={`py-2 pr-4 ${entry.chain_hash_valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'}`}>
                          {entry.chain_hash_valid ? 'Pass' : 'Fail'}
                        </td>
                        <td
                          className={`py-2 pr-4 ${
                            entry.payload_matches_chain === false
                              ? 'text-red-700 dark:text-red-400'
                              : entry.payload_matches_chain === true
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {entry.payload_matches_chain === null
                            ? 'N/A'
                            : entry.payload_matches_chain
                              ? 'Pass'
                              : 'Fail'}
                        </td>
                        <td
                          className={`py-2 ${
                            entry.signature_valid === false
                              ? 'text-red-700 dark:text-red-400'
                              : entry.signature_valid === true
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {entry.signature_valid === null
                            ? 'N/A'
                            : entry.signature_valid
                              ? 'Pass'
                              : 'Fail'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <h3 className="text-base font-semibold text-slate-900 dark:text-white">
            Append-Only Hash Chain ({chainEntries.length})
          </h3>
        </div>
        {chainEntries.length === 0 ? (
          <div className="px-6 py-8 text-center text-sm text-slate-500 dark:text-slate-400">
            Chain is empty. Collect evidence to append the genesis entry.
          </div>
        ) : (
          <div className="overflow-x-auto px-6 pb-4">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-3 pr-4 font-medium">Index</th>
                  <th className="py-3 pr-4 font-medium">Timestamp</th>
                  <th className="py-3 pr-4 font-medium">Previous Hash</th>
                  <th className="py-3 pr-4 font-medium">Payload Hash</th>
                  <th className="py-3 font-medium">Chain Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                {chainEntries.map((entry) => (
                  <tr key={entry.chain_hash}>
                    <td className="py-2.5 pr-4 text-slate-500">{entry.index}</td>
                    <td className="py-2.5 pr-4 whitespace-nowrap font-sans text-slate-700 dark:text-slate-300">
                      {formatDateTime(entry.timestamp)}
                    </td>
                    <td className="py-2.5 pr-4" title={entry.prev_hash}>
                      {shortHash(entry.prev_hash, 10, 6)}
                    </td>
                    <td className="py-2.5 pr-4" title={entry.payload_hash}>
                      {shortHash(entry.payload_hash, 10, 6)}
                    </td>
                    <td className="py-2.5 text-[#1E3A5F] dark:text-sky-400" title={entry.chain_hash}>
                      {shortHash(entry.chain_hash, 10, 6)}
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
