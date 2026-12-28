import { useState, type FormEvent } from 'react';
import type { ActivityEvent, PublicKeyRecord } from '../types.ts';
import { formatDateTime, shortHash } from '../utils.ts';

interface KeysSecurityViewProps {
  keys: PublicKeyRecord[];
  activeKeyId: string | null;
  events: ActivityEvent[];
  activityIntegrity: { valid: boolean; count: number; broken_at_index: number | null };
  onRefresh: () => Promise<void>;
  onNotify: (kind: 'ok' | 'error', text: string) => void;
}

export default function KeysSecurityView({
  keys,
  activeKeyId,
  events,
  activityIntegrity,
  onRefresh,
  onNotify,
}: KeysSecurityViewProps) {
  const [label, setLabel] = useState('');
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [busy, setBusy] = useState(false);

  const handleRotate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await fetch('/api/keys/rotate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: label.trim() || 'Rotated Signing Key' }),
      });
      if (!res.ok) throw new Error('Rotation failed');
      const created = (await res.json()) as PublicKeyRecord;
      setLabel('');
      await onRefresh();
      onNotify('ok', `Rotated active Ed25519 key to ${created.key_id}. Previous key retained for historical verification.`);
    } catch {
      onNotify('error', 'Failed to rotate signing key.');
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (keyId: string) => {
    setBusy(true);
    try {
      const res = await fetch(`/api/keys/${encodeURIComponent(keyId)}/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: revokeReason.trim() || 'Revoked by administrator' }),
      });
      if (!res.ok) throw new Error('Revocation failed');
      setRevokingKeyId(null);
      setRevokeReason('');
      await onRefresh();
      onNotify('ok', `Revoked key ${keyId}. Any evidence signed with it is now flagged during verification.`);
    } catch {
      onNotify('error', 'Failed to revoke signing key.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Ed25519 Public Key Registry
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Persistent signing keys are managed strictly on the server. Private key material is
              never returned in API responses, logs, or exported packages.
            </p>
          </div>
          <form onSubmit={(e) => void handleRotate(e)} className="flex items-center gap-2">
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Key label (e.g., Q1 2027)"
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={busy}
              className="rounded-md bg-[#1E3A5F] dark:bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-[#162D4A] dark:hover:bg-sky-500 disabled:opacity-50 whitespace-nowrap"
            >
              Rotate Key
            </button>
          </form>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-6 py-3 font-medium">Key ID / Label</th>
                <th className="px-4 py-3 font-medium">Public Key (Hex)</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Source</th>
                <th className="px-6 py-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {keys.map((k) => {
                const isActive = k.key_id === activeKeyId;
                return (
                  <tr key={k.key_id} className="align-top">
                    <td className="px-6 py-3.5">
                      <div className="font-mono font-medium text-slate-900 dark:text-white">
                        {k.key_id}
                      </div>
                      <div className="mt-0.5 text-slate-500 dark:text-slate-400">{k.label}</div>
                      {k.revocation_reason && (
                        <div className="mt-0.5 text-red-700 dark:text-red-400">
                          Reason: {k.revocation_reason}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-slate-600 dark:text-slate-300" title={k.public_key}>
                      {shortHash(k.public_key, 12, 8)}
                    </td>
                    <td className="px-4 py-3.5">
                      <span
                        className={`font-medium capitalize ${
                          k.status === 'active'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : k.status === 'revoked'
                              ? 'text-red-700 dark:text-red-400'
                              : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {k.status.replace('_', ' ')}{isActive ? ' (current)' : ''}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-slate-500 dark:text-slate-400">
                      {k.source.replace('_', ' ')}
                    </td>
                    <td className="px-6 py-3.5 text-right">
                      {k.status !== 'revoked' ? (
                        revokingKeyId === k.key_id ? (
                          <div className="flex items-center justify-end gap-1.5">
                            <input
                              type="text"
                              value={revokeReason}
                              onChange={(e) => setRevokeReason(e.target.value)}
                              placeholder="Reason"
                              className="w-32 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs text-slate-900 dark:text-slate-100"
                            />
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleRevoke(k.key_id)}
                              className="rounded bg-red-700 px-2 py-1 text-xs font-medium text-white"
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              onClick={() => setRevokingKeyId(null)}
                              className="text-xs text-slate-500"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setRevokingKeyId(k.key_id)}
                            className="text-xs font-medium text-red-700 dark:text-red-400 hover:underline"
                          >
                            Revoke
                          </button>
                        )
                      ) : (
                        <span className="text-slate-400">Revoked</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Tamper-Evident Activity Log
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Every ingestion, verification, key rotation, risk update, and audit export is
              hash-chained in sequence.
            </p>
          </div>
          <div
            className={`text-xs font-medium ${
              activityIntegrity.valid
                ? 'text-emerald-700 dark:text-emerald-400'
                : 'text-red-700 dark:text-red-400'
            }`}
          >
            {activityIntegrity.valid
              ? `Log Chain Intact (${activityIntegrity.count} events)`
              : `Log Chain Broken at index ${activityIntegrity.broken_at_index}`}
          </div>
        </div>

        {events.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No activity recorded yet. Actions you take in this workspace will appear here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-6 py-2.5 font-medium">#</th>
                  <th className="px-4 py-2.5 font-medium">Timestamp</th>
                  <th className="px-4 py-2.5 font-medium">Action</th>
                  <th className="px-4 py-2.5 font-medium">Summary</th>
                  <th className="px-6 py-2.5 text-right font-medium">Event Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {events.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="px-6 py-2.5 font-mono tabular-nums text-slate-400">{ev.index}</td>
                    <td className="px-4 py-2.5 whitespace-nowrap tabular-nums text-slate-600 dark:text-slate-300">
                      {formatDateTime(ev.timestamp)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[#1E3A5F] dark:text-sky-400">
                      {ev.action}
                    </td>
                    <td className="px-4 py-2.5 text-slate-800 dark:text-slate-200">{ev.summary}</td>
                    <td className="px-6 py-2.5 text-right font-mono text-slate-400" title={ev.event_hash}>
                      {shortHash(ev.event_hash, 6, 4)}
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
