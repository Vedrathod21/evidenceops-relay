/**
 * Persistent Ed25519 Key Registry with rotation, revocation, and public-key discovery.
 * Private keys are NEVER exposed via API responses, logs, or exported audit packages.
 * Production deployments should provide EVIDENCEOPS_SIGNING_KEY_PEM via a secret manager.
 */

import fs from 'node:fs';
import path from 'node:path';

import { Signer, utcNowIso, writeFileAtomic } from './crypto.ts';

export type KeyStatus = 'active' | 'retired' | 'revoked' | 'external_legacy';

export interface PublicKeyRecord {
  key_id: string;
  public_key: string;
  label: string;
  status: KeyStatus;
  created_at: string;
  rotated_at: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  source: 'env' | 'local_keystore' | 'imported_chain';
}

interface KeyRegistryState {
  active_key_id: string;
  keys: PublicKeyRecord[];
}

export class KeyManager {
  private storeRoot: string;
  private registryFile: string;
  private keystoreDir: string;
  private state: KeyRegistryState;
  private activeSigner: Signer;

  constructor(storeRoot: string, existingPublicKeys: string[] = []) {
    this.storeRoot = path.resolve(storeRoot);
    this.registryFile = path.join(this.storeRoot, 'key_registry.json');
    this.keystoreDir = path.join(this.storeRoot, '.keys');
    fs.mkdirSync(this.keystoreDir, { recursive: true, mode: 0o700 });

    const envPem = process.env.EVIDENCEOPS_SIGNING_KEY_PEM?.trim();
    if (envPem) {
      this.activeSigner = Signer.fromPrivatePem(envPem.replace(/\\n/g, '\n'));
      this.state = this.loadRegistryOrDefault();
      this.registerEnvKey(existingPublicKeys);
      return;
    }

    this.state = this.loadRegistryOrDefault();
    this.activeSigner = this.loadOrCreateActiveLocalKey();
    this.registerLegacyKeys(existingPublicKeys);
    this.save();
  }

  private loadRegistryOrDefault(): KeyRegistryState {
    if (fs.existsSync(this.registryFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.registryFile, 'utf-8')) as KeyRegistryState;
        if (Array.isArray(parsed.keys)) {
          return parsed;
        }
      } catch {
        // Recover by rebuilding registry around active key
      }
    }
    return { active_key_id: '', keys: [] };
  }

  private keyPath(keyId: string): string {
    const safe = keyId.replace(/[^a-zA-Z0-9_-]/g, '');
    return path.join(this.keystoreDir, `${safe}.pem`);
  }

  private loadOrCreateActiveLocalKey(): Signer {
    const existingActive = this.state.keys.find(
      (k) => k.key_id === this.state.active_key_id && k.status === 'active' && k.source === 'local_keystore',
    );
    if (existingActive) {
      const pemFile = this.keyPath(existingActive.key_id);
      if (fs.existsSync(pemFile)) {
        return Signer.fromPrivatePem(fs.readFileSync(pemFile, 'utf-8'));
      }
    }
    return this.createLocalActiveKey('Primary Signing Key');
  }

  private createLocalActiveKey(label: string): Signer {
    const signer = new Signer();
    const keyId = signer.keyFingerprint();
    const pemFile = this.keyPath(keyId);
    writeFileAtomic(pemFile, signer.exportPrivatePem(), 0o600);

    this.state.keys.push({
      key_id: keyId,
      public_key: signer.publicKeyHex(),
      label,
      status: 'active',
      created_at: utcNowIso(),
      rotated_at: null,
      revoked_at: null,
      revocation_reason: null,
      source: 'local_keystore',
    });
    this.state.active_key_id = keyId;
    return signer;
  }

  private registerEnvKey(existingPublicKeys: string[]): void {
    const keyId = this.activeSigner.keyFingerprint();
    const existing = this.state.keys.find((k) => k.key_id === keyId);
    if (!existing) {
      for (const k of this.state.keys) {
        if (k.status === 'active') {
          k.status = 'retired';
          k.rotated_at = utcNowIso();
        }
      }
      this.state.keys.push({
        key_id: keyId,
        public_key: this.activeSigner.publicKeyHex(),
        label: 'Environment Signing Key',
        status: 'active',
        created_at: utcNowIso(),
        rotated_at: null,
        revoked_at: null,
        revocation_reason: null,
        source: 'env',
      });
    }
    this.state.active_key_id = keyId;
    this.registerLegacyKeys(existingPublicKeys);
    this.save();
  }

  private registerLegacyKeys(publicKeys: string[]): void {
    const known = new Set(this.state.keys.map((k) => k.public_key));
    let added = 0;
    for (const pub of publicKeys) {
      if (!pub || known.has(pub)) continue;
      known.add(pub);
      added += 1;
      const keyId = `legacy-${pub.slice(0, 10)}`;
      this.state.keys.push({
        key_id: keyId,
        public_key: pub,
        label: `Imported Legacy Key (${added})`,
        status: 'external_legacy',
        created_at: utcNowIso(),
        rotated_at: null,
        revoked_at: null,
        revocation_reason: null,
        source: 'imported_chain',
      });
    }
  }

  private save(): void {
    writeFileAtomic(this.registryFile, JSON.stringify(this.state, null, 2));
  }

  getActiveSigner(): Signer {
    return this.activeSigner;
  }

  getActiveKeyRecord(): PublicKeyRecord | undefined {
    return this.state.keys.find((k) => k.key_id === this.state.active_key_id);
  }

  /** Returns public metadata ONLY — private key material is never exported. */
  listPublicKeys(): PublicKeyRecord[] {
    return this.state.keys.map((k) => ({ ...k }));
  }

  getRevokedPublicKeys(): Set<string> {
    return new Set(this.state.keys.filter((k) => k.status === 'revoked').map((k) => k.public_key));
  }

  rotate(label = 'Rotated Signing Key'): PublicKeyRecord {
    const now = utcNowIso();
    for (const k of this.state.keys) {
      if (k.status === 'active') {
        k.status = 'retired';
        k.rotated_at = now;
      }
    }
    this.activeSigner = this.createLocalActiveKey(label.trim() || 'Rotated Signing Key');
    this.save();
    return { ...this.getActiveKeyRecord()! };
  }

  revoke(keyId: string, reason: string): PublicKeyRecord {
    const target = this.state.keys.find((k) => k.key_id === keyId);
    if (!target) {
      throw new Error('Key not found');
    }
    if (target.status === 'revoked') {
      return { ...target };
    }
    target.status = 'revoked';
    target.revoked_at = utcNowIso();
    target.revocation_reason = reason.trim() || 'Revoked by administrator';

    // If the active key is revoked, automatically rotate to a new active signing key
    if (target.key_id === this.state.active_key_id) {
      this.activeSigner = this.createLocalActiveKey('Post-Revocation Replacement Key');
    }
    this.save();
    return { ...target };
  }

  registerImportedKeys(publicKeys: string[]): void {
    this.registerLegacyKeys(publicKeys);
    this.save();
  }
}
