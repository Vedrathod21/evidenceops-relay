/**
 * Public-safe full store backup manifest builder and integrity verifier.
 *
 * Exports immutable store records, raw content binaries (base64), and sidecar
 * workflow state files with a SHA-256 integrity manifest — strictly excluding
 * private signing keys (.keys/ and *.pem).
 */

import fs from 'node:fs';
import path from 'node:path';

import { sha256Bytes, utcNowIso, writeFileAtomic } from './crypto.ts';

export const BACKUP_FORMAT = 'evidenceops-backup-v1';

const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
const SAFE_META_FILE_PATTERN = /^[a-zA-Z0-9_-]+\.json$/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const PRIVATE_KEY_MARKER = /BEGIN [A-Z0-9 ]*PRIVATE KEY/;

const TOP_LEVEL_ALLOWLIST = [
  'chain.json',
  'evidence_lifecycle.json',
  'collector_runs.json',
  'key_registry.json',
  'activity_log.json',
  'relay_state.json',
  'risk_register.json',
  'audit_engagements.json',
  'alerts_state.json',
] as const;

export interface BackupManifestEntry {
  path: string;
  size: number;
  sha256: string;
}

export interface BackupFileEntry {
  path: string;
  size: number;
  sha256: string;
  encoding: 'utf8' | 'base64';
  content: string;
}

export interface BackupBundle {
  format: typeof BACKUP_FORMAT;
  created_at: string;
  version: string;
  excludes_private_keys: true;
  manifest: BackupManifestEntry[];
  files: BackupFileEntry[];
}

export interface BackupVerificationResult {
  valid: boolean;
  format_valid: boolean;
  manifest_complete: boolean;
  hashes_valid: boolean;
  no_private_keys: boolean;
  files_count: number;
  total_bytes: number;
  errors: string[];
}

function isConfinedRegularFile(baseDir: string, candidate: string): boolean {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(candidate);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) {
    return false;
  }
  try {
    const stat = fs.lstatSync(resolvedTarget);
    return stat.isFile() && !stat.isSymbolicLink();
  } catch {
    return false;
  }
}

function isSafeBackupPath(relPath: string): boolean {
  if (!relPath || relPath.length > 240) return false;
  if (relPath.startsWith('/') || relPath.includes('\\') || relPath.includes('\0')) return false;
  if (relPath.includes('..')) return false;
  const lower = relPath.toLowerCase();
  if (lower.includes('.keys') || lower.endsWith('.pem') || lower.endsWith('.key')) return false;
  if ((TOP_LEVEL_ALLOWLIST as readonly string[]).includes(relPath)) return true;
  const parts = relPath.split('/');
  if (parts.length !== 2) return false;
  if (parts[0] === 'meta') return SAFE_META_FILE_PATTERN.test(parts[1]);
  if (parts[0] === 'content') return SAFE_ID_PATTERN.test(parts[1]);
  return false;
}

function readBackupEntry(
  storeRoot: string,
  relPath: string,
  encoding: 'utf8' | 'base64',
): BackupFileEntry | null {
  if (!isSafeBackupPath(relPath)) return null;
  const fullPath = path.join(storeRoot, relPath);
  if (!isConfinedRegularFile(storeRoot, fullPath)) return null;
  const buf = fs.readFileSync(fullPath);
  if (encoding === 'utf8') {
    const text = buf.toString('utf-8');
    if (PRIVATE_KEY_MARKER.test(text)) {
      throw new Error(`Refusing to export potential private key material in ${relPath}`);
    }
    return {
      path: relPath,
      size: buf.length,
      sha256: sha256Bytes(buf),
      encoding: 'utf8',
      content: text,
    };
  }
  return {
    path: relPath,
    size: buf.length,
    sha256: sha256Bytes(buf),
    encoding: 'base64',
    content: buf.toString('base64'),
  };
}

/**
 * Build a portable, manifest-verified backup bundle for the given store directory.
 * Private keys inside `.keys/` or any `*.pem` files are strictly excluded.
 */
export function buildBackupBundle(storeDir: string, version: string): BackupBundle {
  const storeRoot = path.resolve(storeDir);
  const files: BackupFileEntry[] = [];

  for (const name of TOP_LEVEL_ALLOWLIST) {
    const entry = readBackupEntry(storeRoot, name, 'utf8');
    if (entry) files.push(entry);
  }

  const metaDir = path.join(storeRoot, 'meta');
  if (fs.existsSync(metaDir) && fs.lstatSync(metaDir).isDirectory()) {
    const metaNames = fs
      .readdirSync(metaDir)
      .filter((name) => SAFE_META_FILE_PATTERN.test(name))
      .sort();
    for (const name of metaNames) {
      const entry = readBackupEntry(storeRoot, `meta/${name}`, 'utf8');
      if (entry) files.push(entry);
    }
  }

  const contentDir = path.join(storeRoot, 'content');
  if (fs.existsSync(contentDir) && fs.lstatSync(contentDir).isDirectory()) {
    const contentNames = fs
      .readdirSync(contentDir)
      .filter((name) => SAFE_ID_PATTERN.test(name))
      .sort();
    for (const name of contentNames) {
      const entry = readBackupEntry(storeRoot, `content/${name}`, 'base64');
      if (entry) files.push(entry);
    }
  }

  const manifest: BackupManifestEntry[] = files.map((f) => ({
    path: f.path,
    size: f.size,
    sha256: f.sha256,
  }));

  return {
    format: BACKUP_FORMAT,
    created_at: utcNowIso(),
    version,
    excludes_private_keys: true,
    manifest,
    files,
  };
}

/**
 * Independently verify an untrusted backup bundle in memory without touching disk.
 */
export function verifyBackupBundle(input: unknown): BackupVerificationResult {
  const errors: string[] = [];
  let formatValid = true;
  let manifestComplete = true;
  let hashesValid = true;
  let noPrivateKeys = true;
  let totalBytes = 0;

  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      valid: false,
      format_valid: false,
      manifest_complete: false,
      hashes_valid: false,
      no_private_keys: true,
      files_count: 0,
      total_bytes: 0,
      errors: ['Backup payload must be a JSON object'],
    };
  }

  const obj = input as Record<string, unknown>;
  if (obj.format !== BACKUP_FORMAT) {
    formatValid = false;
    errors.push(`Unsupported backup format (expected ${BACKUP_FORMAT})`);
  }
  if (obj.excludes_private_keys !== true) {
    formatValid = false;
    errors.push('Backup must declare excludes_private_keys: true');
  }
  if (!Array.isArray(obj.manifest) || !Array.isArray(obj.files)) {
    return {
      valid: false,
      format_valid: false,
      manifest_complete: false,
      hashes_valid: false,
      no_private_keys: true,
      files_count: 0,
      total_bytes: 0,
      errors: [...errors, 'Backup manifest and files must be arrays'],
    };
  }

  const manifestMap = new Map<string, { size: number; sha256: string }>();
  for (const rawEntry of obj.manifest) {
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      manifestComplete = false;
      errors.push('Malformed manifest entry');
      continue;
    }
    const entry = rawEntry as Record<string, unknown>;
    const entryPath = typeof entry.path === 'string' ? entry.path : '';
    const entrySize = typeof entry.size === 'number' && Number.isInteger(entry.size) && entry.size >= 0 ? entry.size : -1;
    const entryHash = typeof entry.sha256 === 'string' ? entry.sha256 : '';

    if (!isSafeBackupPath(entryPath)) {
      noPrivateKeys = false;
      manifestComplete = false;
      errors.push(`Disallowed path in manifest: ${entryPath || '(empty)'}`);
      continue;
    }
    if (manifestMap.has(entryPath)) {
      manifestComplete = false;
      errors.push(`Duplicate path in manifest: ${entryPath}`);
      continue;
    }
    if (entrySize < 0 || !SHA256_HEX_PATTERN.test(entryHash)) {
      manifestComplete = false;
      errors.push(`Invalid size or SHA-256 digest in manifest for ${entryPath}`);
      continue;
    }
    manifestMap.set(entryPath, { size: entrySize, sha256: entryHash });
  }

  const seenFiles = new Set<string>();
  for (const rawFile of obj.files) {
    if (!rawFile || typeof rawFile !== 'object' || Array.isArray(rawFile)) {
      hashesValid = false;
      errors.push('Malformed file entry in backup');
      continue;
    }
    const file = rawFile as Record<string, unknown>;
    const filePath = typeof file.path === 'string' ? file.path : '';
    const encoding = file.encoding;
    const content = file.content;
    const declaredSize = typeof file.size === 'number' && Number.isInteger(file.size) ? file.size : -1;
    const declaredHash = typeof file.sha256 === 'string' ? file.sha256 : '';

    if (!isSafeBackupPath(filePath)) {
      noPrivateKeys = false;
      hashesValid = false;
      errors.push(`Disallowed file path in backup: ${filePath || '(empty)'}`);
      continue;
    }
    if (seenFiles.has(filePath)) {
      manifestComplete = false;
      errors.push(`Duplicate file entry in backup: ${filePath}`);
      continue;
    }
    seenFiles.add(filePath);

    if ((encoding !== 'utf8' && encoding !== 'base64') || typeof content !== 'string') {
      hashesValid = false;
      errors.push(`Invalid encoding or content for ${filePath}`);
      continue;
    }

    if (encoding === 'utf8' && PRIVATE_KEY_MARKER.test(content)) {
      noPrivateKeys = false;
      errors.push(`Private key material detected inside ${filePath}`);
    }

    let decoded: Buffer;
    if (encoding === 'base64') {
      if (content.length > 0 && !/^[A-Za-z0-9+/]*={0,2}$/.test(content)) {
        hashesValid = false;
        errors.push(`Invalid base64 encoding for ${filePath}`);
        continue;
      }
      decoded = Buffer.from(content, 'base64');
      if (PRIVATE_KEY_MARKER.test(decoded.toString('utf-8'))) {
        noPrivateKeys = false;
        errors.push(`Private key material detected inside binary entry ${filePath}`);
      }
    } else {
      decoded = Buffer.from(content, 'utf-8');
    }

    totalBytes += decoded.length;
    const computedHash = sha256Bytes(decoded);

    if (declaredSize !== decoded.length) {
      hashesValid = false;
      errors.push(`Byte size mismatch for ${filePath} (expected ${declaredSize}, got ${decoded.length})`);
    }
    if (computedHash !== declaredHash) {
      hashesValid = false;
      errors.push(`SHA-256 mismatch for ${filePath}`);
    }

    const expected = manifestMap.get(filePath);
    if (!expected) {
      manifestComplete = false;
      errors.push(`File missing from manifest: ${filePath}`);
    } else if (expected.size !== decoded.length || expected.sha256 !== computedHash) {
      hashesValid = false;
      errors.push(`Manifest digest mismatch for ${filePath}`);
    }
  }

  for (const manifestPath of manifestMap.keys()) {
    if (!seenFiles.has(manifestPath)) {
      manifestComplete = false;
      errors.push(`Manifest entry missing from files: ${manifestPath}`);
    }
  }

  return {
    valid: formatValid && manifestComplete && hashesValid && noPrivateKeys && errors.length === 0,
    format_valid: formatValid,
    manifest_complete: manifestComplete,
    hashes_valid: hashesValid,
    no_private_keys: noPrivateKeys,
    files_count: seenFiles.size,
    total_bytes: totalBytes,
    errors,
  };
}

export interface BackupRestoreResult {
  restored_to: string;
  files_written: number;
  total_bytes: number;
  excludes_private_keys: true;
  verification: BackupVerificationResult;
}

/**
 * Safely restore a verified backup bundle into a brand-new or empty directory.
 * Refuses to overwrite existing files and never writes private keys or symlink paths.
 */
export function restoreBackupBundle(input: unknown, targetDir: string): BackupRestoreResult {
  const verification = verifyBackupBundle(input);
  if (!verification.valid) {
    throw new Error(`Backup verification failed: ${verification.errors.join('; ')}`);
  }

  const targetRoot = path.resolve(targetDir);
  if (fs.existsSync(targetRoot)) {
    const stat = fs.lstatSync(targetRoot);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      throw new Error('Restore target must be a regular directory');
    }
    const existing = fs.readdirSync(targetRoot);
    if (existing.length > 0) {
      throw new Error('Restore target directory must be empty to prevent overwriting existing evidence');
    }
  } else {
    fs.mkdirSync(targetRoot, { recursive: true });
  }

  const bundle = input as BackupBundle;
  let filesWritten = 0;
  let totalBytes = 0;

  for (const file of bundle.files) {
    if (!isSafeBackupPath(file.path)) {
      throw new Error(`Refusing to restore disallowed path: ${file.path}`);
    }
    const destPath = path.resolve(targetRoot, file.path);
    if (!destPath.startsWith(targetRoot + path.sep)) {
      throw new Error(`Restore path escapes target directory: ${file.path}`);
    }
    const buf =
      file.encoding === 'base64'
        ? Buffer.from(file.content, 'base64')
        : Buffer.from(file.content, 'utf-8');
    writeFileAtomic(destPath, buf);
    filesWritten += 1;
    totalBytes += buf.length;
  }

  return {
    restored_to: targetRoot,
    files_written: filesWritten,
    total_bytes: totalBytes,
    excludes_private_keys: true,
    verification,
  };
}
