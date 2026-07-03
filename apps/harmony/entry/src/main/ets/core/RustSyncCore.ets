import twofaRust from './TwoFaRustNative';
import { rustOkValue } from './OtpCore';

export interface WebDavPolicy {
  outboxRetrySeconds: number;
  trashRetentionSeconds: number;
  tombstoneRetentionSeconds: number;
}

export interface WebDavCutoffs {
  trashCutoffEpochSeconds: number;
  tombstoneCutoffEpochSeconds: number;
}

export interface OtpImportPlan {
  status: string;
  accountsToUpsert: Object[];
  importedAccounts: Object[];
  importedCount: number;
  duplicateCount: number;
}

export function decodePlaintextImport(text: string): Record<string, Object> {
  return rustOkValue(twofaRust.decodePlaintextImport(text));
}

export function buildWebDavConflicts(
  localSnapshotJson: string,
  remoteSnapshotJson: string,
  lastSyncedAtEpochSeconds: number,
): Object[] {
  const lastSyncJson = lastSyncedAtEpochSeconds > 0 ? `${Math.floor(lastSyncedAtEpochSeconds)}` : 'null';
  const value = rustOkValue(twofaRust.buildWebDavConflicts(localSnapshotJson, remoteSnapshotJson, lastSyncJson));
  return (value['conflicts'] ?? []) as Object[];
}

export function mergeWebDavSnapshot(
  localSnapshotJson: string,
  remoteSnapshotJson: string,
  decisionsJson: string,
): Record<string, Object> {
  return rustOkValue(twofaRust.mergeWebDavSnapshot(localSnapshotJson, remoteSnapshotJson, decisionsJson));
}

export function normalizeWebDavRootUrl(rawUrl: string): string {
  const value = rustOkValue(twofaRust.normalizeWebDavRootUrl(rawUrl));
  const url = value['url'] as string;
  if (url === undefined || url.length === 0) {
    throw new Error('WebDAV 地址无效。');
  }
  return url;
}

export function appendWebDavPath(rootUrl: string, child: string): string {
  const value = rustOkValue(twofaRust.appendWebDavPath(rootUrl, child));
  const url = value['url'] as string;
  if (url === undefined || url.length === 0) {
    throw new Error('WebDAV 路径无效。');
  }
  return url;
}

export function createWebDavManifest(
  deviceId: string,
  appVersion: string,
  accountCount: number,
  vaultLoginCount: number,
  updatedAtEpochSeconds: number,
): string {
  const value = rustOkValue(twofaRust.createWebDavManifest(
    deviceId,
    appVersion,
    Math.floor(accountCount),
    Math.floor(vaultLoginCount),
    Math.floor(updatedAtEpochSeconds),
  ));
  const manifest = value['manifest'] as string;
  if (manifest === undefined || manifest.length === 0) {
    throw new Error('Rust core 未返回 WebDAV manifest。');
  }
  return manifest;
}

export function syncOperationLabel(operation: string): string {
  const value = rustOkValue(twofaRust.syncOperationLabel(operation));
  const label = value['label'] as string;
  if (label === undefined || label.length === 0) {
    return operation;
  }
  return label;
}

export function webDavPolicy(): WebDavPolicy {
  const value = rustOkValue(twofaRust.webDavPolicy());
  return {
    outboxRetrySeconds: Number.parseInt(`${value['outbox_retry_seconds'] ?? 604800}`, 10),
    trashRetentionSeconds: Number.parseInt(`${value['trash_retention_seconds'] ?? 2592000}`, 10),
    tombstoneRetentionSeconds: Number.parseInt(`${value['tombstone_retention_seconds'] ?? 7776000}`, 10),
  };
}

export function webDavCutoffs(nowEpochSeconds: number): WebDavCutoffs {
  const now = Math.floor(nowEpochSeconds);
  const value = rustOkValue(twofaRust.webDavCutoffs(now));
  return {
    trashCutoffEpochSeconds: Number.parseInt(`${value['trash_cutoff_epoch_seconds'] ?? now - 2592000}`, 10),
    tombstoneCutoffEpochSeconds: Number.parseInt(`${value['tombstone_cutoff_epoch_seconds'] ?? now - 7776000}`, 10),
  };
}

export function planOtpImport(
  existingAccountsJson: string,
  importedAccountsJson: string,
  overwriteExisting: boolean,
  preserveImportedState: boolean,
  nowEpochSeconds: number,
): OtpImportPlan {
  const value = rustOkValue(twofaRust.planOtpImport(
    existingAccountsJson,
    importedAccountsJson,
    overwriteExisting,
    preserveImportedState,
    Math.floor(nowEpochSeconds),
  ));
  return {
    status: `${value['status'] ?? ''}`,
    accountsToUpsert: (value['accounts_to_upsert'] ?? []) as Object[],
    importedAccounts: (value['imported_accounts'] ?? []) as Object[],
    importedCount: Number.parseInt(`${value['imported_count'] ?? 0}`, 10),
    duplicateCount: Number.parseInt(`${value['duplicate_count'] ?? 0}`, 10),
  };
}
