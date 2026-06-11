import twofaRust from './TwoFaRustNative';
import { rustOkValue } from './OtpCore';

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

export function planOtpImport(
  existingAccountsJson: string,
  importedAccountsJson: string,
  overwriteExisting: boolean,
  preserveImportedState: boolean,
  nowEpochSeconds: number,
): Record<string, Object> {
  return rustOkValue(twofaRust.planOtpImport(
    existingAccountsJson,
    importedAccountsJson,
    overwriteExisting,
    preserveImportedState,
    Math.floor(nowEpochSeconds),
  ));
}
