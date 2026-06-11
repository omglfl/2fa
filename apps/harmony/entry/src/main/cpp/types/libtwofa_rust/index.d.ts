declare namespace twofaRust {
  function generateOtp(accountJson: string, epochSeconds: number): string;
  function secondsRemaining(accountJson: string, epochSeconds: number): string;
  function parseOtpAuthUri(uri: string): string;
  function formatOtpAuthUri(accountJson: string): string;
  function parseGoogleMigration(uri: string): string;
  function decodePlaintextImport(text: string): string;
  function decodeEncryptedBackup(documentJson: string, password: string): string;
  function encodeEncryptedBackup(payloadJson: string, password: string): string;
  function buildWebDavConflicts(localSnapshotJson: string, remoteSnapshotJson: string, lastSyncJson: string): string;
  function mergeWebDavSnapshot(localSnapshotJson: string, remoteSnapshotJson: string, decisionsJson: string): string;
  function normalizeWebDavRootUrl(rawUrl: string): string;
  function appendWebDavPath(rootUrl: string, child: string): string;
  function createWebDavManifest(deviceId: string, appVersion: string, accountCount: number, vaultLoginCount: number, updatedAtEpochSeconds: number): string;
  function webDavPolicy(): string;
  function webDavCutoffs(nowEpochSeconds: number): string;
  function syncOperationLabel(operation: string): string;
  function planOtpImport(existingAccountsJson: string, importedAccountsJson: string, overwriteExisting: boolean, preserveImportedState: boolean, nowEpochSeconds: number): string;
}

export default twofaRust;
