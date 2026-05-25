export enum OtpType {
  TOTP = 'TOTP',
  HOTP = 'HOTP',
  STEAM = 'STEAM'
}

export enum OtpAlgorithm {
  SHA1 = 'SHA1',
  SHA256 = 'SHA256',
  SHA512 = 'SHA512'
}

export interface OtpAccount {
  id: string;
  issuer: string;
  accountName: string;
  type: OtpType;
  algorithm: OtpAlgorithm;
  digits: number;
  periodSeconds: number;
  counter: number;
  favorite: boolean;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
}

export interface OtpDisplayAccount {
  id: string;
  issuer: string;
  accountName: string;
  secretBase32: string;
  algorithm: OtpAlgorithm;
  digits: number;
  counter: number;
  periodSeconds: number;
  type: OtpType;
  favorite: boolean;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
  deletedAtEpochSeconds: number;
}

export interface VaultGroup {
  id: string;
  name: string;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
  deletedAtEpochSeconds: number;
}

export interface VaultGroupUrl {
  id: string;
  groupId: string;
  label: string;
  url: string;
  sortIndex: number;
}

export interface VaultLogin {
  id: string;
  groupId: string;
  title: string;
  username: string;
  password: string;
  notes: string;
  linkedOtpAccountId: string;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
  deletedAtEpochSeconds: number;
}

export interface DeletedOtpTombstone {
  accountId: string;
  secretHash: string;
  deletedAtEpochSeconds: number;
}

export interface DeletedVaultTombstone {
  entityType: string;
  entityId: string;
  deletedAtEpochSeconds: number;
}

export interface WebDavConfig {
  externalUrl: string;
  internalUrl: string;
  username: string;
  password: string;
  syncPassword: string;
  enabled: boolean;
  allowUntrustedHttps: boolean;
  updatedAtEpochSeconds: number;
  lastSuccessAtEpochSeconds: number;
  lastError: string;
  lastEndpointUrl: string;
  lastRemoteEtag: string;
  deviceId: string;
}

export interface SyncOutboxItem {
  id: string;
  operation: string;
  operationLabel: string;
  entityType: string;
  entityId: string;
  status: string;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
  attempts: number;
  lastError: string;
}

export interface AppSecuritySettings {
  unlockEnabled: boolean;
  unlockPassword: string;
  useBiometric: boolean;
}

export interface HarmonyAppData {
  otpAccounts: OtpDisplayAccount[];
  vaultGroups: VaultGroup[];
  vaultUrls: VaultGroupUrl[];
  vaultLogins: VaultLogin[];
  deletedOtpTombstones: DeletedOtpTombstone[];
  deletedVaultTombstones: DeletedVaultTombstone[];
  webDavConfig: WebDavConfig;
  syncOutbox: SyncOutboxItem[];
  security: AppSecuritySettings;
}
