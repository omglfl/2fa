import { preferences } from '@kit.ArkData';
import {
  AppSecuritySettings,
  HarmonyAppData,
  OtpAlgorithm,
  OtpDisplayAccount,
  OtpType,
  SyncOutboxItem,
  VaultGroup,
  VaultGroupUrl,
  VaultLogin,
  WebDavConfig,
} from '../model/OtpModels';

const STORE_NAME = 'twofa_store';
const ACCOUNTS_KEY = 'otp_accounts';
const APP_DATA_KEY = 'app_data_v2';

interface StoredOtpAccount {
  id: string;
  issuer: string;
  accountName: string;
  secretBase32: string;
  algorithm: string;
  digits: number;
  counter: number;
  periodSeconds: number;
  type: string;
  favorite: boolean;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
  deletedAtEpochSeconds: number;
}

export class OtpStore {
  static async loadAppData(context: Context): Promise<HarmonyAppData> {
    const store = await preferences.getPreferences(context, { name: STORE_NAME });
    const rawValue = await store.get(APP_DATA_KEY, '');
    if (typeof rawValue === 'string' && rawValue.trim().length > 0) {
      try {
        return parseAppData(rawValue);
      } catch (_) {
        return defaultAppData();
      }
    }

    const accounts = await OtpStore.load(context);
    const migrated = defaultAppData();
    migrated.otpAccounts = accounts;
    return migrated;
  }

  static async saveAppData(context: Context, data: HarmonyAppData): Promise<void> {
    const store = await preferences.getPreferences(context, { name: STORE_NAME });
    await store.put(APP_DATA_KEY, JSON.stringify(data));
    await store.put(ACCOUNTS_KEY, JSON.stringify(data.otpAccounts.map((account: OtpDisplayAccount): StoredOtpAccount => {
      return toStoredOtpAccount(account);
    })));
    await store.flush();
  }

  static async load(context: Context): Promise<OtpDisplayAccount[]> {
    const store = await preferences.getPreferences(context, { name: STORE_NAME });
    const rawValue = await store.get(ACCOUNTS_KEY, '[]');
    if (typeof rawValue !== 'string') {
      return [];
    }
    try {
      const parsed = JSON.parse(rawValue) as StoredOtpAccount[];
      return parsed.map((item: StoredOtpAccount): OtpDisplayAccount => {
        return parseStoredOtpAccount(item);
      });
    } catch (_) {
      return [];
    }
  }

  static async save(context: Context, accounts: OtpDisplayAccount[]): Promise<void> {
    const data = await OtpStore.loadAppData(context);
    data.otpAccounts = accounts;
    await OtpStore.saveAppData(context, data);
  }
}

export function defaultAppData(): HarmonyAppData {
  return {
    otpAccounts: [],
    vaultGroups: [],
    vaultUrls: [],
    vaultLogins: [],
    webDavConfig: defaultWebDavConfig(),
    syncOutbox: [],
    security: defaultSecuritySettings(),
  };
}

function parseAppData(rawValue: string): HarmonyAppData {
  const parsed = JSON.parse(rawValue) as HarmonyAppData;
  const data = defaultAppData();
  data.otpAccounts = ((parsed.otpAccounts ?? []) as OtpDisplayAccount[]).map((item: OtpDisplayAccount): OtpDisplayAccount => {
    return normalizeOtpAccount(item);
  });
  data.vaultGroups = ((parsed.vaultGroups ?? []) as VaultGroup[]).map((item: VaultGroup): VaultGroup => {
    return normalizeVaultGroup(item);
  });
  data.vaultUrls = ((parsed.vaultUrls ?? []) as VaultGroupUrl[]).map((item: VaultGroupUrl): VaultGroupUrl => {
    return normalizeVaultGroupUrl(item);
  });
  data.vaultLogins = ((parsed.vaultLogins ?? []) as VaultLogin[]).map((item: VaultLogin): VaultLogin => {
    return normalizeVaultLogin(item);
  });
  data.webDavConfig = normalizeWebDavConfig(parsed.webDavConfig);
  data.syncOutbox = ((parsed.syncOutbox ?? []) as SyncOutboxItem[]).map((item: SyncOutboxItem): SyncOutboxItem => {
    return normalizeSyncOutboxItem(item);
  });
  data.security = normalizeSecuritySettings(parsed.security);
  return data;
}

function parseStoredOtpAccount(item: StoredOtpAccount): OtpDisplayAccount {
  return {
    id: item.id,
    issuer: item.issuer,
    accountName: item.accountName,
    secretBase32: item.secretBase32,
    algorithm: parseAlgorithm(item.algorithm),
    digits: item.digits,
    counter: item.counter,
    periodSeconds: item.periodSeconds,
    type: parseType(item.type),
    favorite: item.favorite,
    sortIndex: item.sortIndex,
    createdAtEpochSeconds: item.createdAtEpochSeconds,
    updatedAtEpochSeconds: item.updatedAtEpochSeconds,
    deletedAtEpochSeconds: item.deletedAtEpochSeconds ?? 0,
  };
}

function toStoredOtpAccount(account: OtpDisplayAccount): StoredOtpAccount {
  return {
    id: account.id,
    issuer: account.issuer,
    accountName: account.accountName,
    secretBase32: account.secretBase32,
    algorithm: account.algorithm,
    digits: account.digits,
    counter: account.counter,
    periodSeconds: account.periodSeconds,
    type: account.type,
    favorite: account.favorite,
    sortIndex: account.sortIndex,
    createdAtEpochSeconds: account.createdAtEpochSeconds,
    updatedAtEpochSeconds: account.updatedAtEpochSeconds,
    deletedAtEpochSeconds: account.deletedAtEpochSeconds,
  };
}

function normalizeOtpAccount(item: OtpDisplayAccount): OtpDisplayAccount {
  return {
    id: item.id,
    issuer: item.issuer,
    accountName: item.accountName,
    secretBase32: item.secretBase32,
    algorithm: parseAlgorithm(item.algorithm),
    digits: item.digits,
    counter: item.counter,
    periodSeconds: item.periodSeconds,
    type: parseType(item.type),
    favorite: item.favorite,
    sortIndex: item.sortIndex,
    createdAtEpochSeconds: item.createdAtEpochSeconds,
    updatedAtEpochSeconds: item.updatedAtEpochSeconds,
    deletedAtEpochSeconds: item.deletedAtEpochSeconds ?? 0,
  };
}

function normalizeVaultGroup(item: VaultGroup): VaultGroup {
  return {
    id: item.id,
    name: item.name,
    sortIndex: item.sortIndex,
    createdAtEpochSeconds: item.createdAtEpochSeconds,
    updatedAtEpochSeconds: item.updatedAtEpochSeconds,
    deletedAtEpochSeconds: item.deletedAtEpochSeconds ?? 0,
  };
}

function normalizeVaultGroupUrl(item: VaultGroupUrl): VaultGroupUrl {
  return {
    id: item.id,
    groupId: item.groupId,
    label: item.label ?? '',
    url: item.url ?? '',
    sortIndex: item.sortIndex ?? 0,
  };
}

function normalizeVaultLogin(item: VaultLogin): VaultLogin {
  return {
    id: item.id,
    groupId: item.groupId,
    title: item.title,
    username: item.username,
    password: item.password,
    notes: item.notes,
    linkedOtpAccountId: item.linkedOtpAccountId ?? '',
    sortIndex: item.sortIndex,
    createdAtEpochSeconds: item.createdAtEpochSeconds,
    updatedAtEpochSeconds: item.updatedAtEpochSeconds,
    deletedAtEpochSeconds: item.deletedAtEpochSeconds ?? 0,
  };
}

function normalizeWebDavConfig(value: WebDavConfig | undefined): WebDavConfig {
  const fallback = defaultWebDavConfig();
  if (value === undefined) {
    return fallback;
  }
  return {
    externalUrl: value.externalUrl ?? '',
    internalUrl: value.internalUrl ?? '',
    username: value.username ?? '',
    password: value.password ?? '',
    syncPassword: value.syncPassword ?? '',
    enabled: value.enabled ?? false,
    allowUntrustedHttps: value.allowUntrustedHttps ?? false,
    updatedAtEpochSeconds: value.updatedAtEpochSeconds ?? 0,
    lastSuccessAtEpochSeconds: value.lastSuccessAtEpochSeconds ?? 0,
    lastError: value.lastError ?? '',
    lastEndpointUrl: value.lastEndpointUrl ?? '',
    lastRemoteEtag: value.lastRemoteEtag ?? '',
    deviceId: value.deviceId ?? '',
  };
}

function normalizeSyncOutboxItem(item: SyncOutboxItem): SyncOutboxItem {
  return {
    id: item.id,
    operation: item.operation,
    operationLabel: item.operationLabel,
    entityType: item.entityType,
    entityId: item.entityId,
    status: item.status,
    createdAtEpochSeconds: item.createdAtEpochSeconds,
    updatedAtEpochSeconds: item.updatedAtEpochSeconds,
    attempts: item.attempts,
    lastError: item.lastError ?? '',
  };
}

function normalizeSecuritySettings(value: AppSecuritySettings | undefined): AppSecuritySettings {
  const fallback = defaultSecuritySettings();
  if (value === undefined) {
    return fallback;
  }
  return {
    unlockEnabled: value.unlockEnabled ?? false,
    unlockPassword: value.unlockPassword ?? '',
    useBiometric: value.useBiometric ?? false,
  };
}

function defaultWebDavConfig(): WebDavConfig {
  return {
    externalUrl: '',
    internalUrl: '',
    username: '',
    password: '',
    syncPassword: '',
    enabled: false,
    allowUntrustedHttps: false,
    updatedAtEpochSeconds: 0,
    lastSuccessAtEpochSeconds: 0,
    lastError: '',
    lastEndpointUrl: '',
    lastRemoteEtag: '',
    deviceId: '',
  };
}

function defaultSecuritySettings(): AppSecuritySettings {
  return {
    unlockEnabled: true,
    unlockPassword: '',
    useBiometric: true,
  };
}

function parseType(value: string): OtpType {
  if (value === OtpType.HOTP) {
    return OtpType.HOTP;
  }
  if (value === OtpType.STEAM) {
    return OtpType.STEAM;
  }
  return OtpType.TOTP;
}

function parseAlgorithm(value: string): OtpAlgorithm {
  if (value === OtpAlgorithm.SHA256) {
    return OtpAlgorithm.SHA256;
  }
  if (value === OtpAlgorithm.SHA512) {
    return OtpAlgorithm.SHA512;
  }
  return OtpAlgorithm.SHA1;
}
