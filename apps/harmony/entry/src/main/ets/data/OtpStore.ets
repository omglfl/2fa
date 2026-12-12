import { preferences } from '@kit.ArkData';
import { fileIo } from '@kit.CoreFileKit';
import {
  AppSecuritySettings,
  DeletedOtpTombstone,
  DeletedVaultTombstone,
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
import { LocalStoreCrypto } from './LocalStoreCrypto';

const STORE_NAME = 'twofa_store';
const ACCOUNTS_KEY = 'otp_accounts';
const APP_DATA_ENCRYPTED_KEY = 'app_data_v3_encrypted';
const APP_DATA_KEY = 'app_data_v2';
const LOCAL_STORE_KEY = 'local_store_key_v1';
const WRAPPED_STORE_KEY = 'local_store_key_huks_v1';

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
  // 串行写入并在入队时冻结快照，避免较慢的旧保存覆盖新状态。
  private static pendingSave: Promise<void> = Promise.resolve();
  static keyProtectionWarning: string = '';

  static async loadAppData(context: Context): Promise<HarmonyAppData> {
    // 重新解锁必须看到已入队保存的最终结果，不能用旧快照覆盖稍后完成的写入。
    await OtpStore.pendingSave;
    const store = await preferences.getPreferences(context, { name: STORE_NAME });
    const keyBytes = await getOrCreateLocalStoreKey(store);
    try {
      const encryptedValue = await store.get(APP_DATA_ENCRYPTED_KEY, '');
      let data: HarmonyAppData;
      if (typeof encryptedValue === 'string' && encryptedValue.trim().length > 0) {
        data = parseAppData(await LocalStoreCrypto.decrypt(encryptedValue, keyBytes));
      } else {
        const rawValue = await store.get(APP_DATA_KEY, '');
        if (typeof rawValue === 'string' && rawValue.trim().length > 0) {
          data = parseAppData(rawValue);
          await persistEncryptedAppData(store, keyBytes, data);
        } else {
          data = defaultAppData();
          data.otpAccounts = await loadLegacyAccounts(store);
          if (data.otpAccounts.length > 0) {
            await persistEncryptedAppData(store, keyBytes, data);
          }
        }
      }

      // 已确认原始数据可读后再迁移密钥；迁移失败不阻止查看已有账号。
      try {
        await protectLocalStoreKey(store, keyBytes);
        OtpStore.keyProtectionWarning = '';
      } catch (error) {
        const code = (error as Object as Record<string, Object>)['code'];
        OtpStore.keyProtectionWarning = `密钥保护升级未完成${code === undefined ? '' : ` (${code})`}：${(error as Error).message}`;
      }
      return data;
    } finally {
      keyBytes.fill(0);
    }
  }

  static saveAppData(context: Context, data: HarmonyAppData): Promise<void> {
    const snapshot = JSON.stringify(data);
    const save = OtpStore.pendingSave.then(async (): Promise<void> => {
      const store = await preferences.getPreferences(context, { name: STORE_NAME });
      const keyBytes = await getOrCreateLocalStoreKey(store);
      try {
        await protectLocalStoreKey(store, keyBytes);
        await persistEncryptedAppData(store, keyBytes, JSON.parse(snapshot) as HarmonyAppData);
      } finally {
        keyBytes.fill(0);
      }
    });
    OtpStore.pendingSave = save.catch(() => {});
    return save;
  }

  // 仅用于读取失败且用户已确认的完整覆盖恢复；归档未落盘绝不替换原数据。
  static recoverUnreadableAppData(context: Context, data: HarmonyAppData, canRecover: () => boolean): Promise<string> {
    const snapshot = JSON.stringify(data);
    const recovery = OtpStore.pendingSave.then(async (): Promise<string> => {
      if (!canRecover()) throw new Error('恢复会话已失效，请重新解锁。');
      const store = await preferences.getPreferences(context, { name: STORE_NAME });
      const keys = [APP_DATA_ENCRYPTED_KEY, APP_DATA_KEY, ACCOUNTS_KEY, LOCAL_STORE_KEY, WRAPPED_STORE_KEY];
      const original: Record<string, string> = {};
      for (const key of keys) {
        const value = await store.get(key, '');
        if (typeof value !== 'string') throw new Error('原始存储格式异常，无法安全归档。');
        original[key] = value;
      }
      const keyBytes = LocalStoreCrypto.randomKey();
      try {
        const wrappedKey = await LocalStoreCrypto.wrapKey(keyBytes);
        const verified = await LocalStoreCrypto.unwrapKey(wrappedKey);
        const matches = keyBytes.every((value: number, index: number): boolean => value === verified[index]);
        verified.fill(0);
        if (!matches) throw new Error('恢复密钥校验失败。');
        // 旧版存储可能含明文或旧密钥，整个归档也必须加密，且带独立包裹密钥。
        const archive = JSON.stringify({ format: 'com.liaofl.2fa.harmony.unreadable-archive', version: 1,
          wrapped_key: wrappedKey, encrypted_store: await LocalStoreCrypto.encrypt(JSON.stringify(original), keyBytes) });
        const archivePath = `${context.filesDir}/twofa-unreadable-${Date.now()}-${LocalStoreCrypto.encodeKey(LocalStoreCrypto.randomKey()).replace(/[^a-zA-Z0-9]/g, '')}.json`;
        if (fileIo.accessSync(archivePath)) throw new Error('归档路径已存在，请重试。');
        const file = fileIo.openSync(archivePath, fileIo.OpenMode.CREATE | fileIo.OpenMode.WRITE_ONLY);
        try {
          if (fileIo.writeSync(file.fd, archive) !== archive.length) throw new Error('原始数据归档写入不完整。');
          fileIo.fsyncSync(file.fd);
        } finally {
          fileIo.closeSync(file);
        }
        const encrypted = await LocalStoreCrypto.encrypt(snapshot, keyBytes);
        if (!canRecover()) throw new Error('恢复会话已失效，原始数据未替换。');
        try {
          await store.put(WRAPPED_STORE_KEY, wrappedKey);
          await store.put(APP_DATA_ENCRYPTED_KEY, encrypted);
          await store.delete(LOCAL_STORE_KEY);
          await store.delete(APP_DATA_KEY);
          await store.delete(ACCOUNTS_KEY);
          if (!canRecover()) throw new Error('恢复会话已失效，取消替换原始数据。');
          await store.flush();
        } catch (error) {
          for (const key of keys) await store.put(key, original[key]);
          try { await store.flush(); } catch (_) { /* 保留原始缓存及已落盘归档，持续写入故障交由用户重试。 */ }
          throw error as Error;
        }
        OtpStore.keyProtectionWarning = '';
        return archivePath;
      } finally {
        keyBytes.fill(0);
      }
    });
    OtpStore.pendingSave = recovery.then(() => {}).catch(() => {});
    return recovery;
  }

  static async load(context: Context): Promise<OtpDisplayAccount[]> {
    return (await OtpStore.loadAppData(context)).otpAccounts;
  }

  static async save(context: Context, accounts: OtpDisplayAccount[]): Promise<void> {
    const data = await OtpStore.loadAppData(context);
    data.otpAccounts = accounts;
    await OtpStore.saveAppData(context, data);
  }
}

async function getOrCreateLocalStoreKey(store: preferences.Preferences): Promise<Uint8Array> {
  const wrapped = await store.get(WRAPPED_STORE_KEY, '');
  if (typeof wrapped === 'string' && wrapped.length > 0) {
    try {
      return await LocalStoreCrypto.unwrapKey(wrapped);
    } catch (error) {
      const legacy = await store.get(LOCAL_STORE_KEY, '');
      if (typeof legacy !== 'string' || legacy.length === 0) {
        throw new Error(`HUKS 解包本地密钥失败：${(error as Error).message}`);
      }
      // 升级中断时旧密钥仍可恢复原数据，确认解密成功后才替换坏的包裹记录。
      return LocalStoreCrypto.decodeKey(legacy);
    }
  }
  const stored = await store.get(LOCAL_STORE_KEY, '');
  const encrypted = await store.get(APP_DATA_ENCRYPTED_KEY, '');
  if ((typeof stored !== 'string' || stored.length === 0) &&
    typeof encrypted === 'string' && encrypted.length > 0) {
    throw new Error('本地加密密钥缺失，请从备份恢复；原始数据已保留。');
  }
  if (typeof stored === 'string' && stored.length > 0) {
    return LocalStoreCrypto.decodeKey(stored);
  }
  const keyBytes = LocalStoreCrypto.randomKey();
  await protectLocalStoreKey(store, keyBytes);
  return keyBytes;
}

async function protectLocalStoreKey(store: preferences.Preferences, keyBytes: Uint8Array): Promise<void> {
  const existing = await store.get(WRAPPED_STORE_KEY, '');
  if (typeof existing === 'string' && existing.length > 0) {
    try {
      const verified = await LocalStoreCrypto.unwrapKey(existing);
      const matches = keyBytes.every((value: number, index: number): boolean => value === verified[index]);
      verified.fill(0);
      if (matches) {
        const legacy = await store.get(LOCAL_STORE_KEY, '');
        if (typeof legacy === 'string' && legacy.length > 0) {
          // 升级中断时 Preferences 可能仍持有未落盘的包裹记录。
          await store.flush();
          await store.delete(LOCAL_STORE_KEY);
          await store.flush();
        }
        return;
      }
    } catch (_) {
      // 有旧密钥且已用它读出原始数据时，可以修复中断的包裹记录。
    }
  }
  const protectedKey = await LocalStoreCrypto.wrapKey(keyBytes);
  // 先验证包裹结果并落盘，再删除旧密钥。迁移中断仍能沿用同一数据密钥。
  const verifiedKey = await LocalStoreCrypto.unwrapKey(protectedKey);
  const matches = keyBytes.every((value: number, index: number): boolean => value === verifiedKey[index]);
  verifiedKey.fill(0);
  if (!matches) {
    throw new Error('本地密钥迁移校验失败。');
  }
  await store.put(WRAPPED_STORE_KEY, protectedKey);
  await store.flush();
  await store.delete(LOCAL_STORE_KEY);
  await store.flush();
}

async function persistEncryptedAppData(
  store: preferences.Preferences,
  keyBytes: Uint8Array,
  data: HarmonyAppData,
): Promise<void> {
  const encrypted = await LocalStoreCrypto.encrypt(JSON.stringify(data), keyBytes);
  const previous = await store.get(APP_DATA_ENCRYPTED_KEY, '');
  const legacy = await store.get(APP_DATA_KEY, '');
  const accounts = await store.get(ACCOUNTS_KEY, '');
  try {
    await store.put(APP_DATA_ENCRYPTED_KEY, encrypted);
    await store.delete(APP_DATA_KEY);
    await store.delete(ACCOUNTS_KEY);
    await store.flush();
  } catch (error) {
    // flush 失败也会留下 Preferences 内存缓存；恢复原值，防止重读或后续 flush 提交失败的导入。
    await store.put(APP_DATA_ENCRYPTED_KEY, previous);
    await store.put(APP_DATA_KEY, legacy);
    await store.put(ACCOUNTS_KEY, accounts);
    try {
      await store.flush();
    } catch (_rollbackError) {
      // 原错误仍交给调用方；磁盘持续不可写时只能保留恢复后的内存缓存。
    }
    throw new Error((error as Error).message);
  }
}

async function loadLegacyAccounts(store: preferences.Preferences): Promise<OtpDisplayAccount[]> {
  const rawValue = await store.get(ACCOUNTS_KEY, '[]');
  if (typeof rawValue !== 'string') {
    throw new Error('旧版账号数据格式错误，原始数据已保留。');
  }
  try {
    const parsed = JSON.parse(rawValue) as StoredOtpAccount[];
    return parsed.map((item: StoredOtpAccount): OtpDisplayAccount => {
      return parseStoredOtpAccount(item);
    });
  } catch (error) {
    // 读取失败不能伪装成空数据库，否则下一次保存会删除仍可恢复的旧记录。
    throw new Error(`旧版账号数据读取失败，原始数据已保留：${(error as Error).message}`);
  }
}

export function defaultAppData(): HarmonyAppData {
  return {
    otpAccounts: [],
    vaultGroups: [],
    vaultUrls: [],
    vaultLogins: [],
    deletedOtpTombstones: [],
    deletedVaultTombstones: [],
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
  data.deletedOtpTombstones = ((parsed.deletedOtpTombstones ?? []) as DeletedOtpTombstone[])
    .map((item: DeletedOtpTombstone): DeletedOtpTombstone => normalizeDeletedOtpTombstone(item));
  data.deletedVaultTombstones = ((parsed.deletedVaultTombstones ?? []) as DeletedVaultTombstone[])
    .map((item: DeletedVaultTombstone): DeletedVaultTombstone => normalizeDeletedVaultTombstone(item));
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

function normalizeDeletedOtpTombstone(item: DeletedOtpTombstone): DeletedOtpTombstone {
  return {
    accountId: item.accountId ?? '',
    secretHash: item.secretHash ?? '',
    deletedAtEpochSeconds: item.deletedAtEpochSeconds ?? 0,
  };
}

function normalizeDeletedVaultTombstone(item: DeletedVaultTombstone): DeletedVaultTombstone {
  return {
    entityType: item.entityType ?? '',
    entityId: item.entityId ?? '',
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
