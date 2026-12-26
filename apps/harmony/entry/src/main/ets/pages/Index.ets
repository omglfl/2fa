import { buffer } from '@kit.ArkTS';
import { pasteboard } from '@kit.BasicServicesKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { photoAccessHelper } from '@kit.MediaLibraryKit';
import { detectBarcode, scanBarcode } from '@kit.ScanKit';
import { promptAction } from '@kit.ArkUI';
import { userAuth } from '@kit.UserAuthenticationKit';
import {
  createOtpAccount,
  CreateOtpAccountInput,
  decodeBase32,
  formatOtpAuthUri,
  generateOtp,
  normalizeSecret,
  parseOtpAuthUri,
  secondsRemaining,
} from '../core/OtpCore';
import { parseGoogleAuthenticatorMigrationUri } from '../core/GoogleAuthenticatorMigrationParser';
import {
  buildWebDavConflicts,
  createWebDavManifest,
  decodePlaintextImport,
  mergeWebDavSnapshot,
  normalizeWebDavRootUrl,
  OtpImportPlan,
  planOtpImport,
  syncOperationLabel,
  WebDavCutoffs,
  webDavCutoffs,
  webDavPolicy,
} from '../core/RustSyncCore';
import { completeSyncItems, expireSyncItems } from '../data/SyncOutboxPolicy';
import { defaultAppData, OtpStore } from '../data/OtpStore';
import { WebDavSyncCrypto } from '../data/WebDavSyncCrypto';
import { WebDavPlaintextBackupFolder, WebDavPullResult, WebDavSyncResult, WebDavSyncService } from '../data/WebDavSyncService';
import {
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

const APP_BACKGROUND = '#F6F8FC';
const CARD_BACKGROUND = '#FFFFFF';
const APP_TEXT = '#111827';
const APP_MUTED = '#6B7280';
const APP_BLUE = '#2563EB';
const APP_GREEN = '#059669';
const APP_RED = '#DC2626';
const APP_BORDER = '#E5E7EB';
const APP_AMBER = '#B45309';

enum HomeTab {
  Accounts = 0,
  Codes = 1,
  Settings = 2,
}

interface HarmonyBackupPayload {
  accounts: OtpDisplayAccount[];
  vaultGroups: VaultGroup[];
  vaultUrls: VaultGroupUrl[];
  vaultLogins: VaultLogin[];
  deletedOtpTombstones: DeletedOtpTombstonePayload[];
  deletedVaultTombstones: DeletedVaultTombstonePayload[];
  deviceId: string;
}

interface HarmonyBackupDocument {
  format: string;
  version: number;
  created_at_epoch_seconds: number;
  payload: HarmonyBackupPayload;
}

interface SyncConflictItem {
  key: string;
  entityType: string;
  title: string;
  localSummary: string;
  remoteSummary: string;
  localUpdatedAtEpochSeconds: number;
  remoteUpdatedAtEpochSeconds: number;
  choice: string;
}

interface WebDavMergeDecisionJson {
  key: string;
  choice: string;
}

interface LocalImportOptions {
  mode: string;
  imported_at: string;
  decisions: WebDavMergeDecisionJson[];
}

interface WebDavMergeDecisionsJson {
  last_synced_at_epoch_seconds: number | null;
  decisions: WebDavMergeDecisionJson[];
}

interface DeletedOtpTombstonePayload {
  accountId: string;
  secretHash: string;
  deletedAtEpochSeconds: number;
}

interface DeletedVaultTombstonePayload {
  entityType: string;
  entityId: string;
  deletedAtEpochSeconds: number;
}

interface SystemAuthPlan {
  authTypes: userAuth.UserAuthType[];
  trustLevel: userAuth.AuthTrustLevel;
  label: string;
}

interface WebDavSyncPayloadJson {
  schema_version: number;
  device_id: string;
  accounts: WebDavAccountJson[];
  deleted_otp_tombstones: WebDavOtpTombstoneJson[];
  vault: WebDavVaultJson;
  exported_by: WebDavExportedByJson;
}

interface WebDavVaultJson {
  groups: WebDavGroupJson[];
  urls: WebDavGroupUrlJson[];
  logins: WebDavLoginJson[];
  deleted_vault_tombstones: WebDavVaultTombstoneJson[];
}

interface WebDavExportedByJson {
  platform: string;
  app_version: string;
}

interface WebDavAccountJson {
  id: string;
  issuer: string;
  account_name: string;
  secret_base32: string;
  token_type: string;
  algorithm: string;
  digits: number;
  period_seconds: number;
  counter: number;
  favorite: boolean;
  sort_index: number;
  created_at: string;
  updated_at: string;
}

interface WebDavGroupJson {
  id: string;
  name: string;
  sort_index: number;
  created_at: string;
  updated_at: string;
}

interface WebDavGroupUrlJson {
  id: string;
  group_id: string;
  label: string;
  url: string;
  sort_index: number;
}

interface WebDavLoginJson {
  id: string;
  group_id: string;
  title: string;
  username: string;
  password: string;
  notes: string;
  sort_index: number;
  created_at: string;
  updated_at: string;
  linked_otp_account_ids: string[];
}

interface WebDavOtpTombstoneJson {
  account_id: string;
  secret_hash: string;
  deleted_at: string;
}

interface WebDavVaultTombstoneJson {
  entity_type: string;
  entity_id: string;
  deleted_at: string;
}

interface WebDavManifestJson {
  schemaVersion: number;
  app: string;
  updatedAt: string;
  deviceId: string;
  appVersion: string;
  backupFile: string;
  accountCount: number;
  vaultLoginCount: number;
}

interface WebDavPlaintextDocumentJson {
  format: string;
  version: number;
  created_at: string;
  payload: WebDavSyncPayloadJson;
}

interface OtpAccountsPlaintextPayloadJson {
  accounts: WebDavAccountJson[];
  exported_by: WebDavExportedByJson;
}

interface OtpAccountsPlaintextDocumentJson {
  format: string;
  version: number;
  created_at: string;
  payload: OtpAccountsPlaintextPayloadJson;
}

interface RustOtpAccountsDocumentJson {
  accounts: WebDavAccountJson[];
}

interface WebDavDiagnosticLine {
  id: string;
  text: string;
}

@Entry
@Component
struct Index {
  @State private selectedTab: HomeTab = HomeTab.Codes;
  @State private accounts: OtpDisplayAccount[] = [];
  @State private vaultGroups: VaultGroup[] = [];
  @State private vaultUrls: VaultGroupUrl[] = [];
  @State private vaultLogins: VaultLogin[] = [];
  @State private deletedOtpTombstones: DeletedOtpTombstonePayload[] = [];
  @State private deletedVaultTombstones: DeletedVaultTombstonePayload[] = [];
  @State private webDavConfig: WebDavConfig = defaultAppData().webDavConfig;
  @State private syncOutbox: SyncOutboxItem[] = [];
  @State private searchQuery: string = '';
  @State private vaultSearchQuery: string = '';
  @State private currentEpochSeconds: number = Math.floor(Date.now() / 1000);
  @State private isUnlocked: boolean = false;
  @State private authMessage: string = '';
  @State private localReadError: boolean = false;
  @State private showLocalRecoveryDialog: boolean = false;
  @State private localRecoveryPreview: string = '';
  @State private isLocalRecoveryRunning: boolean = false;
  // 文件选择器可能使页面进入后台；只保留 URI，返回前台重新认证后才读明文。
  private pendingLocalRecoveryUri: string = '';
  @State private isAuthPromptVisible: boolean = false;
  @State private showAccountForm: boolean = false;
  @State private showAddMenu: boolean = false;
  @State private editingAccountId: string = '';
  @State private activeAccountMenuId: string = '';
  @State private pendingDuplicateId: string = '';
  @State private pendingDuplicateImportAccounts: OtpDisplayAccount[] = [];
  @State private pendingDuplicateImportCount: number = 0;
  @State private pendingDeleteAccountId: string = '';
  @State private showQrAccountId: string = '';
  @State private formIssuer: string = '';
  @State private formAccountName: string = '';
  @State private formSecret: string = '';
  @State private formSecretVisible: boolean = false;
  @State private formUri: string = '';
  @State private formType: OtpType = OtpType.TOTP;
  @State private formAlgorithm: OtpAlgorithm = OtpAlgorithm.SHA1;
  @State private formDigits: string = '6';
  @State private formPeriod: string = '30';
  @State private formCounter: string = '0';
  @State private selectedVaultGroupId: string = '';
  @State private showGroupForm: boolean = false;
  @State private editingGroupId: string = '';
  @State private groupNameInput: string = '';
  @State private groupUrlInput: string = '';
  @State private showUrlForm: boolean = false;
  private editingUrl: VaultGroupUrl | undefined = undefined;
  @State private savingUrl: boolean = false;
  @State private pendingDeleteUrlId: string = '';
  @State private urlLabelInput: string = '';
  @State private urlValueInput: string = '';
  @State private pendingDeleteGroupId: string = '';
  @State private showLoginForm: boolean = false;
  @State private pendingDuplicateLoginId: string = '';
  @State private showSyncDetails: boolean = false;
  @State private editingLoginId: string = '';
  @State private activeLoginMenuId: string = '';
  @State private viewingLoginId: string = '';
  @State private viewingLoginPasswordVisible: boolean = false;
  @State private pendingRestoreLoginId: string = '';
  @State private loginTitle: string = '';
  @State private loginUsername: string = '';
  @State private loginPassword: string = '';
  @State private loginNotes: string = '';
  @State private loginOtpId: string = '';
  @State private showBackupDialog: boolean = false;
  @State private backupText: string = '';
  @State private backupPassword: string = '';
  @State private backupMode: string = 'export';
  @State private backupFileUri: string = '';
  @State private backupRequiresPassword: boolean = false;
  @State private isBackupBusy: boolean = false;
  private backupRequest: number = 0;
  @State private isLocalImportConflict: boolean = false;
  @State private isLocalImportRunning: boolean = false;
  private localImportRevision: string = '';
  @State private pendingLocalImportText: string = '';
  @State private pendingLocalImportOtpCount: number = 0;
  @State private pendingLocalImportGroupCount: number = 0;
  @State private pendingLocalImportLoginCount: number = 0;
  @State private showTrashDialog: boolean = false;
  @State private showTrashPage: boolean = false;
  @State private showWebDavDialog: boolean = false;
  @State private webDavExternalUrl: string = '';
  @State private webDavInternalUrl: string = '';
  @State private webDavUsername: string = '';
  @State private webDavPassword: string = '';
  @State private webDavSyncPassword: string = '';
  @State private webDavSecretsVisible: boolean = false;
  @State private isSavingWebDavConfig: boolean = false;
  @State private webDavEnabled: boolean = false;
  @State private webDavAllowUntrustedHttps: boolean = false;
  @State private isWebDavSyncing: boolean = false;
  @State private webDavDiagnosticLines: WebDavDiagnosticLine[] = [];
  @State private showWebDavRestoreDialog: boolean = false;
  @State private showPlaintextWebDavBackupConfirm: boolean = false;
  @State private webDavRestoreFolders: WebDavPlaintextBackupFolder[] = [];
  @State private pendingWebDavRestoreFolderName: string = '';
  @State private pendingWebDavRestoreFolderUrl: string = '';
  @State private showConflictDialog: boolean = false;
  @State private conflictItems: SyncConflictItem[] = [];
  @State private pendingRemoteAccounts: OtpDisplayAccount[] = [];
  @State private pendingRemoteGroups: VaultGroup[] = [];
  @State private pendingRemoteUrls: VaultGroupUrl[] = [];
  @State private pendingRemoteLogins: VaultLogin[] = [];
  @State private pendingRemoteOtpTombstones: DeletedOtpTombstonePayload[] = [];
  @State private pendingRemoteVaultTombstones: DeletedVaultTombstonePayload[] = [];
  @State private pendingPullEndpointUrl: string = '';
  @State private pendingPullEtag: string = '';
  @State private pendingDeleteLoginId: string = '';
  @State private pendingPermanentDeleteAccountId: string = '';
  @State private pendingPermanentDeleteGroupId: string = '';
  @State private pendingPermanentDeleteLoginId: string = '';
  @State private linkingAccountId: string = '';
  private timerId: number = -1;
  private clipboardWriteGeneration: number = 0;
  private localSaveGeneration: number = 0;
  private lastSavedAppData: HarmonyAppData | undefined = undefined;
  private unlockedDataGeneration: number = 0;
  private nextAutoSyncAt: number = 0;
  private appDataLoaded: boolean = false;
  private appDataLoading: boolean = false;
  @StorageLink('twofaForeground') @Watch('onForegroundChanged') private isForeground: boolean = true;
  private unlockPromptTimerId: number = -1;
  private autoUnlockAttempted: boolean = false;
  private activeAuth: userAuth.UserAuthInstance | undefined = undefined;
  private lastInteractionEpochSeconds: number = Math.floor(Date.now() / 1000);

  aboutToAppear(): void {
    this.timerId = setInterval(() => {
      this.currentEpochSeconds = Math.floor(Date.now() / 1000);
      if (!this.isForeground && this.isUnlocked) {
        this.clearUnlockedData();
      } else if (this.isForeground && (this.isUnlocked || this.showLocalRecoveryDialog) &&
        this.now() - this.lastInteractionEpochSeconds >= 5 * 60) {
        this.clearUnlockedData();
      } else if (this.isForeground && !this.isUnlocked && !this.isAuthPromptVisible && !this.appDataLoading &&
        !this.showLocalRecoveryDialog && !this.isLocalRecoveryRunning) {
        if (this.pendingLocalRecoveryUri.length > 0) this.beginLocalRecovery();
        else if (!this.localReadError) this.scheduleAppUnlock();
      }
      if (this.appDataLoaded && this.isUnlocked && this.isForeground && this.webDavConfig.enabled &&
        !this.isWebDavSyncing && !this.showConflictDialog && !this.showWebDavRestoreDialog &&
        !this.showWebDavDialog && this.pendingLocalImportText.length === 0 && !this.isLocalImportRunning && this.now() >= this.nextAutoSyncAt &&
        this.syncOutbox.some((item: SyncOutboxItem): boolean => item.status === 'PENDING')) {
        this.triggerWebDavPush(true);
      }
    }, 1000);
    this.scheduleAppUnlock();
  }

  aboutToDisappear(): void {
    if (this.timerId >= 0) {
      clearInterval(this.timerId);
      this.timerId = -1;
    }
    if (this.unlockPromptTimerId >= 0) {
      clearTimeout(this.unlockPromptTimerId);
      this.unlockPromptTimerId = -1;
    }
  }

  private onForegroundChanged(): void {
    // 加载和系统认证尚未完成时同样需要失效会话，不能等解锁后的一秒定时器。
    if (!this.isForeground) this.clearUnlockedData();
  }

  private loadAppData(unlockAfterLoad: boolean = false): void {
    if (this.appDataLoading) return;
    const generation = this.unlockedDataGeneration;
    this.appDataLoading = true;
    OtpStore.loadAppData(getContext(this)).then((data: HarmonyAppData) => {
      if (generation !== this.unlockedDataGeneration || !this.isForeground) return;
      this.accounts = this.sortAccounts(data.otpAccounts);
      this.vaultGroups = this.sortGroups(data.vaultGroups);
      this.vaultUrls = this.sortUrls(data.vaultUrls);
      this.vaultLogins = this.sortLogins(data.vaultLogins);
      this.deletedOtpTombstones = data.deletedOtpTombstones;
      this.deletedVaultTombstones = data.deletedVaultTombstones;
      this.webDavConfig = data.webDavConfig;
      this.lastSavedAppData = JSON.parse(JSON.stringify(data)) as HarmonyAppData;
      this.syncOutbox = expireSyncItems(data.syncOutbox, this.now(), this.webDavOutboxRetrySeconds());
      this.appDataLoaded = true;
      this.localReadError = false;
      this.pendingLocalRecoveryUri = '';
      this.nextAutoSyncAt = this.now() + 5;
      this.isUnlocked = unlockAfterLoad;
      if (!unlockAfterLoad) {
        this.scheduleAppUnlock();
      } else {
        this.lastInteractionEpochSeconds = this.now();
        // 文件选择器触发退后台时，只恢复选择结果，须再次确认才能读写。
        if (this.backupFileUri.length > 0) this.showBackupDialog = true;
      }
      this.selectedVaultGroupId = '';
      if (OtpStore.keyProtectionWarning.length > 0) {
        this.toast(OtpStore.keyProtectionWarning);
      }
    }).catch((error: Error) => {
      if (generation !== this.unlockedDataGeneration || !this.isForeground) return;
      const code = (error as Object as Record<string, Object>)['code'];
      this.localReadError = true;
      this.authMessage = `读取本地数据失败${code === undefined ? '' : ` (${code})`}：${error.message}。原始数据已保留，请重试。`;
      this.toast(this.authMessage);
    }).finally(() => {
      this.appDataLoading = false;
    });
  }

  private saveAll(silent: boolean = false): Promise<boolean> {
    if (!this.appDataLoaded) {
      return Promise.resolve(false);
    }
    this.applyRetentionPolicy();
    const generation = ++this.localSaveGeneration;
    const session = this.unlockedDataGeneration;
    // 用独立快照记录真正成功落盘的状态，连续失败不能回滚到上一次未保存的编辑。
    const data = JSON.parse(JSON.stringify(this.currentAppData())) as HarmonyAppData;
    return OtpStore.saveAppData(getContext(this), data).then((): boolean => {
      if (session === this.unlockedDataGeneration && this.isUnlocked && this.appDataLoaded) {
        this.lastSavedAppData = data;
      }
      return true;
    }).catch((error: Error): boolean => {
      if (session === this.unlockedDataGeneration && this.isUnlocked && this.appDataLoaded) {
        if (generation === this.localSaveGeneration && this.lastSavedAppData !== undefined) {
          this.applyAppData(JSON.parse(JSON.stringify(this.lastSavedAppData)) as HarmonyAppData);
        }
        if (!silent) this.toast(`保存本地数据失败：${error.message}`);
      }
      return false;
    });
  }

  private currentAppData(): HarmonyAppData {
    return {
      otpAccounts: this.accounts,
      vaultGroups: this.vaultGroups,
      vaultUrls: this.vaultUrls,
      vaultLogins: this.vaultLogins,
      deletedOtpTombstones: this.deletedOtpTombstones,
      deletedVaultTombstones: this.deletedVaultTombstones,
      webDavConfig: this.webDavConfig,
      syncOutbox: this.syncOutbox,
      security: defaultAppData().security,
    };
  }

  private applyAppData(data: HarmonyAppData): void {
    this.accounts = data.otpAccounts;
    this.vaultGroups = data.vaultGroups;
    this.vaultUrls = data.vaultUrls;
    this.vaultLogins = data.vaultLogins;
    this.deletedOtpTombstones = data.deletedOtpTombstones;
    this.deletedVaultTombstones = data.deletedVaultTombstones;
    this.webDavConfig = data.webDavConfig;
    this.syncOutbox = data.syncOutbox;
  }

  private applyRetentionPolicy(): void {
    this.syncOutbox = expireSyncItems(this.syncOutbox, this.now(), this.webDavOutboxRetrySeconds());
    const cutoffs = this.currentWebDavCutoffs();
    this.deletedOtpTombstones = this.currentOtpTombstones().filter((tombstone: DeletedOtpTombstonePayload): boolean => {
      return tombstone.deletedAtEpochSeconds >= cutoffs.tombstoneCutoffEpochSeconds;
    });
    this.deletedVaultTombstones = this.currentVaultTombstones().filter((tombstone: DeletedVaultTombstonePayload): boolean => {
      return tombstone.deletedAtEpochSeconds >= cutoffs.tombstoneCutoffEpochSeconds;
    });
    const expiredIds = new Set<string>();
    this.accounts = this.sortAccounts(this.accounts.filter((account: OtpDisplayAccount): boolean => {
      const keep = account.deletedAtEpochSeconds === 0 || account.deletedAtEpochSeconds >= cutoffs.trashCutoffEpochSeconds;
      if (!keep) expiredIds.add(account.id);
      return keep;
    }));
    if (expiredIds.size > 0) {
      this.vaultLogins = this.vaultLogins.map((login: VaultLogin): VaultLogin =>
        expiredIds.has(login.linkedOtpAccountId) ? this.copyLogin(login, { linkedOtpAccountId: '', updatedAtEpochSeconds: this.now() }) : login);
    }
    this.vaultGroups = this.sortGroups(this.vaultGroups.filter((group: VaultGroup): boolean => {
      return group.deletedAtEpochSeconds === 0 || group.deletedAtEpochSeconds >= cutoffs.trashCutoffEpochSeconds;
    }));
    const groupIds = this.vaultGroups.map((group: VaultGroup): string => group.id);
    this.vaultLogins = this.sortLogins(this.vaultLogins.filter((login: VaultLogin): boolean => {
      const groupExists = groupIds.indexOf(login.groupId) >= 0;
      const retained = login.deletedAtEpochSeconds === 0 || login.deletedAtEpochSeconds >= cutoffs.trashCutoffEpochSeconds;
      return groupExists && retained;
    }));
    this.vaultUrls = this.sortUrls(this.vaultUrls.filter((url: VaultGroupUrl): boolean => groupIds.indexOf(url.groupId) >= 0));
    if (this.selectedVaultGroupId.length > 0 && groupIds.indexOf(this.selectedVaultGroupId) < 0) {
      this.selectedVaultGroupId = '';
    }
  }

  private currentWebDavCutoffs(): WebDavCutoffs {
    const now = this.now();
    try {
      return webDavCutoffs(now);
    } catch (_error) {
      return {
        trashCutoffEpochSeconds: now - 30 * 24 * 60 * 60,
        tombstoneCutoffEpochSeconds: now - 90 * 24 * 60 * 60,
      };
    }
  }

  private webDavOutboxRetrySeconds(): number {
    try {
      return webDavPolicy().outboxRetrySeconds;
    } catch (_error) {
      return 7 * 24 * 60 * 60;
    }
  }

  private async saveAccounts(nextAccounts: OtpDisplayAccount[], successMessage: string = ''): Promise<boolean> {
    if (!this.isUnlocked || !this.appDataLoaded || !this.isForeground) return false;
    const session = this.unlockedDataGeneration;
    const changedIds = this.changedAccountIds(this.accounts, nextAccounts);
    this.accounts = this.sortAccounts(nextAccounts);
    changedIds.forEach((id: string) => {
      this.enqueueSync('OTP_UPSERT', '验证码账号已变更', 'OTP', id);
    });
    const saved = await this.saveAll();
    // 保存仍可完成，但旧会话不能驱动新会话关闭表单或清空输入。
    if (session !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return false;
    if (saved && successMessage.length > 0 && this.isUnlocked && session === this.unlockedDataGeneration) {
      this.toast(successMessage);
    }
    return saved;
  }

  private reorderVisibleAccounts(from: number, to: number): void {
    const visible = this.visibleAccounts();
    if (from < 0 || to < 0 || from >= visible.length || to >= visible.length || from === to) {
      return;
    }
    const activeAccounts = this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds === 0);
    const fromId = visible[from].id;
    const toId = visible[to].id;
    const fromIndex = activeAccounts.findIndex((account: OtpDisplayAccount): boolean => account.id === fromId);
    const toIndex = activeAccounts.findIndex((account: OtpDisplayAccount): boolean => account.id === toId);
    if (fromIndex < 0 || toIndex < 0) {
      return;
    }
    const reordered = activeAccounts.slice();
    const moved = reordered.splice(fromIndex, 1)[0];
    reordered.splice(toIndex, 0, moved);
    const now = this.now();
    const reindexed = reordered.map((account: OtpDisplayAccount, index: number): OtpDisplayAccount => {
      if (account.sortIndex === index) {
        return account;
      }
      return this.copyAccount(account, { sortIndex: index, updatedAtEpochSeconds: now });
    });
    this.accounts = this.sortAccounts(this.accounts.map((account: OtpDisplayAccount): OtpDisplayAccount => {
      const next = reindexed.find((item: OtpDisplayAccount): boolean => item.id === account.id);
      return next === undefined ? account : next;
    }));
    this.enqueueSync('OTP_REORDER', '验证码排序已变更', 'OTP', '');
    this.saveAll();
  }

  private async saveVault(
    nextGroups: VaultGroup[], nextLogins: VaultLogin[], nextUrls?: VaultGroupUrl[], successMessage: string = '',
  ): Promise<boolean> {
    if (!this.isUnlocked || !this.appDataLoaded || !this.isForeground) return false;
    const session = this.unlockedDataGeneration;
    const resolvedNextUrls = nextUrls === undefined ? this.vaultUrls : nextUrls;
    const changedGroupIds = this.changedGroupIds(this.vaultGroups, nextGroups);
    const changedLoginIds = this.changedLoginIds(this.vaultLogins, nextLogins);
    const changedUrlIds = this.changedUrlIds(this.vaultUrls, resolvedNextUrls);
    this.vaultGroups = this.sortGroups(nextGroups);
    this.vaultLogins = this.sortLogins(nextLogins);
    this.vaultUrls = this.sortUrls(resolvedNextUrls);
    changedGroupIds.forEach((id: string) => {
      this.enqueueSync('VAULT_GROUP_UPSERT', '密码分组已变更', 'VAULT_GROUP', id);
    });
    changedUrlIds.forEach((id: string) => {
      // 单独删除网站时，地址、墓碑和待同步记录必须在同一次保存中落盘。
      if (resolvedNextUrls.some((url: VaultGroupUrl): boolean => url.id === id)) {
        this.enqueueSync('VAULT_URL_UPSERT', '分组网站已变更', 'VAULT_URL', id);
      } else {
        this.deletedVaultTombstones = this.upsertVaultTombstone(this.deletedVaultTombstones, 'URL', id, this.now());
        this.enqueueSync('VAULT_URL_DELETE', '删除网站地址', 'VAULT_URL', id);
      }
    });
    changedLoginIds.forEach((id: string) => {
      this.enqueueSync('VAULT_LOGIN_UPSERT', '密码账号已变更', 'VAULT_LOGIN', id);
    });
    const saved = await this.saveAll();
    if (session !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return false;
    if (saved && successMessage.length > 0 && this.isUnlocked && session === this.unlockedDataGeneration) {
      this.toast(successMessage);
    }
    return saved;
  }

  private sortAccounts(items: OtpDisplayAccount[]): OtpDisplayAccount[] {
    return items.sort((left: OtpDisplayAccount, right: OtpDisplayAccount) => left.sortIndex - right.sortIndex);
  }

  private sortGroups(items: VaultGroup[]): VaultGroup[] {
    return items.sort((left: VaultGroup, right: VaultGroup) => left.sortIndex - right.sortIndex);
  }

  private sortUrls(items: VaultGroupUrl[]): VaultGroupUrl[] {
    return items.sort((left: VaultGroupUrl, right: VaultGroupUrl) => left.sortIndex - right.sortIndex);
  }

  private sortLogins(items: VaultLogin[]): VaultLogin[] {
    return items.sort((left: VaultLogin, right: VaultLogin) => left.sortIndex - right.sortIndex);
  }

  private visibleAccounts(): OtpDisplayAccount[] {
    const query = this.searchQuery.trim().toLowerCase();
    return this.accounts.filter((account: OtpDisplayAccount): boolean => {
      if (account.deletedAtEpochSeconds > 0) {
        return false;
      }
      if (query.length === 0) {
        return true;
      }
      return account.issuer.toLowerCase().includes(query) ||
        account.accountName.toLowerCase().includes(query) ||
        this.linkedLoginsForAccount(account.id).some((login: VaultLogin): boolean =>
          login.title.toLowerCase().includes(query) ||
          login.username.toLowerCase().includes(query) ||
          login.notes.toLowerCase().includes(query));
    });
  }

  private deletedAccounts(): OtpDisplayAccount[] {
    return this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds > 0);
  }

  // 分组软删除时保留子账号和关联，普通搜索、详情及关联入口只显示活动分组中的账号。
  private isActiveLogin(login: VaultLogin): boolean {
    return login.deletedAtEpochSeconds === 0 && this.vaultGroups.some((group: VaultGroup): boolean =>
      group.id === login.groupId && group.deletedAtEpochSeconds === 0);
  }

  private linkedLoginsForAccount(accountId: string): VaultLogin[] {
    return this.vaultLogins.filter((login: VaultLogin): boolean => {
      return this.isActiveLogin(login) && login.linkedOtpAccountId === accountId;
    });
  }

  private linkableLoginsForAccount(accountId: string): VaultLogin[] {
    return this.vaultLogins.filter((login: VaultLogin): boolean => {
      return this.isActiveLogin(login) && (login.linkedOtpAccountId.length === 0 || login.linkedOtpAccountId === accountId);
    });
  }

  private availableOtpAccountsForLogin(loginId: string): OtpDisplayAccount[] {
    return this.accounts.filter((account: OtpDisplayAccount): boolean => {
      if (account.deletedAtEpochSeconds > 0) {
        return false;
      }
      const linkedLogin = this.vaultLogins.find((login: VaultLogin): boolean => {
        return login.linkedOtpAccountId === account.id;
      });
      return linkedLogin === undefined || linkedLogin.id === loginId;
    });
  }

  private visibleGroups(): VaultGroup[] {
    const query = this.vaultSearchQuery.trim().toLowerCase();
    return this.vaultGroups.filter((group: VaultGroup): boolean => {
      if (group.deletedAtEpochSeconds !== 0) {
        return false;
      }
      if (query.length === 0) {
        return true;
      }
      return group.name.toLowerCase().includes(query) ||
        this.vaultUrls.filter((url: VaultGroupUrl): boolean => url.groupId === group.id)
          .some((url: VaultGroupUrl): boolean => url.label.toLowerCase().includes(query) || url.url.toLowerCase().includes(query)) ||
        this.vaultLogins.filter((login: VaultLogin): boolean => login.groupId === group.id && login.deletedAtEpochSeconds === 0)
          .some((login: VaultLogin): boolean => login.title.toLowerCase().includes(query) ||
            login.username.toLowerCase().includes(query) || login.notes.toLowerCase().includes(query));
    });
  }

  private deletedGroups(): VaultGroup[] {
    return this.vaultGroups.filter((group: VaultGroup): boolean => group.deletedAtEpochSeconds > 0);
  }

  private selectedGroup(): VaultGroup | undefined {
    return this.vaultGroups.find((group: VaultGroup): boolean => {
      return group.id === this.selectedVaultGroupId && group.deletedAtEpochSeconds === 0;
    });
  }

  private visibleUrls(groupId: string): VaultGroupUrl[] {
    return this.vaultUrls.filter((url: VaultGroupUrl): boolean => url.groupId === groupId);
  }

  // 删除需验证组内的全部密码，包括单独进入回收站及被搜索条件过滤掉的账号。
  private totalLoginCount(groupId: string): number {
    return this.vaultLogins.filter((login: VaultLogin): boolean => login.groupId === groupId).length;
  }

  private activeLogins(groupId: string): VaultLogin[] {
    return this.vaultLogins.filter((login: VaultLogin): boolean => {
      return login.deletedAtEpochSeconds === 0 && login.groupId === groupId;
    });
  }

  private groupOtpCount(groupId: string): number {
    return this.activeLogins(groupId).filter((login: VaultLogin): boolean => {
      return login.linkedOtpAccountId.length > 0;
    }).length;
  }

  private linkedOtpAccount(login: VaultLogin): OtpDisplayAccount | undefined {
    return this.accounts.find((item: OtpDisplayAccount): boolean =>
      item.id === login.linkedOtpAccountId && item.deletedAtEpochSeconds === 0);
  }

  private groupForLogin(login: VaultLogin): VaultGroup | undefined {
    return this.vaultGroups.find((group: VaultGroup): boolean => group.id === login.groupId);
  }

  private primaryUrlForGroup(groupId: string): VaultGroupUrl | undefined {
    return this.vaultUrls.find((url: VaultGroupUrl): boolean => url.groupId === groupId);
  }

  private visibleLogins(groupId: string): VaultLogin[] {
    const query = this.vaultSearchQuery.trim().toLowerCase();
    return this.vaultLogins.filter((login: VaultLogin): boolean => {
      if (login.deletedAtEpochSeconds !== 0 || login.groupId !== groupId) {
        return false;
      }
      if (query.length === 0) {
        return true;
      }
      return login.title.toLowerCase().includes(query) ||
        login.username.toLowerCase().includes(query) ||
        login.notes.toLowerCase().includes(query);
    });
  }

  private deletedLogins(): VaultLogin[] {
    return this.vaultLogins.filter((login: VaultLogin): boolean => login.deletedAtEpochSeconds > 0);
  }

  private activeOtpCount(): number {
    return this.accounts.filter((item: OtpDisplayAccount): boolean => item.deletedAtEpochSeconds === 0).length;
  }

  private resetForm(): void {
    this.editingAccountId = '';
    this.pendingDuplicateId = '';
    this.formIssuer = '';
    this.formAccountName = '';
    this.formSecret = '';
    this.formSecretVisible = false;
    this.formUri = '';
    this.formType = OtpType.TOTP;
    this.formAlgorithm = OtpAlgorithm.SHA1;
    this.formDigits = '6';
    this.formPeriod = '30';
    this.formCounter = '0';
  }

  private openAddForm(): void {
    this.resetForm();
    this.showAddMenu = false;
    this.showAccountForm = true;
  }

  private openEditForm(account: OtpDisplayAccount): void {
    this.editingAccountId = account.id;
    this.pendingDuplicateId = '';
    this.formIssuer = account.issuer;
    this.formAccountName = account.accountName;
    this.formSecret = '';
    this.formSecretVisible = false;
    this.formUri = '';
    this.formType = account.type;
    this.formAlgorithm = account.algorithm;
    this.formDigits = account.digits.toString();
    this.formPeriod = account.periodSeconds.toString();
    this.formCounter = account.counter.toString();
    this.showAccountForm = true;
  }

  private buildFormAccount(): OtpDisplayAccount {
    if (this.formUri.trim().length > 0) {
      return parseOtpAuthUri(this.formUri);
    }
    const existing = this.accounts.find((account: OtpDisplayAccount): boolean => account.id === this.editingAccountId);
    const input: CreateOtpAccountInput = {
      issuer: this.formIssuer,
      accountName: this.formAccountName,
      secretBase32: this.formSecret.trim().length === 0 && existing !== undefined ? existing.secretBase32 : this.formSecret,
      type: this.formType,
      algorithm: this.formAlgorithm,
      digits: this.formType === OtpType.STEAM ? 5 : Number.parseInt(this.formDigits, 10),
      periodSeconds: Number.parseInt(this.formPeriod, 10),
      counter: Number.parseInt(this.formCounter, 10),
    };
    return createOtpAccount(input);
  }

  private async submitForm(overwriteDuplicate: boolean = false): Promise<void> {
    try {
      if (this.editingAccountId.length > 0 && !this.accounts.some((item: OtpDisplayAccount): boolean =>
        item.id === this.editingAccountId && item.deletedAtEpochSeconds === 0)) {
        this.toast('验证码已删除，请重新选择。');
        return;
      }
      const builtAccount = this.buildFormAccount();
      const now = this.now();
      const duplicate = this.accounts.find((account: OtpDisplayAccount): boolean => {
        return account.secretBase32 === builtAccount.secretBase32 &&
          account.id !== this.editingAccountId &&
          account.deletedAtEpochSeconds === 0;
      });
      // 编辑不能把两个账号改成相同密钥。新增时的覆盖确认只适用于弹窗中原来的目标。
      if (duplicate !== undefined && this.editingAccountId.length > 0) {
        this.toast('其他账号已使用此密钥，请检查后重试。');
        return;
      }
      if (overwriteDuplicate && (duplicate === undefined || duplicate.id !== this.pendingDuplicateId)) {
        this.pendingDuplicateId = '';
        this.toast('重复账号已变化，请重新确认。');
        return;
      }
      if (duplicate !== undefined && !overwriteDuplicate) {
        this.pendingDuplicateId = duplicate.id;
        return;
      }

      let nextAccounts: OtpDisplayAccount[];
      if (this.editingAccountId.length > 0) {
        nextAccounts = this.accounts.map((account: OtpDisplayAccount): OtpDisplayAccount => {
          if (account.id !== this.editingAccountId) {
            return account;
          }
          return this.copyAccount(account, {
            issuer: builtAccount.issuer,
            accountName: builtAccount.accountName,
            secretBase32: builtAccount.secretBase32,
            type: builtAccount.type,
            algorithm: builtAccount.algorithm,
            digits: builtAccount.digits,
            counter: builtAccount.counter,
            periodSeconds: builtAccount.periodSeconds,
            updatedAtEpochSeconds: now,
          });
        });
      } else if (duplicate !== undefined && overwriteDuplicate) {
        nextAccounts = this.accounts.map((account: OtpDisplayAccount): OtpDisplayAccount => {
          if (account.id !== duplicate.id) {
            return account;
          }
          return this.copyAccount(account, {
            issuer: builtAccount.issuer,
            accountName: builtAccount.accountName,
            secretBase32: builtAccount.secretBase32,
            type: builtAccount.type,
            algorithm: builtAccount.algorithm,
            digits: builtAccount.digits,
            counter: builtAccount.counter,
            periodSeconds: builtAccount.periodSeconds,
            updatedAtEpochSeconds: now,
          });
        });
      } else {
        nextAccounts = this.accounts.concat([builtAccount]);
      }

      if (!await this.saveAccounts(nextAccounts)) {
        return;
      }
      this.showAccountForm = false;
      this.resetForm();
      this.toast('已保存账号。');
    } catch (error) {
      this.toast((error as Error).message);
    }
  }

  private async importOtpText(text: string): Promise<boolean> {
    if (!this.isUnlocked || !this.appDataLoaded || !this.isForeground) return false;
    try {
      const accounts = this.parseImportText(text);
      if (accounts.length === 0) {
        this.toast('没有可导入的账号。');
        return false;
      }
      const plan = this.createOtpImportPlan(accounts, false);
      if (plan.status === 'DUPLICATE_SECRET') {
        const plannedAccounts = plan.importedAccounts.map((item: Object): OtpDisplayAccount => {
          return this.accountFromJson(item as Record<string, Object>);
        });
        this.pendingDuplicateImportAccounts = plannedAccounts.length > 0 ? plannedAccounts : accounts;
        this.pendingDuplicateImportCount = plan.duplicateCount;
        return false;
      }
      return await this.applyOtpImportPlan(plan);
    } catch (error) {
      this.toast((error as Error).message);
      return false;
    }
  }

  private createOtpImportPlan(accounts: OtpDisplayAccount[], overwriteExisting: boolean): OtpImportPlan {
    return planOtpImport(
      this.otpAccountsDocumentForRust(this.accounts),
      this.otpAccountsDocumentForRust(accounts),
      overwriteExisting,
      false,
      this.now(),
    );
  }

  private otpAccountsDocumentForRust(accounts: OtpDisplayAccount[]): string {
    const document: RustOtpAccountsDocumentJson = {
      accounts: accounts.map((account: OtpDisplayAccount): WebDavAccountJson => this.accountToWebDavJson(account)),
    };
    return JSON.stringify(document);
  }

  private async applyOtpImportPlan(plan: OtpImportPlan): Promise<boolean> {
    const accountsToUpsert = plan.accountsToUpsert.map((item: Object): OtpDisplayAccount => {
      return this.accountFromJson(item as Record<string, Object>);
    });
    if (accountsToUpsert.length === 0) {
      this.toast('没有可导入的账号。');
      return false;
    }
    let nextAccounts = this.accounts.slice();
    accountsToUpsert.forEach((account: OtpDisplayAccount) => {
      const existing = nextAccounts.find((item: OtpDisplayAccount): boolean => item.id === account.id);
      nextAccounts = existing === undefined ?
        nextAccounts.concat([account]) :
        nextAccounts.map((item: OtpDisplayAccount): OtpDisplayAccount => item.id === account.id ? account : item);
    });
    return await this.saveAccounts(nextAccounts, `已导入 ${plan.importedCount} 个账号。`);
  }

  private async confirmDuplicateImport(): Promise<void> {
    const accounts = this.pendingDuplicateImportAccounts.slice();
    try {
      if (await this.applyOtpImportPlan(this.createOtpImportPlan(accounts, true))) {
        this.pendingDuplicateImportAccounts = [];
        this.pendingDuplicateImportCount = 0;
      }
    } catch (error) {
      this.toast((error as Error).message);
    }
  }

  private cancelDuplicateImport(): void {
    this.pendingDuplicateImportAccounts = [];
    this.pendingDuplicateImportCount = 0;
  }

  private startCameraScan(targetLogin: VaultLogin | undefined = undefined): void {
    const generation = this.unlockedDataGeneration;
    this.showAddMenu = false;
    scanBarcode.startScanForResult(getContext(this), { enableAlbum: true }).then((result: scanBarcode.ScanResult) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      if (targetLogin === undefined) {
        this.importOtpText(result.originalValue);
      } else {
        this.importAndLinkOtpText(result.originalValue, targetLogin);
      }
    }).catch(() => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.toast('未读取到二维码。');
    });
  }

  private async importAndLinkOtpText(text: string, targetLogin: VaultLogin): Promise<void> {
    if (!this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
    try {
      const imported = this.parseImportText(text);
      if (imported.length !== 1) {
        throw new Error('一个账号只能关联 1 个验证码，请扫描单个 otpauth:// 二维码。');
      }
      const parsed = imported[0];
      if (!this.vaultLogins.some((login: VaultLogin): boolean => login.id === targetLogin.id && this.isActiveLogin(login))) {
        throw new Error('目标账号不存在，请重新选择账号。');
      }
      const existing = this.accounts.find((account: OtpDisplayAccount): boolean =>
        account.deletedAtEpochSeconds === 0 && account.secretBase32 === parsed.secretBase32);
      const account = existing === undefined ? parsed : existing;
      if (this.vaultLogins.some((login: VaultLogin): boolean =>
        login.id !== targetLogin.id && login.linkedOtpAccountId === account.id)) {
        throw new Error('此验证码已关联其他账号，请先解除原关联或检查回收站。');
      }
      if (existing === undefined) {
        // 创建 OTP 与调整关联作为同一个完整快照保存，不能分两次写入。
        this.accounts = this.accounts.concat([account]);
        this.enqueueSync('OTP_UPSERT', '验证码账号已变更', 'OTP', account.id);
      }
      const now = this.now();
      await this.saveVault(this.vaultGroups, this.vaultLogins.map((login: VaultLogin): VaultLogin => {
        if (login.id === targetLogin.id) {
          return this.copyLogin(login, { linkedOtpAccountId: account.id, updatedAtEpochSeconds: now });
        }
        return login;
      }), undefined, '已扫码创建并关联 2FA。');
    } catch (error) {
      this.toast((error as Error).message);
    }
  }

  private startGalleryScan(): void {
    const generation = this.unlockedDataGeneration;
    this.showAddMenu = false;
    const picker = new photoAccessHelper.PhotoViewPicker();
    const options = new photoAccessHelper.PhotoSelectOptions();
    options.MIMEType = photoAccessHelper.PhotoViewMIMETypes.IMAGE_TYPE;
    options.maxSelectNumber = 1;
    picker.select(options).then((result: photoAccessHelper.PhotoSelectResult) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      if (result.photoUris.length === 0) {
        return;
      }
      detectBarcode.decode({ uri: result.photoUris[0] }).then((items: scanBarcode.ScanResult[]) => {
        if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
        if (items.length === 0) {
          this.toast('图片中没有识别到二维码。');
          return;
        }
        this.importOtpText(items[0].originalValue);
      }).catch(() => {
        if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
        this.toast('识别图片二维码失败。');
      });
    }).catch(() => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.toast('未选择图片。');
    });
  }

  private moveToTrash(account: OtpDisplayAccount): void {
    const now = this.now();
    this.saveAccounts(this.accounts.map((item: OtpDisplayAccount): OtpDisplayAccount => {
      if (item.id !== account.id) {
        return item;
      }
      return this.copyAccount(item, { deletedAtEpochSeconds: now, updatedAtEpochSeconds: now });
    }), `已移入回收站：${account.issuer}`);
  }

  private requestDeleteAccount(account: OtpDisplayAccount): void {
    this.pendingDeleteAccountId = account.id;
  }

  private restoreAccount(account: OtpDisplayAccount): void {
    const now = this.now();
    this.deletedOtpTombstones = this.removeOtpTombstone(this.deletedOtpTombstones, account);
    this.saveAccounts(this.accounts.map((item: OtpDisplayAccount): OtpDisplayAccount => {
      if (item.id !== account.id) {
        return item;
      }
      return this.copyAccount(item, { deletedAtEpochSeconds: 0, updatedAtEpochSeconds: now });
    }), `已恢复：${account.issuer}`);
  }

  private async permanentlyDelete(account: OtpDisplayAccount): Promise<void> {
    if (!this.accounts.some((item: OtpDisplayAccount): boolean => item.id === account.id &&
      item.deletedAtEpochSeconds > 0 && item.deletedAtEpochSeconds === account.deletedAtEpochSeconds)) {
      this.toast('回收站内容已变化，请重新选择。');
      return;
    }
    const session = this.unlockedDataGeneration;
    const deletedAt = this.now();
    this.deletedOtpTombstones = this.upsertOtpTombstone(this.deletedOtpTombstones, account, deletedAt);
    this.accounts = this.accounts.filter((item: OtpDisplayAccount): boolean => item.id !== account.id);
    this.vaultLogins = this.vaultLogins.map((login: VaultLogin): VaultLogin => {
      if (login.linkedOtpAccountId !== account.id) {
        return login;
      }
      return this.copyLogin(login, { linkedOtpAccountId: '', updatedAtEpochSeconds: this.now() });
    });
    this.enqueueSync('OTP_DELETE', '验证码账号已彻底删除', 'OTP', account.id);
    if (await this.saveAll() && this.isUnlocked && session === this.unlockedDataGeneration) {
      this.toast(`已彻底删除：${account.issuer}`);
    }
  }

  private requestShowQr(account: OtpDisplayAccount): void {
    this.requestSystemAuth('验证后展示二维码', '身份验证未通过，二维码未展示。', () => {
      this.showQrAccountId = account.id;
    });
  }

  private requestAppUnlock(): void {
    if (!this.isForeground || this.isUnlocked || this.isAuthPromptVisible || this.appDataLoading) {
      return;
    }
    // 用户取消后停留在锁屏页，直到手动重试或重新进入前台。
    this.autoUnlockAttempted = true;
    this.requestSystemAuth('解锁 2FA', '需要完成系统身份验证后才能使用。', () => {
      this.authMessage = '';
      if (this.appDataLoaded) {
        this.isUnlocked = true;
        this.lastInteractionEpochSeconds = this.now();
      } else {
        this.loadAppData(true);
      }
    });
  }

  private clearUnlockedData(): void {
    // 使锁定前的异步请求失效，重新解锁也不能接收旧会话的恢复结果。
    this.unlockedDataGeneration += 1;
    this.autoUnlockAttempted = false;
    if (this.unlockPromptTimerId >= 0) {
      clearTimeout(this.unlockPromptTimerId);
      this.unlockPromptTimerId = -1;
    }
    // 认证服务可能不回调，先释放页面的等待状态。过期结果也不能关闭下一次认证。
    const auth = this.activeAuth;
    this.activeAuth = undefined;
    this.isAuthPromptVisible = false;
    if (auth !== undefined) {
      try { auth.cancel(); } catch (_) {}
    }
    if (!this.localReadError) this.authMessage = '';
    this.lastSavedAppData = undefined;
    this.showLocalRecoveryDialog = false;
    this.localRecoveryPreview = '';
    this.isUnlocked = false;
    this.accounts = [];
    this.vaultGroups = [];
    this.vaultUrls = [];
    this.vaultLogins = [];
    this.deletedOtpTombstones = [];
    this.deletedVaultTombstones = [];
    this.syncOutbox = [];
    this.webDavConfig = defaultAppData().webDavConfig;
    this.appDataLoaded = false;
    this.viewingLoginPasswordVisible = false;
    this.viewingLoginId = '';
    this.showQrAccountId = '';
    this.selectedVaultGroupId = '';
    this.searchQuery = '';
    this.vaultSearchQuery = '';
    this.showAccountForm = false;
    this.showGroupForm = false;
    this.showUrlForm = false;
    this.showLoginForm = false;
    this.showAddMenu = false;
    this.showSyncDetails = false;
    this.showBackupDialog = false;
    this.backupFileUri = '';
    this.backupRequiresPassword = false;
    this.isBackupBusy = false;
    this.showTrashDialog = false;
    this.showTrashPage = false;
    this.showWebDavDialog = false;
    this.isSavingWebDavConfig = false;
    this.showWebDavRestoreDialog = false;
    this.showPlaintextWebDavBackupConfirm = false;
    this.showConflictDialog = false;
    this.editingAccountId = '';
    this.activeAccountMenuId = '';
    this.pendingDuplicateId = '';
    this.pendingDuplicateImportAccounts = [];
    this.pendingDuplicateImportCount = 0;
    this.formIssuer = '';
    this.formAccountName = '';
    this.formSecret = '';
    this.formSecretVisible = false;
    this.formUri = '';
    this.editingGroupId = '';
    this.groupNameInput = '';
    this.groupUrlInput = '';
    this.editingUrl = undefined;
    this.savingUrl = false;
    this.pendingDeleteUrlId = '';
    this.urlLabelInput = '';
    this.urlValueInput = '';
    this.editingLoginId = '';
    this.activeLoginMenuId = '';
    this.pendingDuplicateLoginId = '';
    this.loginTitle = '';
    this.loginUsername = '';
    this.loginPassword = '';
    this.loginNotes = '';
    this.loginOtpId = '';
    this.backupText = '';
    this.backupPassword = '';
    this.pendingLocalImportText = '';
    this.pendingLocalImportOtpCount = 0;
    this.pendingLocalImportGroupCount = 0;
    this.pendingLocalImportLoginCount = 0;
    this.isLocalImportConflict = false;
    this.localImportRevision = '';
    this.webDavExternalUrl = '';
    this.webDavInternalUrl = '';
    this.webDavUsername = '';
    this.webDavPassword = '';
    this.webDavSyncPassword = '';
    this.webDavSecretsVisible = false;
    this.webDavDiagnosticLines = [];
    this.webDavRestoreFolders = [];
    this.pendingWebDavRestoreFolderName = '';
    this.pendingWebDavRestoreFolderUrl = '';
    this.conflictItems = [];
    this.pendingRemoteAccounts = [];
    this.pendingRemoteGroups = [];
    this.pendingRemoteUrls = [];
    this.pendingRemoteLogins = [];
    this.pendingRemoteOtpTombstones = [];
    this.pendingRemoteVaultTombstones = [];
    this.pendingPullEndpointUrl = '';
    this.pendingPullEtag = '';
    this.pendingDeleteAccountId = '';
    this.pendingDeleteGroupId = '';
    this.pendingDeleteLoginId = '';
    this.pendingRestoreLoginId = '';
    this.pendingPermanentDeleteAccountId = '';
    this.pendingPermanentDeleteGroupId = '';
    this.pendingPermanentDeleteLoginId = '';
    this.linkingAccountId = '';
  }

  private scheduleAppUnlock(): void {
    if (!this.isForeground || this.autoUnlockAttempted || this.isUnlocked || this.isAuthPromptVisible ||
      this.showLocalRecoveryDialog || this.isLocalRecoveryRunning || this.unlockPromptTimerId >= 0) {
      return;
    }
    this.unlockPromptTimerId = setTimeout(() => {
      this.unlockPromptTimerId = -1;
      if (!this.autoUnlockAttempted && !this.localReadError) this.requestAppUnlock();
    }, 500);
  }

  private requestSystemAuth(title: string, failedMessage: string, onSuccess: () => void): void {
    if (this.isAuthPromptVisible || !this.isForeground) return;
    const plans = this.systemAuthPlans();
    this.startSystemAuthPlan(title, failedMessage, onSuccess, plans, 0, '');
  }

  private startSystemAuthPlan(
    title: string,
    failedMessage: string,
    onSuccess: () => void,
    plans: SystemAuthPlan[],
    planIndex: number,
    lastError: string,
  ): void {
    if (planIndex >= plans.length) {
      this.isAuthPromptVisible = false;
      this.authMessage = lastError.length > 0 ? `系统身份验证不可用：${lastError}` : '请先在系统设置中启用锁屏密码或生物识别。';
      this.toast(this.authMessage);
      return;
    }
    try {
      this.startSystemAuth(title, failedMessage, onSuccess, plans[planIndex], (errorMessage: string): void => {
        this.startSystemAuthPlan(title, failedMessage, onSuccess, plans, planIndex + 1, errorMessage);
      });
    } catch (error) {
      const errorMessage = `${plans[planIndex].label}: ${this.formatAuthError(error)}`;
      this.startSystemAuthPlan(title, failedMessage, onSuccess, plans, planIndex + 1, errorMessage);
    }
  }

  private startSystemAuth(
    title: string,
    failedMessage: string,
    onSuccess: () => void,
    plan: SystemAuthPlan,
    onTryNext: (errorMessage: string) => void,
  ): void {
    const generation = this.unlockedDataGeneration;
    const authParam: userAuth.AuthParam = {
      challenge: this.createAuthChallenge(),
      authType: plan.authTypes,
      authTrustLevel: plan.trustLevel,
    };
    const widgetParam: userAuth.WidgetParam = {
      title,
    };
    const authInstance = userAuth.getUserAuthInstance(authParam, widgetParam);
    const callback: userAuth.IAuthCallback = {
      onResult: (result: userAuth.UserAuthResult): void => {
        try {
          authInstance.off('result', callback);
        } catch (_) {
        }
        if (generation !== this.unlockedDataGeneration || !this.isForeground || this.activeAuth !== authInstance) return;
        this.activeAuth = undefined;
        this.isAuthPromptVisible = false;
        if (result.result === userAuth.UserAuthResultCode.SUCCESS) {
          onSuccess();
          return;
        }
        if (this.shouldTryNextAuthPlan(result.result)) {
          onTryNext(`${plan.label}: 错误码 ${result.result}`);
          return;
        }
        this.authMessage = `${failedMessage} 错误码：${result.result}`;
        this.toast(this.authMessage);
      },
    };
    authInstance.on('result', callback);
    this.activeAuth = authInstance;
    this.isAuthPromptVisible = true;
    this.authMessage = '请完成系统身份验证。';
    try {
      authInstance.start();
    } catch (error) {
      this.activeAuth = undefined;
      this.isAuthPromptVisible = false;
      try {
        authInstance.off('result', callback);
      } catch (_) {
      }
      throw new Error(this.formatAuthError(error));
    }
  }

  private shouldTryNextAuthPlan(resultCode: number): boolean {
    return resultCode === 401 ||
      resultCode === userAuth.UserAuthResultCode.TYPE_NOT_SUPPORT ||
      resultCode === userAuth.UserAuthResultCode.TRUST_LEVEL_NOT_SUPPORT ||
      resultCode === userAuth.UserAuthResultCode.INVALID_PARAMETERS ||
      resultCode === userAuth.UserAuthResultCode.NOT_ENROLLED;
  }

  private systemAuthPlans(): SystemAuthPlan[] {
    const pinFace: userAuth.UserAuthType[] = [userAuth.UserAuthType.PIN, userAuth.UserAuthType.FACE];
    const pinFingerprint: userAuth.UserAuthType[] = [userAuth.UserAuthType.PIN, userAuth.UserAuthType.FINGERPRINT];
    const pinOnly: userAuth.UserAuthType[] = [userAuth.UserAuthType.PIN];
    const faceOnly: userAuth.UserAuthType[] = [userAuth.UserAuthType.FACE];
    const fingerprintOnly: userAuth.UserAuthType[] = [userAuth.UserAuthType.FINGERPRINT];
    const plans: SystemAuthPlan[] = [
      { authTypes: pinFace, trustLevel: userAuth.AuthTrustLevel.ATL3, label: '系统密码/人脸 ATL3' },
      { authTypes: pinFingerprint, trustLevel: userAuth.AuthTrustLevel.ATL3, label: '系统密码/指纹 ATL3' },
      { authTypes: pinOnly, trustLevel: userAuth.AuthTrustLevel.ATL3, label: '系统密码 ATL3' },
      { authTypes: pinFace, trustLevel: userAuth.AuthTrustLevel.ATL2, label: '系统密码/人脸 ATL2' },
      { authTypes: pinFingerprint, trustLevel: userAuth.AuthTrustLevel.ATL2, label: '系统密码/指纹 ATL2' },
      { authTypes: pinOnly, trustLevel: userAuth.AuthTrustLevel.ATL2, label: '系统密码 ATL2' },
      { authTypes: faceOnly, trustLevel: userAuth.AuthTrustLevel.ATL2, label: '人脸 ATL2' },
      { authTypes: fingerprintOnly, trustLevel: userAuth.AuthTrustLevel.ATL2, label: '指纹 ATL2' },
      { authTypes: faceOnly, trustLevel: userAuth.AuthTrustLevel.ATL1, label: '人脸 ATL1' },
      { authTypes: fingerprintOnly, trustLevel: userAuth.AuthTrustLevel.ATL1, label: '指纹 ATL1' },
      { authTypes: faceOnly, trustLevel: userAuth.AuthTrustLevel.ATL3, label: '人脸 ATL3' },
      { authTypes: fingerprintOnly, trustLevel: userAuth.AuthTrustLevel.ATL3, label: '指纹 ATL3' },
      { authTypes: pinOnly, trustLevel: userAuth.AuthTrustLevel.ATL4, label: '系统密码 ATL4' },
    ];
    return plans;
  }

  private formatAuthError(error: Object): string {
    const record = error as Record<string, Object>;
    const code = record['code'] === undefined ? '' : `code=${record['code']} `;
    const message = (error as Error).message;
    if (message !== undefined && message.length > 0) {
      return `${code}${message}`;
    }
    return `${code}${error}`;
  }

  private createAuthChallenge(): Uint8Array {
    return cryptoFramework.createRandom().generateRandomSync(16).data;
  }

  private incrementHotp(account: OtpDisplayAccount): void {
    const now = this.now();
    this.saveAccounts(this.accounts.map((item: OtpDisplayAccount): OtpDisplayAccount => {
      if (item.id !== account.id) {
        return item;
      }
      return this.copyAccount(item, { counter: item.counter + 1, updatedAtEpochSeconds: now });
    }));
  }

  private openGroupForm(group: VaultGroup | undefined = undefined): void {
    this.showAddMenu = false;
    if (group === undefined) {
      this.editingGroupId = '';
      this.groupNameInput = '';
      this.groupUrlInput = '';
    } else {
      this.editingGroupId = group.id;
      this.groupNameInput = group.name;
      const firstUrl = this.visibleUrls(group.id)[0];
      this.groupUrlInput = firstUrl === undefined ? '' : firstUrl.url;
    }
    this.showGroupForm = true;
  }

  private async submitGroup(): Promise<void> {
    const name = this.groupNameInput.trim();
    if (name.length === 0) {
      this.toast('分组名称不能为空。');
      return;
    }
    const now = this.now();
    const urlValue = this.groupUrlInput.trim();
    let saved: boolean;
    if (this.editingGroupId.length > 0) {
      const currentUrl = this.visibleUrls(this.editingGroupId)[0];
      let nextUrls = this.vaultUrls;
      if (urlValue.length > 0 && currentUrl !== undefined) {
        nextUrls = this.vaultUrls.map((url: VaultGroupUrl): VaultGroupUrl => {
          if (url.id !== currentUrl.id) {
            return url;
          }
          return this.copyGroupUrl(url, { label: name, url: urlValue });
        });
      } else if (urlValue.length > 0) {
        nextUrls = this.vaultUrls.concat([{
          id: this.newId('url'),
          groupId: this.editingGroupId,
          label: name,
          url: urlValue,
          sortIndex: now,
        }]);
      } else if (currentUrl !== undefined) {
        nextUrls = this.vaultUrls.filter((url: VaultGroupUrl): boolean => url.id !== currentUrl.id);
      }
      saved = await this.saveVault(this.vaultGroups.map((group: VaultGroup): VaultGroup => {
        if (group.id !== this.editingGroupId) {
          return group;
        }
        return this.copyGroup(group, { name, updatedAtEpochSeconds: now });
      }), this.vaultLogins, nextUrls);
    } else {
      const group: VaultGroup = {
        id: this.newId('group'),
        name,
        sortIndex: now,
        createdAtEpochSeconds: now,
        updatedAtEpochSeconds: now,
        deletedAtEpochSeconds: 0,
      };
      let nextUrls = this.vaultUrls;
      if (urlValue.length > 0) {
        nextUrls = nextUrls.concat([{
          id: this.newId('url'),
          groupId: group.id,
          label: name,
          url: urlValue,
          sortIndex: now,
        }]);
      }
      saved = await this.saveVault(this.vaultGroups.concat([group]), this.vaultLogins, nextUrls);
      if (saved) {
        this.selectedVaultGroupId = group.id;
      }
    }
    if (!saved) {
      return;
    }
    this.showGroupForm = false;
    this.groupNameInput = '';
    this.groupUrlInput = '';
  }

  private openUrlForm(group: VaultGroup, original?: VaultGroupUrl): void {
    this.selectedVaultGroupId = group.id;
    this.editingUrl = original;
    this.urlLabelInput = original === undefined ? group.name : original.label;
    this.urlValueInput = original === undefined ? '' : original.url;
    this.showUrlForm = true;
  }

  private async submitGroupUrl(): Promise<void> {
    if (this.savingUrl || !this.showUrlForm) return;
    const group = this.vaultGroups.find((item: VaultGroup): boolean => item.id === this.selectedVaultGroupId);
    const urlValue = this.urlValueInput.trim();
    if (group === undefined || group.deletedAtEpochSeconds > 0) {
      this.toast('请先选择分组。');
      return;
    }
    if (urlValue.length === 0) {
      this.toast('网站地址不能为空。');
      return;
    }
    const original = this.editingUrl;
    const label = this.urlLabelInput.trim().length === 0 ? group.name : this.urlLabelInput.trim();
    let nextUrls: VaultGroupUrl[];
    if (original !== undefined) {
      const current = this.vaultUrls.find((item: VaultGroupUrl): boolean => item.id === original.id);
      if (current === undefined || current.groupId !== group.id || !this.groupUrlContentEquals(current, original)) {
        this.toast('网站已变更或删除，请重新打开。');
        return;
      }
      nextUrls = this.vaultUrls.map((item: VaultGroupUrl): VaultGroupUrl => {
        return item.id === original.id ? this.copyGroupUrl(item, { label, url: urlValue }) : item;
      });
    } else {
      const urls = this.visibleUrls(group.id);
      nextUrls = this.vaultUrls.concat([{
        id: this.newId('url'),
        groupId: group.id,
        label,
        url: urlValue,
        sortIndex: urls.length === 0 ? 0 : urls[urls.length - 1].sortIndex + 1,
      }]);
    }
    const session = this.unlockedDataGeneration;
    this.savingUrl = true;
    const saved = await this.saveVault(this.vaultGroups, this.vaultLogins, nextUrls,
      original === undefined ? '已添加网站地址。' : '已更新网站地址。');
    if (session !== this.unlockedDataGeneration) return;
    this.savingUrl = false;
    if (!saved || !this.showUrlForm || this.editingUrl !== original) return;
    this.showUrlForm = false;
    this.editingUrl = undefined;
    this.urlLabelInput = '';
    this.urlValueInput = '';
  }

  private async confirmDeleteUrl(original: VaultGroupUrl): Promise<void> {
    if (this.pendingDeleteUrlId !== original.id) return;
    this.pendingDeleteUrlId = '';
    const current = this.vaultUrls.find((item: VaultGroupUrl): boolean => item.id === original.id);
    const active = this.vaultGroups.some((group: VaultGroup): boolean => {
      return group.id === original.groupId && group.deletedAtEpochSeconds === 0;
    });
    if (!active || current === undefined || !this.groupUrlContentEquals(current, original)) {
      this.toast('网站已变更或删除，请重新打开。');
      return;
    }
    await this.saveVault(this.vaultGroups, this.vaultLogins,
      this.vaultUrls.filter((url: VaultGroupUrl): boolean => url.id !== original.id), '已删除网站地址。');
  }

  private requestDeleteGroup(group: VaultGroup): void {
    this.pendingDeleteGroupId = group.id;
  }

  private async confirmDeleteGroup(): Promise<void> {
    const group = this.vaultGroups.find((item: VaultGroup): boolean => item.id === this.pendingDeleteGroupId);
    if (group === undefined) {
      this.pendingDeleteGroupId = '';
      return;
    }
    const now = this.now();
    const nextGroups = this.vaultGroups.map((item: VaultGroup): VaultGroup => {
      if (item.id !== group.id) {
        return item;
      }
      return this.copyGroup(item, { deletedAtEpochSeconds: now, updatedAtEpochSeconds: now });
    });
    this.deletedVaultTombstones = this.upsertVaultTombstone(
      this.deletedVaultTombstones, 'GROUP', group.id, now);
    if (await this.saveVault(nextGroups, this.vaultLogins, undefined, '分组已移入回收站。')) {
      this.pendingDeleteGroupId = '';
      if (this.selectedVaultGroupId === group.id) this.selectedVaultGroupId = '';
    }
  }

  private restoreGroup(group: VaultGroup): void {
    const now = this.now();
    this.deletedVaultTombstones = this.removeVaultTombstone(this.deletedVaultTombstones, 'GROUP', group.id);
    // 分组只控制子项可见性，不能用同一秒的删除时间推断登录项也要恢复。
    this.saveVault(this.vaultGroups.map((item: VaultGroup): VaultGroup => {
      if (item.id !== group.id) {
        return item;
      }
      return this.copyGroup(item, { deletedAtEpochSeconds: 0, updatedAtEpochSeconds: now });
    }), this.vaultLogins);
  }

  private async permanentlyDeleteGroup(group: VaultGroup): Promise<void> {
    if (!this.vaultGroups.some((item: VaultGroup): boolean => item.id === group.id &&
      item.deletedAtEpochSeconds > 0 && item.deletedAtEpochSeconds === group.deletedAtEpochSeconds)) {
      this.toast('回收站内容已变化，请重新选择。');
      return;
    }
    const session = this.unlockedDataGeneration;
    const deletedAt = this.now();
    this.deletedVaultTombstones = this.upsertVaultTombstone(this.deletedVaultTombstones, 'GROUP', group.id, deletedAt);
    this.vaultUrls
      .filter((url: VaultGroupUrl): boolean => url.groupId === group.id)
      .forEach((url: VaultGroupUrl) => {
        this.deletedVaultTombstones = this.upsertVaultTombstone(this.deletedVaultTombstones, 'URL', url.id, deletedAt);
      });
    this.vaultLogins
      .filter((login: VaultLogin): boolean => login.groupId === group.id)
      .forEach((login: VaultLogin) => {
        this.deletedVaultTombstones = this.upsertVaultTombstone(this.deletedVaultTombstones, 'LOGIN', login.id, deletedAt);
      });
    this.vaultGroups = this.vaultGroups.filter((item: VaultGroup): boolean => item.id !== group.id);
    this.vaultUrls = this.vaultUrls.filter((url: VaultGroupUrl): boolean => url.groupId !== group.id);
    this.vaultLogins = this.vaultLogins.filter((login: VaultLogin): boolean => login.groupId !== group.id);
    if (this.selectedVaultGroupId === group.id) {
      this.selectedVaultGroupId = '';
    }
    this.enqueueSync('VAULT_GROUP_DELETE', '密码分组已彻底删除', 'VAULT_GROUP', group.id);
    if (await this.saveAll() && this.isUnlocked && session === this.unlockedDataGeneration) {
      this.toast(`已彻底删除分组：${group.name}`);
    }
  }

  private openLoginForm(login: VaultLogin | undefined = undefined): void {
    this.pendingDuplicateLoginId = '';
    this.showAddMenu = false;
    if (this.selectedVaultGroupId.length === 0 && login === undefined) {
      this.toast('请先创建分组。');
      return;
    }
    if (login === undefined) {
      this.editingLoginId = '';
      this.loginTitle = '';
      this.loginUsername = '';
      this.loginPassword = '';
      this.loginNotes = '';
      this.loginOtpId = '';
    } else {
      this.editingLoginId = login.id;
      this.loginTitle = login.title;
      this.loginUsername = login.username;
      this.loginPassword = login.password;
      this.loginNotes = login.notes;
      this.loginOtpId = login.linkedOtpAccountId;
      this.selectedVaultGroupId = login.groupId;
    }
    this.showLoginForm = true;
  }

  private async submitLogin(overwriteDuplicate: boolean = false, allowDuplicate: boolean = false): Promise<void> {
    const title = this.loginTitle.trim();
    if (title.length === 0) {
      this.toast('账号标题不能为空。');
      return;
    }
    if (this.loginUsername.trim().length === 0) {
      this.toast('用户名不能为空。');
      return;
    }
    if (this.loginPassword.length === 0) {
      this.toast('密码不能为空。');
      return;
    }
    if (!this.vaultGroups.some((group: VaultGroup): boolean =>
      group.id === this.selectedVaultGroupId && group.deletedAtEpochSeconds === 0)) {
      this.toast('分组已删除，请重新选择。');
      return;
    }
    const duplicate = this.vaultLogins.find((login: VaultLogin): boolean =>
      login.groupId === this.selectedVaultGroupId && login.deletedAtEpochSeconds === 0 &&
      login.title.trim().toLowerCase() === title.toLowerCase() &&
      login.username.trim().toLowerCase() === this.loginUsername.trim().toLowerCase());
    if (this.editingLoginId.length === 0 && duplicate !== undefined && !allowDuplicate) {
      if (!overwriteDuplicate || this.pendingDuplicateLoginId !== duplicate.id) {
        this.pendingDuplicateLoginId = duplicate.id;
        return;
      }
      // 覆盖保留原 id 和创建时间，OTP 关联与当前表单一起更新。
      this.editingLoginId = duplicate.id;
    }
    const current = this.vaultLogins.find((item: VaultLogin): boolean => item.id === this.editingLoginId);
    if (this.editingLoginId.length > 0 && (current === undefined || current.groupId !== this.selectedVaultGroupId ||
      current.deletedAtEpochSeconds !== 0)) {
      this.toast('账号已变更或删除，请重新选择。');
      return;
    }
    // 仅保留当前账号已有的软删除关联，过期表单不能重新建立已失效的关联。
    if (this.loginOtpId.length > 0 && (current === undefined || current.linkedOtpAccountId !== this.loginOtpId) &&
      !this.accounts.some((item: OtpDisplayAccount): boolean => item.id === this.loginOtpId && item.deletedAtEpochSeconds === 0)) {
      this.toast('验证码已删除，请重新选择。');
      return;
    }
    if (this.loginOtpId.length > 0 && this.vaultLogins.some((item: VaultLogin): boolean =>
      item.id !== this.editingLoginId && item.linkedOtpAccountId === this.loginOtpId)) {
      this.toast('此验证码已关联其他账号，请先解除原关联或检查回收站。');
      return;
    }
    this.pendingDuplicateLoginId = '';
    const now = this.now();
    let saved: boolean;
    if (this.editingLoginId.length > 0) {
      saved = await this.saveVault(this.vaultGroups, this.vaultLogins.map((login: VaultLogin): VaultLogin => {
        if (login.id !== this.editingLoginId) {
          return login;
        }
        return this.copyLogin(login, {
          title,
          username: this.loginUsername.trim(),
          password: this.loginPassword,
          notes: this.loginNotes,
          linkedOtpAccountId: this.loginOtpId,
          updatedAtEpochSeconds: now,
        });
      }));
    } else {
      const login: VaultLogin = {
        id: this.newId('login'),
        groupId: this.selectedVaultGroupId,
        title,
        username: this.loginUsername.trim(),
        password: this.loginPassword,
        notes: this.loginNotes,
        linkedOtpAccountId: this.loginOtpId,
        sortIndex: now,
        createdAtEpochSeconds: now,
        updatedAtEpochSeconds: now,
        deletedAtEpochSeconds: 0,
      };
      saved = await this.saveVault(this.vaultGroups, this.vaultLogins.concat([login]));
    }
    if (!saved) {
      return;
    }
    this.showLoginForm = false;
  }

  private async moveLoginToTrash(login: VaultLogin): Promise<boolean> {
    const now = this.now();
    this.deletedVaultTombstones = this.upsertVaultTombstone(
      this.deletedVaultTombstones, 'LOGIN', login.id, now);
    return await this.saveVault(this.vaultGroups, this.vaultLogins.map((item: VaultLogin): VaultLogin => {
      if (item.id !== login.id) {
        return item;
      }
      return this.copyLogin(item, { deletedAtEpochSeconds: now, updatedAtEpochSeconds: now });
    }), undefined, `已移入回收站：${login.title}。`);
  }

  private requestDeleteLogin(login: VaultLogin): void {
    this.pendingDeleteLoginId = login.id;
  }

  private async confirmDeleteLogin(login: VaultLogin): Promise<void> {
    if (await this.moveLoginToTrash(login)) this.pendingDeleteLoginId = '';
  }

  private async linkOtpToLogin(account: OtpDisplayAccount, login: VaultLogin): Promise<void> {
    if (!this.vaultLogins.some((item: VaultLogin): boolean => item.id === login.id && this.isActiveLogin(item)) ||
      !this.availableOtpAccountsForLogin(login.id).some((item: OtpDisplayAccount): boolean => item.id === account.id)) {
      this.toast('账号或验证码已变化，请检查原关联和回收站。');
      return;
    }
    const now = this.now();
    const saved = await this.saveVault(this.vaultGroups, this.vaultLogins.map((item: VaultLogin): VaultLogin => {
      if (item.id !== login.id) {
        return item;
      }
      return this.copyLogin(item, { linkedOtpAccountId: account.id, updatedAtEpochSeconds: now });
    }), undefined, `已关联到 ${login.title}。`);
    if (saved) this.linkingAccountId = '';
  }

  private unlinkOtpFromLogin(account: OtpDisplayAccount): void {
    const now = this.now();
    this.saveVault(this.vaultGroups, this.vaultLogins.map((item: VaultLogin): VaultLogin => {
      if (item.linkedOtpAccountId !== account.id) {
        return item;
      }
      return this.copyLogin(item, { linkedOtpAccountId: '', updatedAtEpochSeconds: now });
    }), undefined, '已取消关联。');
  }

  private requestRestoreLogin(login: VaultLogin): void {
    const group = this.groupForLogin(login);
    if (group === undefined) {
      this.toast('所属分组不存在，无法恢复账号。');
      return;
    }
    if (group !== undefined && group.deletedAtEpochSeconds > 0) {
      this.pendingRestoreLoginId = login.id;
      return;
    }
    this.restoreLogin(login, false);
  }

  private restoreLogin(login: VaultLogin, restoreGroup: boolean): void {
    const now = this.now();
    this.deletedVaultTombstones = this.removeVaultTombstone(this.deletedVaultTombstones, 'LOGIN', login.id);
    if (restoreGroup) {
      this.deletedVaultTombstones = this.removeVaultTombstone(this.deletedVaultTombstones, 'GROUP', login.groupId);
    }
    const nextGroups = restoreGroup ? this.vaultGroups.map((group: VaultGroup): VaultGroup => {
      if (group.id !== login.groupId) {
        return group;
      }
      return this.copyGroup(group, { deletedAtEpochSeconds: 0, updatedAtEpochSeconds: now });
    }) : this.vaultGroups;
    const nextLogins = this.vaultLogins.map((item: VaultLogin): VaultLogin => {
      if (item.id !== login.id) {
        return item;
      }
      return this.copyLogin(item, { deletedAtEpochSeconds: 0, updatedAtEpochSeconds: now });
    });
    this.pendingRestoreLoginId = '';
    this.saveVault(nextGroups, nextLogins);
  }

  private async permanentlyDeleteLogin(login: VaultLogin): Promise<void> {
    if (!this.vaultLogins.some((item: VaultLogin): boolean => item.id === login.id &&
      item.deletedAtEpochSeconds > 0 && item.deletedAtEpochSeconds === login.deletedAtEpochSeconds)) {
      this.toast('回收站内容已变化，请重新选择。');
      return;
    }
    const session = this.unlockedDataGeneration;
    const deletedAt = this.now();
    this.deletedVaultTombstones = this.upsertVaultTombstone(this.deletedVaultTombstones, 'LOGIN', login.id, deletedAt);
    this.vaultLogins = this.vaultLogins.filter((item: VaultLogin): boolean => item.id !== login.id);
    this.enqueueSync('VAULT_LOGIN_DELETE', '密码账号已彻底删除', 'VAULT_LOGIN', login.id);
    if (await this.saveAll() && this.isUnlocked && session === this.unlockedDataGeneration) {
      this.toast(`已彻底删除：${login.title}`);
    }
  }

  private copySensitiveText(text: string, label: string): void {
    if (!this.isUnlocked || !this.isForeground) return;
    try {
      const board = pasteboard.getSystemPasteboard();
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
      const property = data.getProperty();
      property.shareOption = pasteboard.ShareOption.LOCALDEVICE;
      data.setProperty(property);
      // 用系统变更次数判断归属，不保留密码，也不因其他应用复制相同文本而清空剪贴板。
      const before = board.getChangeCount();
      board.setDataSync(data);
      const generation = ++this.clipboardWriteGeneration;
      this.toast('已复制' + label);
      const version = board.getChangeCount();
      if (version !== before + 1) return;
      setTimeout(() => {
        try {
          if (this.clipboardWriteGeneration === generation && board.getChangeCount() === version) {
            board.clearDataSync();
          }
        } catch (_) {}
      }, 30 * 1000);
    } catch (_) {
      this.toast('复制失败。');
    }
  }

  private copyCode(account: OtpDisplayAccount): void {
    try {
      this.copySensitiveText(generateOtp(account, this.currentEpochSeconds).replace(' ', ''), '验证码');
    } catch (error) {
      this.toast((error as Error).message);
    }
  }

  private displayOtp(account: OtpDisplayAccount): string {
    try {
      return generateOtp(account, this.currentEpochSeconds);
    } catch (_) {
      return '暂不支持';
    }
  }

  private accountTypeSummary(account: OtpDisplayAccount): string {
    if (account.type === OtpType.HOTP) {
      return `HOTP · 计数器 ${account.counter}`;
    }
    if (account.type === OtpType.STEAM) {
      return `Steam · ${account.periodSeconds} 秒`;
    }
    return `TOTP · ${account.periodSeconds} 秒`;
  }

  private avatarLabel(label: string): string {
    const trimmed = label.trim();
    if (trimmed.length === 0) {
      return '2A';
    }
    return trimmed.substring(0, 1).toUpperCase();
  }

  private webDavEndpointSummary(): string {
    const endpoints: string[] = [];
    if (this.webDavConfig.internalUrl.length > 0) {
      endpoints.push(`内网：${this.webDavConfig.internalUrl}`);
    }
    if (this.webDavConfig.externalUrl.length > 0) {
      endpoints.push(`外网：${this.webDavConfig.externalUrl}`);
    }
    if (this.webDavConfig.allowUntrustedHttps) {
      endpoints.push('HTTPS 证书校验：允许不受信任证书');
    }
    return endpoints.join('\n');
  }

  private openBackupDialog(mode: string): void {
    this.dismissBackupDialog();
    this.backupMode = mode;
    this.showBackupDialog = true;
    if (mode === 'import') this.processBackupFile();
  }

  private dismissBackupDialog(): void {
    this.backupRequest++;
    this.showBackupDialog = false;
    this.backupFileUri = '';
    this.backupRequiresPassword = false;
    this.isBackupBusy = false;
    this.backupPassword = '';
    this.backupText = '';
  }

  private async processBackupFile(): Promise<void> {
    if (!this.showBackupDialog || this.isBackupBusy || !this.isUnlocked || !this.isForeground) return;
    const exporting = this.backupMode === 'export';
    const encrypted = this.backupPassword.length > 0 || this.backupRequiresPassword;
    if (exporting && !this.hasActiveBackupData()) {
      this.toast('没有可备份的数据。');
      return;
    }
    if (exporting && encrypted && this.backupPassword.trim().length === 0) {
      this.toast('请填写有效的备份密码，不能只输入空格。');
      return;
    }
    if (exporting && encrypted && buffer.byteLength(this.backupPassword) < 8) {
      this.toast('备份密码至少需要 8 个 UTF-8 字节。');
      return;
    }
    const generation = this.unlockedDataGeneration;
    const request = ++this.backupRequest;
    this.isBackupBusy = true;
    try {
      if (this.backupFileUri.length === 0) {
        const documentPicker = new picker.DocumentViewPicker(getContext(this));
        let uris: string[];
        if (exporting) {
          const options = new picker.DocumentSaveOptions();
          options.newFileNames = [this.createBackupFileName()];
          uris = await documentPicker.save(options);
        } else {
          const options = new picker.DocumentSelectOptions();
          options.maxSelectNumber = 1;
          options.fileSuffixFilters = ['备份文件|.json,.txt'];
          uris = await documentPicker.select(options);
        }
        if (request !== this.backupRequest || uris.length === 0) return;
        if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) {
          // 只接受本次选择器切入后台时返回的 URI。原先选择加密的导出不可降级为明文。
          if (generation + 1 === this.unlockedDataGeneration && !this.isUnlocked) {
            this.backupFileUri = uris[0];
            this.backupRequiresPassword = exporting && encrypted;
          }
          return;
        }
        this.backupFileUri = uris[0];
      }
      if (!exporting) {
        const text = await fileIo.readText(this.backupFileUri);
        if (request !== this.backupRequest || generation !== this.unlockedDataGeneration ||
          !this.isUnlocked || !this.isForeground || !this.showBackupDialog) return;
        if (this.isEncryptedWebDavBackup(text.trim())) {
          this.backupText = text;
        } else {
          this.prepareLocalImportPreview(text);
        }
        return;
      }
      // 用户选定文件后再生成当前快照。取消选择或重试时不缓存明文，也不对上次的密文再次加密。
      let text = this.createExportJson();
      if (encrypted) text = await WebDavSyncCrypto.encrypt(text, this.backupPassword);
      if (request !== this.backupRequest || generation !== this.unlockedDataGeneration ||
        !this.isUnlocked || !this.isForeground || !this.showBackupDialog) return;
      const file = fileIo.openSync(this.backupFileUri, fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.CREATE | fileIo.OpenMode.TRUNC);
      try {
        if (fileIo.writeSync(file.fd, text) !== buffer.byteLength(text)) throw new Error('文件未完整写入。');
        fileIo.fsyncSync(file.fd);
      } finally {
        fileIo.closeSync(file);
      }
      this.dismissBackupDialog();
      this.toast(encrypted ? '加密备份文件已保存。' : '明文备份文件已保存。');
    } catch (error) {
      if (request !== this.backupRequest || generation !== this.unlockedDataGeneration ||
        !this.isUnlocked || !this.isForeground) return;
      this.backupFileUri = '';
      this.toast((exporting ? '保存备份失败：' : '读取备份失败：') + (error as Error).message);
    } finally {
      if (request === this.backupRequest) this.isBackupBusy = false;
    }
  }

  private beginLocalRecovery(): void {
    if (!this.localReadError || !this.isForeground || this.isAuthPromptVisible || this.isLocalRecoveryRunning) return;
    if (this.unlockPromptTimerId >= 0) {
      clearTimeout(this.unlockPromptTimerId);
      this.unlockPromptTimerId = -1;
    }
    const uri = this.pendingLocalRecoveryUri;
    this.pendingLocalRecoveryUri = '';
    this.requestSystemAuth('从完整备份恢复', '身份验证未通过，未读取备份。', () => {
      this.showLocalRecoveryDialog = true;
      this.lastInteractionEpochSeconds = this.now();
      if (uri.length === 0) return;
      const generation = this.unlockedDataGeneration;
      fileIo.readText(uri).then((text: string) => {
        if (generation === this.unlockedDataGeneration && this.isForeground && this.showLocalRecoveryDialog) {
          this.backupText = text;
        }
      }).catch((error: Error) => {
        if (generation === this.unlockedDataGeneration && this.isForeground) this.toast(`读取备份失败：${error.message}`);
      });
    });
  }

  private selectLocalRecoveryFile(): void {
    const options = new picker.DocumentSelectOptions();
    options.maxSelectNumber = 1;
    options.fileSuffixFilters = ['完整备份|.json'];
    const documentPicker = new picker.DocumentViewPicker(getContext(this));
    // 不把选择器当成解锁会话的一部分，选择完成后必须再次验证身份。
    this.showLocalRecoveryDialog = false;
    this.backupText = '';
    this.backupPassword = '';
    this.localRecoveryPreview = '';
    documentPicker.select(options).then((uris: string[]) => {
      if (uris.length > 0 && this.localReadError) this.pendingLocalRecoveryUri = uris[0];
    }).catch((error: Error) => this.toast(`选择备份失败：${error.message}`));
  }

  private async recoverLocalBackup(confirm: boolean = false): Promise<void> {
    if (!this.localReadError || !this.showLocalRecoveryDialog || !this.isForeground || this.isLocalRecoveryRunning) return;
    const generation = this.unlockedDataGeneration;
    this.isLocalRecoveryRunning = true;
    try {
      const text = confirm ? this.localRecoveryPreview : this.backupText.trim();
      const plain = this.isEncryptedWebDavBackup(text) ? await WebDavSyncCrypto.decrypt(text, this.backupPassword) : text;
      if (generation !== this.unlockedDataGeneration || !this.isForeground || !this.showLocalRecoveryDialog) return;
      const root = JSON.parse(plain) as Record<string, Object>;
      const format = `${root['format'] ?? ''}`;
      const rawPayload = format === 'com.liaofl.2fa.harmony.plaintext' || format === 'com.liaofl.2fa.webdav-sync.plaintext' ||
        format === 'com.liaofl.2fa.backup.plaintext' ?
        root['payload'] as Record<string, Object> : root;
      // OTP-only 文本/JSON 不能用于覆盖密码库；必须有完整密码库结构。
      if (rawPayload === undefined || (rawPayload['vault'] === undefined &&
        (format !== 'com.liaofl.2fa.harmony.plaintext' || rawPayload['vaultGroups'] === undefined ||
          rawPayload['vaultUrls'] === undefined || rawPayload['vaultLogins'] === undefined))) {
        throw new Error('只能使用包含密码库的完整备份覆盖恢复。');
      }
      const parsed = this.parseHarmonyBackupPayload(plain);
      // 覆盖恢复不可沿用宽松兼容回退，交给共享协议校验整份快照及父子关系。
      const validated = decodePlaintextImport(JSON.stringify({ format: 'com.liaofl.2fa.webdav-sync.plaintext',
        version: 1, payload: JSON.parse(this.payloadToWebDavSyncText(parsed)) }));
      if (validated['snapshot'] === undefined) throw new Error('完整备份校验失败。');
      const payload = this.parseWebDavPayload(validated['snapshot'] as Record<string, Object>);
      if (!confirm) {
        this.pendingLocalImportOtpCount = payload.accounts.length;
        this.pendingLocalImportGroupCount = payload.vaultGroups.length;
        this.pendingLocalImportLoginCount = payload.vaultLogins.length;
        this.localRecoveryPreview = plain;
        this.toast(`备份包含 ${payload.accounts.length} 个验证码、${payload.vaultGroups.length} 个分组、${payload.vaultLogins.length} 个密码账号。请确认覆盖恢复。`);
        return;
      }
      const data = defaultAppData();
      data.otpAccounts = payload.accounts;
      data.vaultGroups = payload.vaultGroups;
      data.vaultUrls = payload.vaultUrls;
      data.vaultLogins = this.sanitizeLoginOtpLinks(payload.vaultLogins, payload.accounts, payload.accounts);
      data.deletedOtpTombstones = payload.deletedOtpTombstones;
      data.deletedVaultTombstones = payload.deletedVaultTombstones;
      data.syncOutbox = [{ id: this.newId('sync'), operation: 'BACKUP_IMPORT', operationLabel: '已从完整备份恢复',
        entityType: 'BACKUP', entityId: 'local', status: 'PENDING', createdAtEpochSeconds: this.now(),
        updatedAtEpochSeconds: this.now(), attempts: 0, lastError: '' }];
      const archivePath = await OtpStore.recoverUnreadableAppData(getContext(this), data,
        (): boolean => generation === this.unlockedDataGeneration && this.isForeground && this.showLocalRecoveryDialog);
      if (generation !== this.unlockedDataGeneration || !this.isForeground) return;
      this.showLocalRecoveryDialog = false;
      this.localRecoveryPreview = '';
      this.backupText = '';
      this.backupPassword = '';
      this.localReadError = false;
      this.toast(`完整备份已恢复，原始数据已加密归档：${archivePath}`);
      this.loadAppData(true);
    } catch (error) {
      if (generation === this.unlockedDataGeneration && this.isForeground) this.toast(`恢复失败：${(error as Error).message}`);
    } finally {
      this.isLocalRecoveryRunning = false;
    }
  }

  private createBackupFileName(): string {
    const date = new Date();
    const year = date.getFullYear();
    const month = `${date.getMonth() + 1}`.padStart(2, '0');
    const day = `${date.getDate()}`.padStart(2, '0');
    const hour = `${date.getHours()}`.padStart(2, '0');
    const minute = `${date.getMinutes()}`.padStart(2, '0');
    const second = `${date.getSeconds()}`.padStart(2, '0');
    return `2fa-backup-${year}${month}${day}-${hour}${minute}${second}.json`;
  }

  private async importBackupText(): Promise<void> {
    if (!this.showBackupDialog || this.isBackupBusy || !this.isUnlocked || !this.isForeground) return;
    const generation = this.unlockedDataGeneration;
    const request = ++this.backupRequest;
    this.isBackupBusy = true;
    try {
      const plainText = await WebDavSyncCrypto.decrypt(this.backupText.trim(), this.backupPassword);
      if (request !== this.backupRequest || generation !== this.unlockedDataGeneration ||
        !this.isUnlocked || !this.isForeground || !this.showBackupDialog) return;
      this.prepareLocalImportPreview(plainText);
    } catch (error) {
      if (request === this.backupRequest && generation === this.unlockedDataGeneration &&
        this.isUnlocked && this.isForeground && this.showBackupDialog) this.toast((error as Error).message);
    } finally {
      if (request === this.backupRequest) this.isBackupBusy = false;
    }
  }

  private prepareLocalImportPreview(text: string): void {
    let trimmed = text.trim();
    const root = trimmed.startsWith('{') ? JSON.parse(trimmed) as Record<string, Object> : undefined;
    let format = root === undefined ? '' : `${root['format'] ?? ''}`;
    // 旧版 macOS 把 vault 放在普通明文容器里。预览与确认复用同一份完整快照。
    if (root !== undefined && format === 'com.liaofl.2fa.backup.plaintext') {
      const payload = root['payload'] as Record<string, Object>;
      if (payload !== undefined && payload['vault'] !== undefined) {
        format = 'com.liaofl.2fa.webdav-sync.plaintext';
        root['format'] = format;
        trimmed = JSON.stringify(root);
      }
    }
    if (format === 'com.liaofl.2fa.harmony.plaintext' || format === 'com.liaofl.2fa.webdav-sync.plaintext' ||
      (root !== undefined && root['vault'] !== undefined)) {
      const payload = this.parseHarmonyBackupPayload(trimmed);
      this.pendingLocalImportOtpCount = payload.accounts.length;
      this.pendingLocalImportGroupCount = payload.vaultGroups.length;
      this.pendingLocalImportLoginCount = payload.vaultLogins.length;
    } else {
      this.pendingLocalImportOtpCount = this.parseImportText(trimmed).length;
      this.pendingLocalImportGroupCount = 0;
      this.pendingLocalImportLoginCount = 0;
    }
    this.isLocalImportConflict = false;
    this.localImportRevision = '';
    this.pendingLocalImportText = trimmed;
    this.dismissBackupDialog();
  }

  private async confirmLocalImport(): Promise<void> {
    if (this.isLocalImportRunning || this.isWebDavSyncing || !this.isUnlocked || !this.appDataLoaded) {
      this.toast('请等待同步结束并解锁后重试。');
      return;
    }
    const text = this.pendingLocalImportText;
    const generation = this.unlockedDataGeneration;
    this.isLocalImportRunning = true;
    try {
      const root = text.startsWith('{') ? JSON.parse(text) as Record<string, Object> : undefined;
      const format = root === undefined ? '' : `${root['format'] ?? ''}`;
      if (format !== 'com.liaofl.2fa.harmony.plaintext' && format !== 'com.liaofl.2fa.webdav-sync.plaintext' &&
        (root === undefined || root['vault'] === undefined)) {
        if (await this.importOtpText(text) || this.pendingDuplicateImportAccounts.length > 0) {
          this.pendingLocalImportText = '';
        }
        return;
      }
      const localData: HarmonyBackupPayload = { accounts: this.accounts, vaultGroups: this.vaultGroups,
        vaultUrls: this.vaultUrls, vaultLogins: this.vaultLogins, deletedOtpTombstones: this.currentOtpTombstones(),
        deletedVaultTombstones: this.currentVaultTombstones(), deviceId: '' };
      const local = this.payloadToWebDavSyncText(localData);
      const choices = this.isLocalImportConflict && this.localImportRevision === local ? this.conflictItems : [];
      const decisions: WebDavMergeDecisionJson[] = choices.map((item: SyncConflictItem): WebDavMergeDecisionJson => {
        return { key: item.key, choice: item.choice };
      });
      const options: LocalImportOptions = { mode: 'LOCAL_IMPORT', imported_at: new Date().toISOString(), decisions };
      const result = mergeWebDavSnapshot(local, this.payloadToWebDavSyncText(this.parseHarmonyBackupPayload(text)), JSON.stringify(options));
      const conflicts = (result['conflicts'] ?? []) as Record<string, Object>[];
      const missing = conflicts.some((item: Record<string, Object>): boolean =>
        !choices.some((choice: SyncConflictItem): boolean => choice.key === `${item['key']}`));
      if (missing) {
        this.conflictItems = conflicts.map((item: Record<string, Object>): SyncConflictItem => {
          const key = `${item['key']}`;
          const previous = choices.find((choice: SyncConflictItem): boolean => choice.key === key);
          return { key, entityType: key.split(':')[0], title: `${item['title']}`,
            localSummary: `${item['local_summary']}`, remoteSummary: `${item['remote_summary']}`,
            localUpdatedAtEpochSeconds: 0, remoteUpdatedAtEpochSeconds: 0,
            choice: previous === undefined ? 'LOCAL' : previous.choice };
        });
        this.localImportRevision = local;
        this.isLocalImportConflict = true;
        this.showConflictDialog = true;
        return;
      }
      const delta = this.parseWebDavPayload(result['snapshot'] as Record<string, Object>);
      const count = delta.accounts.length + delta.vaultGroups.length + delta.vaultUrls.length + delta.vaultLogins.length;
      if (count > 0) {
        // 即使规划器遗漏回收站中的原账号，落盘前也必须检查是否明确确认了转移。
        const incomingLinks = new Map<string, string>();
        for (const login of delta.vaultLogins) {
          if (login.linkedOtpAccountId.length > 0) incomingLinks.set(login.linkedOtpAccountId, login.id);
        }
        const remainingLogins = this.vaultLogins.filter((login: VaultLogin): boolean =>
          !delta.vaultLogins.some((incoming: VaultLogin): boolean => incoming.id === login.id));
        const retainedLogins = remainingLogins.map((login: VaultLogin): VaultLogin => {
          const target = incomingLinks.get(login.linkedOtpAccountId);
          if (target === undefined) return login;
          if (!choices.some((item: SyncConflictItem): boolean => item.key === 'LINK:' + target && item.choice === 'REMOTE')) {
            throw new Error('验证码已关联其他账号，请检查原关联和回收站。');
          }
          return this.copyLogin(login, { linkedOtpAccountId: '', updatedAtEpochSeconds: this.now() });
        });
        // 构造独立候选快照，保存成功前不修改页面数据；一次写入包含账号、关联和同步队列。
        const data: HarmonyAppData = {
          otpAccounts: this.accounts.filter((a: OtpDisplayAccount): boolean => !delta.accounts.some((v: OtpDisplayAccount): boolean => v.id === a.id)).concat(delta.accounts),
          vaultGroups: this.vaultGroups.filter((g: VaultGroup): boolean => !delta.vaultGroups.some((v: VaultGroup): boolean => v.id === g.id)).concat(delta.vaultGroups),
          vaultUrls: this.vaultUrls.filter((u: VaultGroupUrl): boolean => !delta.vaultUrls.some((v: VaultGroupUrl): boolean => v.id === u.id)).concat(delta.vaultUrls),
          vaultLogins: retainedLogins.concat(delta.vaultLogins),
          deletedOtpTombstones: this.deletedOtpTombstones.filter((t: DeletedOtpTombstonePayload): boolean =>
            !delta.accounts.some((v: OtpDisplayAccount): boolean => v.id === t.accountId || this.accountSecretHash(v) === t.secretHash)),
          deletedVaultTombstones: this.deletedVaultTombstones.filter((t: DeletedVaultTombstonePayload): boolean =>
            !(t.entityType === 'GROUP' && delta.vaultGroups.some((v: VaultGroup): boolean => v.id === t.entityId)) &&
            !(t.entityType === 'URL' && delta.vaultUrls.some((v: VaultGroupUrl): boolean => v.id === t.entityId)) &&
            !(t.entityType === 'LOGIN' && delta.vaultLogins.some((v: VaultLogin): boolean => v.id === t.entityId))),
          webDavConfig: this.webDavConfig, syncOutbox: this.syncOutbox.concat([{
            id: this.newId('sync'), operation: 'BACKUP_IMPORT', operationLabel: '已导入本地备份',
            entityType: 'BACKUP', entityId: 'local', status: 'PENDING', createdAtEpochSeconds: this.now(),
            updatedAtEpochSeconds: this.now(), attempts: 0, lastError: '',
          }]), security: defaultAppData().security,
        };
        await OtpStore.saveAppData(getContext(this), data);
        if (generation === this.unlockedDataGeneration && this.isUnlocked) {
          this.lastSavedAppData = JSON.parse(JSON.stringify(data)) as HarmonyAppData;
          this.accounts = this.sortAccounts(data.otpAccounts);
          this.vaultGroups = this.sortGroups(data.vaultGroups);
          this.vaultUrls = data.vaultUrls;
          this.vaultLogins = this.sortLogins(data.vaultLogins);
          this.deletedOtpTombstones = data.deletedOtpTombstones;
          this.deletedVaultTombstones = data.deletedVaultTombstones;
          this.syncOutbox = data.syncOutbox;
        }
      }
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked) return;
      this.pendingLocalImportText = '';
      this.showConflictDialog = false;
      this.isLocalImportConflict = false;
      this.conflictItems = [];
      this.localImportRevision = '';
      if (this.isUnlocked) {
        this.toast(`已完成合并导入，写入 ${count} 条数据。`);
      }
    } catch (error) {
      if (generation === this.unlockedDataGeneration && this.isUnlocked) {
        this.toast(`导入失败，未完成保存，请重试：${(error as Error).message}`);
      }
    } finally {
      this.isLocalImportRunning = false;
    }
  }

  private isEncryptedWebDavBackup(text: string): boolean {
    if (!text.startsWith('{')) {
      return false;
    }
    try {
      const root = JSON.parse(text) as Record<string, Object>;
      const format = `${root['format'] ?? ''}`;
      return format === 'com.liaofl.2fa.webdav-sync' || format === 'com.liaofl.2fa.backup';
    } catch (_error) {
      return false;
    }
  }

  private parseHarmonyBackupPayload(text: string): HarmonyBackupPayload {
    const trimmed = text.trim();
    if (!trimmed.startsWith('{')) {
      throw new Error('远端备份不是 JSON。');
    }
    const root = JSON.parse(trimmed) as Record<string, Object>;
    if (`${root['format'] ?? ''}` === 'com.liaofl.2fa.harmony.plaintext') {
      if (root['version'] !== 1) {
        throw new Error('本地备份版本不受支持。');
      }
      const payload = root['payload'] as Record<string, Object>;
      const accountObjects = (payload['accounts'] ?? []) as Object[];
      const groupObjects = (payload['vaultGroups'] ?? []) as VaultGroup[];
      const urlObjects = (payload['vaultUrls'] ?? []) as VaultGroupUrl[];
      const loginObjects = (payload['vaultLogins'] ?? []) as VaultLogin[];
      const otpTombstoneObjects = (payload['deletedOtpTombstones'] ?? []) as DeletedOtpTombstonePayload[];
      const vaultTombstoneObjects = (payload['deletedVaultTombstones'] ?? []) as DeletedVaultTombstonePayload[];
      return {
        accounts: accountObjects.map((item: Object): OtpDisplayAccount => {
          return this.accountFromJson(item as Record<string, Object>);
        }),
        vaultGroups: groupObjects.map((item: VaultGroup): VaultGroup => {
          return this.copyGroup(item, {});
        }),
        vaultUrls: urlObjects.map((item: VaultGroupUrl): VaultGroupUrl => {
          return this.copyGroupUrl(item, {});
        }),
        vaultLogins: loginObjects.map((item: VaultLogin): VaultLogin => {
          return this.copyLogin(item, {});
        }),
        deletedOtpTombstones: otpTombstoneObjects.map((item: DeletedOtpTombstonePayload): DeletedOtpTombstonePayload => {
          return this.copyDeletedOtpTombstone(item);
        }),
        deletedVaultTombstones: vaultTombstoneObjects.map((item: DeletedVaultTombstonePayload): DeletedVaultTombstonePayload => {
          return this.copyDeletedVaultTombstone(item);
        }),
        deviceId: `${payload['deviceId'] ?? ''}`,
      };
    }
    if (root['format'] === 'com.liaofl.2fa.webdav-sync.plaintext' || root['format'] === 'com.liaofl.2fa.backup.plaintext') {
      if (root['version'] !== 1) {
        throw new Error('WebDAV 明文备份版本不受支持。');
      }
      try {
        const decoded = decodePlaintextImport(trimmed);
        const snapshot = decoded['snapshot'] as Record<string, Object>;
        if (snapshot !== undefined) {
          return this.parseWebDavPayload(snapshot);
        }
      } catch (_error) {
        // Rust core 不可用或旧格式不完整时，继续尝试直接解析 payload。
      }
      return this.parseWebDavPayload(root['payload'] as Record<string, Object>);
    }
    return this.parseWebDavPayload(root);
  }

  private parseWebDavPayload(root: Record<string, Object>): HarmonyBackupPayload {
    if (Number.parseInt(`${root['schema_version'] ?? 1}`, 10) !== 1 || root['accounts'] === undefined) {
      throw new Error('远端备份格式不受支持。');
    }
    const accountObjects = (root['accounts'] ?? []) as Object[];
    const tombstoneObjects = (root['deleted_otp_tombstones'] ?? []) as Object[];
    // 旧文件兼容路径也必须拒绝损坏的密码库，不能降级成只导入 OTP。
    if (root['vault'] !== undefined &&
      (root['vault'] === null || typeof root['vault'] !== 'object' || Array.isArray(root['vault']))) {
      throw new Error('密码库备份数据损坏。');
    }
    const vault = (root['vault'] ?? {}) as Record<string, Object>;
    for (const key of ['groups', 'urls', 'logins', 'deleted_vault_tombstones']) {
      if (vault[key] !== undefined && !Array.isArray(vault[key])) {
        throw new Error('密码库备份数据损坏。');
      }
    }
    const groupObjects = (vault['groups'] ?? []) as Object[];
    const urlObjects = (vault['urls'] ?? []) as Object[];
    const loginObjects = (vault['logins'] ?? []) as Object[];
    const vaultTombstoneObjects = (vault['deleted_vault_tombstones'] ?? []) as Object[];
    const linkedIds = new Set<string>();
    return {
      accounts: accountObjects.map((item: Object): OtpDisplayAccount => {
        return this.accountFromJson(item as Record<string, Object>);
      }),
      vaultGroups: groupObjects.map((item: Object): VaultGroup => {
        return this.groupFromWebDavJson(item as Record<string, Object>);
      }),
      vaultUrls: urlObjects.map((item: Object): VaultGroupUrl => {
        return this.groupUrlFromWebDavJson(item as Record<string, Object>);
      }),
      vaultLogins: loginObjects.map((item: Object): VaultLogin => {
        const login = this.loginFromWebDavJson(item as Record<string, Object>);
        if (login.linkedOtpAccountId.length > 0) {
          if (linkedIds.has(login.linkedOtpAccountId)) throw new Error('备份中多个账号关联了同一个验证码，已停止恢复。');
          linkedIds.add(login.linkedOtpAccountId);
        }
        return login;
      }),
      deletedOtpTombstones: tombstoneObjects.map((item: Object): DeletedOtpTombstonePayload => {
        return this.otpTombstoneFromWebDavJson(item as Record<string, Object>);
      }),
      deletedVaultTombstones: vaultTombstoneObjects.map((item: Object): DeletedVaultTombstonePayload => {
        return this.vaultTombstoneFromWebDavJson(item as Record<string, Object>);
      }),
      deviceId: `${root['device_id'] ?? ''}`,
    };
  }

  private openWebDavDialog(): void {
    this.webDavExternalUrl = this.webDavConfig.externalUrl;
    this.webDavInternalUrl = this.webDavConfig.internalUrl;
    this.webDavUsername = this.webDavConfig.username;
    this.webDavPassword = '';
    this.webDavSyncPassword = '';
    this.webDavSecretsVisible = false;
    this.webDavEnabled = this.webDavConfig.enabled;
    this.webDavAllowUntrustedHttps = this.webDavConfig.allowUntrustedHttps;
    this.showWebDavDialog = true;
  }

  private dismissWebDavDialog(): void {
    this.showWebDavDialog = false;
    this.webDavPassword = '';
    this.webDavSyncPassword = '';
    this.webDavSecretsVisible = false;
  }

  private async submitWebDavConfig(): Promise<void> {
    if (this.isSavingWebDavConfig || !this.showWebDavDialog || !this.isUnlocked || !this.isForeground || !this.appDataLoaded) return;
    if (this.isWebDavSyncing || this.showConflictDialog) {
      this.toast('请先完成当前同步或冲突处理。');
      return;
    }
    if (this.webDavEnabled && this.webDavExternalUrl.trim().length === 0 && this.webDavInternalUrl.trim().length === 0) {
      this.toast('WebDAV 外网地址和内网地址至少填写一个。');
      return;
    }
    if (this.webDavEnabled && this.webDavUsername.trim().length === 0) {
      this.toast('WebDAV 用户名不能为空。');
      return;
    }
    const password = this.webDavPassword.length > 0 ? this.webDavPassword : this.webDavConfig.password;
    const syncPassword = this.webDavSyncPassword.length > 0 ? this.webDavSyncPassword : this.webDavConfig.syncPassword;
    if (this.webDavEnabled && password.length === 0) {
      this.toast('WebDAV 密码不能为空。');
      return;
    }
    if (this.webDavEnabled && buffer.byteLength(syncPassword) < 8) {
      this.toast('同步加密密码至少需要 8 个 UTF-8 字节。');
      return;
    }
    const now = this.now();
    let externalUrl = '';
    let internalUrl = '';
    try {
      externalUrl = this.normalizeWebDavUrl(this.webDavExternalUrl);
      internalUrl = this.normalizeWebDavUrl(this.webDavInternalUrl);
    } catch (error) {
      this.toast((error as Error).message);
      return;
    }
    const sameTarget = this.webDavConfig.externalUrl === externalUrl && this.webDavConfig.internalUrl === internalUrl &&
      this.webDavConfig.username === this.webDavUsername.trim();
    this.webDavConfig = {
      externalUrl,
      internalUrl,
      username: this.webDavUsername.trim(),
      password,
      syncPassword,
      enabled: this.webDavEnabled,
      allowUntrustedHttps: this.webDavAllowUntrustedHttps,
      updatedAtEpochSeconds: now,
      lastSuccessAtEpochSeconds: sameTarget ? this.webDavConfig.lastSuccessAtEpochSeconds : 0,
      lastError: sameTarget ? this.webDavConfig.lastError : '',
      lastEndpointUrl: sameTarget ? this.webDavConfig.lastEndpointUrl : '',
      lastRemoteEtag: sameTarget ? this.webDavConfig.lastRemoteEtag : '',
      deviceId: this.webDavConfig.deviceId,
    };
    // 保存失败由 saveAll 回滚配置，保留输入供重试。旧会话的写入不能关闭新弹窗。
    const generation = this.unlockedDataGeneration;
    this.isSavingWebDavConfig = true;
    try {
      const saved = await this.saveAll();
      if (!saved || generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.dismissWebDavDialog();
      this.toast('WebDAV 配置已保存。');
    } finally {
      if (generation === this.unlockedDataGeneration) this.isSavingWebDavConfig = false;
    }
  }

  private testWebDavConnection(): void {
    if (this.isWebDavSyncing || !this.isUnlocked || !this.isForeground || !this.webDavConfig.enabled) {
      return;
    }
    const generation = this.unlockedDataGeneration;
    this.isWebDavSyncing = true;
    WebDavSyncService.testConnection(this.webDavConfig).then((endpoint: string) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.reportWebDavStep(`连接成功：${endpoint}`);
      this.toast('WebDAV 连接成功。');
    }).catch((error: Error) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.reportWebDavStep(error.message);
      this.toast(error.message);
    }).finally(() => {
      this.isWebDavSyncing = false;
    });
  }

  private async triggerWebDavPush(automatic: boolean = false): Promise<void> {
    if (this.isWebDavSyncing || this.showConflictDialog || !this.appDataLoaded || !this.isUnlocked || !this.isForeground) {
      return;
    }
    const generation = this.unlockedDataGeneration;
    // 自动重试有间隔，失败不弹提示，不会每秒反复请求。
    this.nextAutoSyncAt = this.now() + 15 * 60;
    this.syncOutbox = expireSyncItems(this.syncOutbox, this.now(), this.webDavOutboxRetrySeconds());
    if (automatic && !this.syncOutbox.some((item: SyncOutboxItem): boolean => item.status === 'PENDING')) {
      await this.saveAll(true);
      return;
    }
    if (!this.webDavConfig.enabled) {
      if (!automatic) this.toast('请先启用 WebDAV 同步。');
      return;
    }
    if (buffer.byteLength(this.webDavConfig.syncPassword) < 8) {
      if (!automatic) this.toast('WebDAV 同步加密密码至少需要 8 个 UTF-8 字节。');
      return;
    }
    if (!this.hasActiveBackupData() && this.currentOtpTombstones().length === 0 &&
      this.currentVaultTombstones().length === 0) {
      if (!automatic) this.toast('本机没有可上传的数据，请先从远端恢复。');
      return;
    }
    this.isWebDavSyncing = true;
    if (!automatic) {
      this.enqueueSync('WEBDAV_PUSH', '上传到 WebDAV', 'WEBDAV', 'snapshot');
    }
    this.nextAutoSyncAt = this.now() + 15 * 60;
    const uploadedIds = this.syncOutbox.filter((item: SyncOutboxItem): boolean => item.status === 'PENDING')
      .map((item: SyncOutboxItem): string => item.id);
    try {
      // 待同步记录必须先持久化；否则上传成功但本机落盘失败会丢失重试依据。
      if (!await this.saveAll(true)) {
        throw new Error('本地待同步状态未能持久化，已取消本次上传。');
      }
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      const deviceId = this.ensureWebDavDeviceId();
      const config = this.webDavConfig;
      const activeAccountCount = this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds === 0).length;
      const activeLoginCount = this.vaultLogins.filter((login: VaultLogin): boolean => this.isActiveLogin(login)).length;
      const result = await WebDavSyncService.push(
        config,
        this.createWebDavSyncPayload(true, deviceId),
        this.createWebDavManifest(activeAccountCount, activeLoginCount),
      );
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      // 请求期间若更换同步配置，旧服务器的成功不能确认新配置下的待同步数据。
      const pendingBeforeSuccess = this.syncOutbox;
      const sameConfig = this.webDavConfig === config;
      if (sameConfig) {
        this.syncOutbox = completeSyncItems(this.syncOutbox, uploadedIds);
        this.updateWebDavSuccess(result.endpointUrl, result.etag);
      }
      if (!await this.saveAll(true)) {
        if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
        this.syncOutbox = pendingBeforeSuccess;
        if (sameConfig) this.webDavConfig = config;
        throw new Error('远端上传成功，但本地状态未保存；将保留待同步记录以便重试。');
      }
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      if (!automatic) this.toast(`${result.message} ${result.endpointUrl}`);
    } catch (error) {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.markSyncFailure((error as Error).message, uploadedIds);
      await this.saveAll(true);
      if (generation === this.unlockedDataGeneration && this.isUnlocked && this.isForeground && !automatic) {
        this.toast((error as Error).message);
      }
    } finally {
      // 网络请求仍持有同步锁；锁定不提前释放，结束时仅释放锁，不修改新会话。
      this.isWebDavSyncing = false;
      if (generation !== this.unlockedDataGeneration) return;
      // 上传期间新增的数据继续同步；原请求失败则沿用重试间隔。
      if (this.syncOutbox.some((item: SyncOutboxItem): boolean =>
        item.status === 'PENDING' && uploadedIds.indexOf(item.id) < 0)) {
        this.nextAutoSyncAt = this.now() + 5;
      }
    }
  }

  private triggerWebDavPull(): void {
    if (this.isWebDavSyncing || this.showConflictDialog || !this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
    const generation = this.unlockedDataGeneration;
    if (!this.webDavConfig.enabled) {
      this.toast('请先启用 WebDAV 同步。');
      return;
    }
    if (buffer.byteLength(this.webDavConfig.syncPassword) < 8) {
      this.toast('WebDAV 同步加密密码至少需要 8 个 UTF-8 字节。');
      return;
    }
    this.isWebDavSyncing = true;
    this.webDavDiagnosticLines = [];
    this.reportWebDavStep('开始从远端恢复。');
    WebDavSyncService.pull(this.webDavConfig, (message: string) => {
      if (generation === this.unlockedDataGeneration && this.isUnlocked && this.isForeground) this.reportWebDavStep(message);
    }).then(async (result: WebDavPullResult): Promise<void> => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
      this.reportWebDavStep('步骤5 指令：解析远端备份 JSON。提示：开始。');
      let payload: HarmonyBackupPayload;
      try {
        payload = this.parseHarmonyBackupPayload(result.backupText);
      } catch (error) {
        throw new Error(`步骤5 指令：解析远端备份 JSON。提示：停止：${(error as Error).message}`);
      }
      payload = this.normalizeRemotePayloadOtpLinks(payload);
      const remoteLinkedLoginCount = payload.vaultLogins.filter((login: VaultLogin): boolean => login.linkedOtpAccountId.length > 0).length;
      this.reportWebDavStep(`步骤5 提示：解析成功，验证码 ${payload.accounts.length} 个，密码分组 ${payload.vaultGroups.length} 个，密码账号 ${payload.vaultLogins.length} 个，其中关联 2FA ${remoteLinkedLoginCount} 个。`);
      if (payload.accounts.length === 0 && payload.vaultGroups.length === 0 && payload.vaultLogins.length === 0 &&
        payload.deletedOtpTombstones.length === 0 && payload.deletedVaultTombstones.length === 0) {
        throw new Error('远端快照为空，未更改本地数据；请确认安卓端备份仍在此 WebDAV 地址。');
      }
      this.reportWebDavStep('步骤6 指令：检查本地与远端冲突。提示：开始。');
      const conflicts = this.buildSyncConflicts(payload);
      this.reportWebDavStep(`步骤6 提示：发现 ${conflicts.length} 条冲突。`);
      if (conflicts.length > 0) {
        this.pendingRemoteAccounts = payload.accounts;
        this.pendingRemoteGroups = payload.vaultGroups;
        this.pendingRemoteUrls = payload.vaultUrls;
        this.pendingRemoteLogins = payload.vaultLogins;
        this.pendingRemoteOtpTombstones = payload.deletedOtpTombstones;
        this.pendingRemoteVaultTombstones = payload.deletedVaultTombstones;
        this.pendingPullEndpointUrl = result.endpointUrl;
        this.pendingPullEtag = result.etag;
        this.conflictItems = conflicts;
        this.showConflictDialog = true;
        this.toast(`检测到 ${conflicts.length} 条冲突，请确认。`);
        return;
      }
      this.reportWebDavStep('步骤7 指令：写入本地数据。提示：开始。');
      try {
        await this.persistWebDavRestore(payload, [], result.endpointUrl, result.etag, false);
      } catch (error) {
        throw new Error(`步骤7 指令：写入本地数据。提示：停止：${(error as Error).message}`);
      }
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      const localLinkedLoginCount = this.vaultLogins.filter((login: VaultLogin): boolean => login.linkedOtpAccountId.length > 0).length;
      this.reportWebDavStep(`步骤7 提示：本地写入完成，当前验证码 ${this.activeOtpCount()} 个，密码分组 ${this.vaultGroups.length} 个，密码账号 ${this.vaultLogins.length} 个，其中关联 2FA ${localLinkedLoginCount} 个。`);
      this.toast(`已从 WebDAV 同步：${this.activeOtpCount()} 个验证码，${this.vaultLogins.length} 个密码账号。`);
    }).catch((error: Error) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.reportWebDavStep(`停止：${error.message}`);
      this.toast('从远端恢复失败，请查看 WebDAV 诊断日志。');
    }).finally(() => {
      this.isWebDavSyncing = false;
    });
  }

  private triggerWebDavInternalPlaintextBackup(): void {
    if (this.isWebDavSyncing || !this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
    if (this.webDavConfig.internalUrl.trim().length === 0) {
      this.toast('请先配置 WebDAV 内网地址。');
      return;
    }
    if (!this.hasActiveBackupData()) {
      this.toast('没有可备份的数据。');
      return;
    }
    const generation = this.unlockedDataGeneration;
    this.isWebDavSyncing = true;
    const folderName = this.createInternalPlaintextBackupFolderName();
    WebDavSyncService.pushInternalPlaintextBackup(
      this.webDavConfig,
      this.createOtpAuthBackupText(),
      this.createOtpAccountsBackupJson(),
      this.createWebDavPlaintextBackupText(),
      folderName,
    ).then((result: WebDavSyncResult) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.toast(`${result.message} ${result.endpointUrl}`);
    }).catch((error: Error) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.toast(error.message);
    }).finally(() => {
      this.isWebDavSyncing = false;
    });
  }

  private triggerWebDavPlaintextRestorePicker(): void {
    if (this.isWebDavSyncing || !this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
    const generation = this.unlockedDataGeneration;
    if (this.webDavConfig.internalUrl.trim().length === 0) {
      this.toast('请先配置 WebDAV 内网地址。');
      return;
    }
    this.isWebDavSyncing = true;
    WebDavSyncService.listInternalPlaintextBackupFolders(this.webDavConfig).then((folders: WebDavPlaintextBackupFolder[]) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      if (folders.length === 0) {
        this.toast('未找到 WebDAV 明文备份目录。');
        return;
      }
      this.webDavRestoreFolders = folders;
      this.pendingWebDavRestoreFolderName = '';
      this.pendingWebDavRestoreFolderUrl = '';
      this.showWebDavRestoreDialog = true;
    }).catch((error: Error) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.toast(error.message);
    }).finally(() => {
      this.isWebDavSyncing = false;
    });
  }

  private selectWebDavPlaintextRestoreFolder(folder: WebDavPlaintextBackupFolder): void {
    this.pendingWebDavRestoreFolderName = folder.name;
    this.pendingWebDavRestoreFolderUrl = folder.url;
  }

  private confirmWebDavPlaintextRestore(): void {
    if (this.isWebDavSyncing || !this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
    const generation = this.unlockedDataGeneration;
    const folder = this.webDavRestoreFolders.find((item: WebDavPlaintextBackupFolder): boolean => {
      return item.url === this.pendingWebDavRestoreFolderUrl;
    });
    if (folder === undefined) {
      this.toast('请先选择备份目录。');
      return;
    }
    this.isWebDavSyncing = true;
    this.reportWebDavStep(`开始恢复明文备份：${folder.name}`);
    WebDavSyncService.pullInternalPlaintextBackup(
      this.webDavConfig,
      folder,
      (message: string) => {
        if (generation === this.unlockedDataGeneration && this.isUnlocked && this.isForeground) this.reportWebDavStep(message);
      },
    ).then(async (result: WebDavPullResult): Promise<void> => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
      this.reportWebDavStep('步骤3 指令：解析明文备份。提示：开始。');
      const payload = this.parseHarmonyBackupPayload(result.backupText);
      this.reportWebDavStep(`步骤3 提示：解析成功，验证码 ${payload.accounts.length} 个，密码账号 ${payload.vaultLogins.length} 个。`);
      if (payload.accounts.length === 0 && payload.vaultGroups.length === 0 && payload.vaultLogins.length === 0) {
        throw new Error('备份内容为空，未覆盖本地数据。');
      }
      await this.persistWebDavRestore(payload, [], result.endpointUrl, result.etag, true);
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.showWebDavRestoreDialog = false;
      this.pendingWebDavRestoreFolderName = '';
      this.pendingWebDavRestoreFolderUrl = '';
      if (this.isUnlocked) {
        this.toast(`已从 ${folder.name} 覆盖恢复：${payload.accounts.length} 个验证码，${payload.vaultLogins.length} 个账号。`);
      }
    }).catch((error: Error) => {
      if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
      this.reportWebDavStep(`停止：${error.message}`);
      this.toast(error.message);
    }).finally(() => {
      this.isWebDavSyncing = false;
    });
  }

  private reportWebDavStep(message: string): void {
    const timestamp = new Date().toLocaleTimeString();
    const nextLines = this.webDavDiagnosticLines.concat([{
      id: `${Date.now()}-${Math.floor(Math.random() * 1000000)}`,
      text: `${timestamp} ${message}`,
    }]);
    this.webDavDiagnosticLines = nextLines.length > 50 ? nextLines.slice(nextLines.length - 50) : nextLines;
  }

  private createExportJson(): string {
    return this.createWebDavPlaintextBackupText();
  }

  private hasActiveBackupData(): boolean {
    const activeGroups = this.vaultGroups.filter((group: VaultGroup): boolean => group.deletedAtEpochSeconds === 0);
    const activeGroupIds = activeGroups.map((group: VaultGroup): string => group.id);
    return this.activeOtpCount() > 0 ||
      activeGroups.length > 0 ||
      this.vaultUrls.some((url: VaultGroupUrl): boolean => activeGroupIds.indexOf(url.groupId) >= 0) ||
      this.vaultLogins.some((login: VaultLogin): boolean => login.deletedAtEpochSeconds === 0 && activeGroupIds.indexOf(login.groupId) >= 0);
  }

  private createWebDavSyncPayload(includeDeletedRecords: boolean, deviceId: string): string {
    const activeAccounts = this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds === 0);
    const activeGroups = this.vaultGroups.filter((group: VaultGroup): boolean => group.deletedAtEpochSeconds === 0);
    const activeGroupIds = activeGroups.map((group: VaultGroup): string => group.id);
    const activeUrls = this.vaultUrls.filter((url: VaultGroupUrl): boolean => activeGroupIds.indexOf(url.groupId) >= 0);
    const activeLogins = this.vaultLogins.filter((login: VaultLogin): boolean =>
      login.deletedAtEpochSeconds === 0 && activeGroupIds.indexOf(login.groupId) >= 0);
    const payload: WebDavSyncPayloadJson = {
      schema_version: 1,
      device_id: deviceId,
      accounts: activeAccounts.map((account: OtpDisplayAccount): WebDavAccountJson => this.accountToWebDavJson(account)),
      deleted_otp_tombstones: includeDeletedRecords ? this.currentOtpTombstones().map((tombstone: DeletedOtpTombstonePayload): WebDavOtpTombstoneJson => {
        return this.otpTombstoneToWebDavJson(tombstone);
      }) : [],
      vault: {
        groups: activeGroups.map((group: VaultGroup): WebDavGroupJson => this.groupToWebDavJson(group)),
        urls: activeUrls.map((url: VaultGroupUrl): WebDavGroupUrlJson => this.groupUrlToWebDavJson(url)),
        logins: activeLogins.map((login: VaultLogin): WebDavLoginJson => this.loginToWebDavJson(login)),
        deleted_vault_tombstones: includeDeletedRecords ? this.currentVaultTombstones().map((tombstone: DeletedVaultTombstonePayload): WebDavVaultTombstoneJson => {
          return this.vaultTombstoneToWebDavJson(tombstone);
        }) : [],
      },
      exported_by: {
        platform: 'harmony',
        app_version: '0.1.0',
      },
    };
    return JSON.stringify(payload, null, 2);
  }

  private payloadToWebDavSyncText(payload: HarmonyBackupPayload): string {
    const value: WebDavSyncPayloadJson = {
      schema_version: 1,
      device_id: payload.deviceId,
      accounts: payload.accounts.map((account: OtpDisplayAccount): WebDavAccountJson => this.accountToWebDavJson(account)),
      deleted_otp_tombstones: payload.deletedOtpTombstones.map((tombstone: DeletedOtpTombstonePayload): WebDavOtpTombstoneJson => {
        return this.otpTombstoneToWebDavJson(tombstone);
      }),
      vault: {
        groups: payload.vaultGroups.map((group: VaultGroup): WebDavGroupJson => this.groupToWebDavJson(group)),
        urls: payload.vaultUrls.map((url: VaultGroupUrl): WebDavGroupUrlJson => this.groupUrlToWebDavJson(url)),
        logins: payload.vaultLogins.map((login: VaultLogin): WebDavLoginJson => this.loginToWebDavJson(login)),
        deleted_vault_tombstones: payload.deletedVaultTombstones.map((tombstone: DeletedVaultTombstonePayload): WebDavVaultTombstoneJson => {
          return this.vaultTombstoneToWebDavJson(tombstone);
        }),
      },
      exported_by: {
        platform: 'harmony',
        app_version: '0.1.0',
      },
    };
    return JSON.stringify(value);
  }

  private createWebDavPlaintextBackupText(): string {
    const payload = JSON.parse(this.createWebDavSyncPayload(false, '')) as WebDavSyncPayloadJson;
    const document: WebDavPlaintextDocumentJson = {
      format: 'com.liaofl.2fa.webdav-sync.plaintext',
      version: 1,
      created_at: new Date().toISOString(),
      payload,
    };
    return JSON.stringify(document, null, 2);
  }

  private createOtpAuthBackupText(): string {
    const activeAccounts = this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds === 0);
    return `${activeAccounts.map((account: OtpDisplayAccount): string => formatOtpAuthUri(account)).join('\n')}\n`;
  }

  private createOtpAccountsBackupJson(): string {
    const activeAccounts = this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds === 0);
    const document: OtpAccountsPlaintextDocumentJson = {
      format: 'com.liaofl.2fa.backup.plaintext',
      version: 1,
      created_at: new Date().toISOString(),
      payload: {
        accounts: activeAccounts.map((account: OtpDisplayAccount): WebDavAccountJson => this.accountToWebDavJson(account)),
        exported_by: {
          platform: 'harmony',
          app_version: '0.1.0',
        },
      },
    };
    return JSON.stringify(document, null, 2);
  }

  private createWebDavManifest(accountCount: number, vaultLoginCount: number): string {
    try {
      return createWebDavManifest(
        this.ensureWebDavDeviceId(),
        '0.1.0',
        accountCount,
        vaultLoginCount,
        this.now(),
      );
    } catch (_error) {
    }
    const manifest: WebDavManifestJson = {
      schemaVersion: 1,
      app: '2FA App',
      updatedAt: new Date().toISOString(),
      deviceId: this.ensureWebDavDeviceId(),
      appVersion: '0.1.0',
      backupFile: 'backup.enc.json',
      accountCount,
      vaultLoginCount,
    };
    return JSON.stringify(manifest, null, 2);
  }

  private createInternalPlaintextBackupFolderName(): string {
    const date = new Date();
    const year = date.getFullYear();
    const month = `${date.getMonth() + 1}`.padStart(2, '0');
    const day = `${date.getDate()}`.padStart(2, '0');
    const hour = `${date.getHours()}`.padStart(2, '0');
    const minute = `${date.getMinutes()}`.padStart(2, '0');
    const second = `${date.getSeconds()}`.padStart(2, '0');
    return `${year}-${month}-${day}_${hour}${minute}${second}_bak`;
  }

  private parseImportText(text: string): OtpDisplayAccount[] {
    const trimmed = text.trim();
    if (trimmed.length === 0) {
      throw new Error('导入内容为空。');
    }
    try {
      const decoded = decodePlaintextImport(trimmed);
      const accounts = decoded['accounts'] as Object[];
      if (accounts !== undefined) {
        return accounts.map((item: Object): OtpDisplayAccount => {
          return this.accountFromJson(item as Record<string, Object>);
        });
      }
    } catch (_error) {
      // 兼容早期 Harmony 本地 JSON 格式，Rust core 不识别时继续走旧解析路径。
    }
    if (this.isOtpImportText(trimmed)) {
      return this.parseOtpImportLines(trimmed);
    }
    const root = JSON.parse(trimmed) as Record<string, Object>;
    if (root['services'] !== undefined) {
      return this.parseTwoFasJson(root);
    }
    const payload = (root['payload'] ?? root) as Record<string, Object>;
    const accounts = payload['accounts'] as Object[];
    if (accounts === undefined) {
      throw new Error('备份 JSON 中没有 accounts。');
    }
    return accounts.map((item: Object): OtpDisplayAccount => {
      return this.accountFromJson(item as Record<string, Object>);
    });
  }

  private isOtpImportText(text: string): boolean {
    const lines = text.split('\n')
      .map((line: string): string => line.trim())
      .filter((line: string): boolean => line.length > 0 && !line.startsWith('#'));
    return lines.length > 0 && lines.every((line: string): boolean => {
      const lower = line.toLowerCase();
      return lower.startsWith('otpauth://') || lower.startsWith('otpauth-migration://');
    });
  }

  private parseOtpImportLines(text: string): OtpDisplayAccount[] {
    const result: OtpDisplayAccount[] = [];
    text.split('\n').forEach((line: string) => {
      const value = line.trim();
      if (value.length > 0 && !value.startsWith('#')) {
        if (value.toLowerCase().startsWith('otpauth-migration://')) {
          result.push(...parseGoogleAuthenticatorMigrationUri(value));
        } else {
          result.push(parseOtpAuthUri(value));
        }
      }
    });
    return result;
  }

  private parseTwoFasJson(root: Record<string, Object>): OtpDisplayAccount[] {
    const services = root['services'] as Object[];
    const result: OtpDisplayAccount[] = [];
    services.forEach((item: Object) => {
      const service = item as Record<string, Object>;
      const otp = service['otp'] as Record<string, Object>;
      if (otp !== undefined && otp['link'] !== undefined) {
        result.push(parseOtpAuthUri(`${otp['link']}`));
      } else if (service['secret'] !== undefined || otp !== undefined) {
        const tokenType = `${otp?.['tokenType'] ?? ''}`.trim().toUpperCase();
        const type = tokenType.length === 0 || tokenType === OtpType.TOTP ? OtpType.TOTP :
          tokenType === OtpType.HOTP ? OtpType.HOTP :
            tokenType === OtpType.STEAM ? OtpType.STEAM : undefined;
        if (type === undefined || service['secret'] === undefined) {
          return;
        }
        const issuer = `${otp?.['issuer'] ?? service['name'] ?? ''}`.trim();
        const accountName = `${otp?.['account'] ?? otp?.['label'] ?? service['name'] ?? ''}`.trim();
        result.push(createOtpAccount({
          issuer: issuer.length > 0 ? issuer : '未命名',
          accountName: accountName.length > 0 ? accountName : 'account',
          secretBase32: `${service['secret']}`,
          type,
          algorithm: OtpAlgorithm.SHA1,
          digits: type === OtpType.STEAM ? 5 : 6,
          periodSeconds: 30,
          counter: type === OtpType.HOTP ? Number.parseInt(`${otp?.['counter'] ?? service['counter'] ?? 0}`, 10) : 0,
        }));
      }
    });
    return result;
  }

  private accountFromJson(item: Record<string, Object>): OtpDisplayAccount {
    const typeText = `${item['token_type'] ?? item['type'] ?? 'TOTP'}`.toUpperCase();
    const algorithmText = `${item['algorithm'] ?? 'SHA1'}`.toUpperCase();
    const type = typeText === OtpType.HOTP ? OtpType.HOTP : typeText === OtpType.STEAM ? OtpType.STEAM : OtpType.TOTP;
    const algorithm = algorithmText === OtpAlgorithm.SHA256 ? OtpAlgorithm.SHA256 :
      algorithmText === OtpAlgorithm.SHA512 ? OtpAlgorithm.SHA512 : OtpAlgorithm.SHA1;
    const built = createOtpAccount({
      issuer: `${item['issuer'] ?? ''}`,
      accountName: `${item['account_name'] ?? item['accountName'] ?? item['account'] ?? ''}`,
      secretBase32: `${item['secret_base32'] ?? item['secretBase32'] ?? item['secret'] ?? ''}`,
      type,
      algorithm,
      digits: Number.parseInt(`${item['digits'] ?? (type === OtpType.STEAM ? 5 : 6)}`, 10),
      periodSeconds: Number.parseInt(`${item['period_seconds'] ?? item['periodSeconds'] ?? 30}`, 10),
      counter: Number.parseInt(`${item['counter'] ?? 0}`, 10),
    });
    return this.copyAccount(built, {
      id: `${item['id'] ?? built.id}`,
      favorite: `${item['favorite'] ?? built.favorite}` === 'true',
      sortIndex: Number.parseInt(`${item['sortIndex'] ?? item['sort_index'] ?? built.sortIndex}`, 10),
      createdAtEpochSeconds: this.parseEpochSeconds(item['createdAtEpochSeconds'] ?? item['created_at'], built.createdAtEpochSeconds),
      updatedAtEpochSeconds: this.parseEpochSeconds(item['updatedAtEpochSeconds'] ?? item['updated_at'], built.updatedAtEpochSeconds),
      deletedAtEpochSeconds: Number.parseInt(`${item['deletedAtEpochSeconds'] ?? 0}`, 10),
    });
  }

  private accountToWebDavJson(account: OtpDisplayAccount): WebDavAccountJson {
    const value: WebDavAccountJson = {
      id: account.id,
      issuer: account.issuer,
      account_name: account.accountName,
      secret_base32: normalizeSecret(account.secretBase32),
      token_type: account.type,
      algorithm: account.algorithm,
      digits: account.digits,
      period_seconds: account.periodSeconds,
      counter: account.counter,
      favorite: account.favorite,
      sort_index: account.sortIndex,
      created_at: this.epochToIso(account.createdAtEpochSeconds),
      updated_at: this.epochToIso(account.updatedAtEpochSeconds),
    };
    return value;
  }

  private groupToWebDavJson(group: VaultGroup): WebDavGroupJson {
    const value: WebDavGroupJson = {
      id: group.id,
      name: group.name,
      sort_index: group.sortIndex,
      created_at: this.epochToIso(group.createdAtEpochSeconds),
      updated_at: this.epochToIso(group.updatedAtEpochSeconds),
    };
    return value;
  }

  private groupFromWebDavJson(item: Record<string, Object>): VaultGroup {
    const now = this.now();
    return {
      id: `${item['id'] ?? this.newId('group')}`,
      name: `${item['name'] ?? '未命名分组'}`,
      sortIndex: Number.parseInt(`${item['sort_index'] ?? 0}`, 10),
      createdAtEpochSeconds: this.parseEpochSeconds(item['created_at'], now),
      updatedAtEpochSeconds: this.parseEpochSeconds(item['updated_at'], now),
      deletedAtEpochSeconds: 0,
    };
  }

  private groupUrlToWebDavJson(url: VaultGroupUrl): WebDavGroupUrlJson {
    return {
      id: url.id,
      group_id: url.groupId,
      label: url.label,
      url: url.url,
      sort_index: url.sortIndex,
    };
  }

  private groupUrlFromWebDavJson(item: Record<string, Object>): VaultGroupUrl {
    return {
      id: `${item['id'] ?? this.newId('url')}`,
      groupId: `${item['group_id'] ?? ''}`,
      label: `${item['label'] ?? ''}`,
      url: `${item['url'] ?? ''}`,
      sortIndex: Number.parseInt(`${item['sort_index'] ?? 0}`, 10),
    };
  }

  private loginToWebDavJson(login: VaultLogin): WebDavLoginJson {
    const linkedIds: string[] = login.linkedOtpAccountId.length > 0 ? [login.linkedOtpAccountId] : [];
    const value: WebDavLoginJson = {
      id: login.id,
      group_id: login.groupId,
      title: login.title,
      username: login.username,
      password: login.password,
      notes: login.notes,
      sort_index: login.sortIndex,
      created_at: this.epochToIso(login.createdAtEpochSeconds),
      updated_at: this.epochToIso(login.updatedAtEpochSeconds),
      linked_otp_account_ids: linkedIds,
    };
    return value;
  }

  private loginFromWebDavJson(item: Record<string, Object>): VaultLogin {
    const now = this.now();
    const linked = (item['linked_otp_account_ids'] ?? []) as Object[];
    // 本地只支持一个关联，解密后和恢复预览都不能截断额外的验证码。
    if (!Array.isArray(linked) || (linked.length === 1 && (typeof linked[0] !== 'string' || String(linked[0]).trim().length === 0))) {
      throw new Error('密码库备份中的验证码关联无效。');
    }
    if (linked.length > 1) {
      throw new Error('备份中的账号关联了多个验证码，当前版本无法完整恢复。');
    }
    return {
      id: `${item['id'] ?? this.newId('login')}`,
      groupId: `${item['group_id'] ?? ''}`,
      title: `${item['title'] ?? '未命名账号'}`,
      username: `${item['username'] ?? ''}`,
      password: `${item['password'] ?? ''}`,
      notes: `${item['notes'] ?? item['note'] ?? ''}`,
      linkedOtpAccountId: linked.length > 0 ? `${linked[0]}` : '',
      sortIndex: Number.parseInt(`${item['sort_index'] ?? 0}`, 10),
      createdAtEpochSeconds: this.parseEpochSeconds(item['created_at'], now),
      updatedAtEpochSeconds: this.parseEpochSeconds(item['updated_at'], now),
      deletedAtEpochSeconds: 0,
    };
  }

  private otpTombstoneFromWebDavJson(item: Record<string, Object>): DeletedOtpTombstonePayload {
    return {
      accountId: `${item['account_id'] ?? ''}`,
      secretHash: `${item['secret_hash'] ?? ''}`,
      deletedAtEpochSeconds: this.parseEpochSeconds(item['deleted_at'], this.now()),
    };
  }

  private vaultTombstoneFromWebDavJson(item: Record<string, Object>): DeletedVaultTombstonePayload {
    return {
      entityType: `${item['entity_type'] ?? ''}`,
      entityId: `${item['entity_id'] ?? ''}`,
      deletedAtEpochSeconds: this.parseEpochSeconds(item['deleted_at'], this.now()),
    };
  }

  private otpTombstoneToWebDavJson(tombstone: DeletedOtpTombstonePayload): WebDavOtpTombstoneJson {
    return {
      account_id: tombstone.accountId,
      secret_hash: tombstone.secretHash,
      deleted_at: this.epochToIso(tombstone.deletedAtEpochSeconds),
    };
  }

  private vaultTombstoneToWebDavJson(tombstone: DeletedVaultTombstonePayload): WebDavVaultTombstoneJson {
    return {
      entity_type: tombstone.entityType,
      entity_id: tombstone.entityId,
      deleted_at: this.epochToIso(tombstone.deletedAtEpochSeconds),
    };
  }

  private parseEpochSeconds(value: Object | undefined, fallback: number): number {
    if (value === undefined) {
      return fallback;
    }
    const text = `${value}`;
    const numeric = Number.parseInt(text, 10);
    if (Number.isFinite(numeric) && `${numeric}` === text) {
      return numeric;
    }
    const millis = new Date(text).getTime();
    return Number.isFinite(millis) ? Math.floor(millis / 1000) : fallback;
  }

  private epochToIso(epochSeconds: number): string {
    return new Date(epochSeconds * 1000).toISOString();
  }

  private accountSecretHash(account: OtpDisplayAccount): string {
    try {
      const md = cryptoFramework.createMd('SHA256');
      md.updateSync({ data: new Uint8Array(decodeBase32(account.secretBase32)) });
      return bytesToHex(md.digestSync().data);
    } catch (_) {
      return normalizeSecret(account.secretBase32);
    }
  }

  private currentOtpTombstones(): DeletedOtpTombstonePayload[] {
    let tombstones = this.deletedOtpTombstones.slice();
    this.accounts
      .filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds > 0)
      .forEach((account: OtpDisplayAccount) => {
        tombstones = this.upsertOtpTombstone(tombstones, account, account.deletedAtEpochSeconds);
      });
    return tombstones;
  }

  private currentVaultTombstones(): DeletedVaultTombstonePayload[] {
    let tombstones = this.deletedVaultTombstones.slice();
    this.vaultGroups
      .filter((group: VaultGroup): boolean => group.deletedAtEpochSeconds > 0)
      .forEach((group: VaultGroup) => {
        tombstones = this.upsertVaultTombstone(tombstones, 'GROUP', group.id, group.deletedAtEpochSeconds);
      });
    this.vaultLogins
      .filter((login: VaultLogin): boolean => login.deletedAtEpochSeconds > 0)
      .forEach((login: VaultLogin) => {
        tombstones = this.upsertVaultTombstone(tombstones, 'LOGIN', login.id, login.deletedAtEpochSeconds);
      });
    return tombstones;
  }

  private upsertOtpTombstone(
    tombstones: DeletedOtpTombstonePayload[],
    account: OtpDisplayAccount,
    deletedAtEpochSeconds: number,
  ): DeletedOtpTombstonePayload[] {
    const nextTombstone: DeletedOtpTombstonePayload = {
      accountId: account.id,
      secretHash: this.accountSecretHash(account),
      deletedAtEpochSeconds,
    };
    let found = false;
    const next = tombstones.map((item: DeletedOtpTombstonePayload): DeletedOtpTombstonePayload => {
      if (item.accountId !== account.id && item.secretHash !== nextTombstone.secretHash) {
        return item;
      }
      found = true;
      return item.deletedAtEpochSeconds >= deletedAtEpochSeconds ? item : nextTombstone;
    });
    return found ? next : next.concat([nextTombstone]);
  }

  private removeOtpTombstone(tombstones: DeletedOtpTombstonePayload[], account: OtpDisplayAccount): DeletedOtpTombstonePayload[] {
    const secretHash = this.accountSecretHash(account);
    return tombstones.filter((item: DeletedOtpTombstonePayload): boolean => {
      return item.accountId !== account.id && item.secretHash !== secretHash;
    });
  }

  private upsertVaultTombstone(
    tombstones: DeletedVaultTombstonePayload[],
    entityType: string,
    entityId: string,
    deletedAtEpochSeconds: number,
  ): DeletedVaultTombstonePayload[] {
    const nextTombstone: DeletedVaultTombstonePayload = { entityType, entityId, deletedAtEpochSeconds };
    let found = false;
    const next = tombstones.map((item: DeletedVaultTombstonePayload): DeletedVaultTombstonePayload => {
      if (item.entityType !== entityType || item.entityId !== entityId) {
        return item;
      }
      found = true;
      return item.deletedAtEpochSeconds >= deletedAtEpochSeconds ? item : nextTombstone;
    });
    return found ? next : next.concat([nextTombstone]);
  }

  private removeVaultTombstone(
    tombstones: DeletedVaultTombstonePayload[],
    entityType: string,
    entityId: string,
  ): DeletedVaultTombstonePayload[] {
    return tombstones.filter((item: DeletedVaultTombstonePayload): boolean => {
      return item.entityType !== entityType || item.entityId !== entityId;
    });
  }

  private mergeOtpTombstones(
    local: DeletedOtpTombstonePayload[],
    remote: DeletedOtpTombstonePayload[],
  ): DeletedOtpTombstonePayload[] {
    let next = local.slice();
    remote.forEach((item: DeletedOtpTombstonePayload) => {
      const fakeAccount = this.accounts.find((account: OtpDisplayAccount): boolean => {
        return account.id === item.accountId || this.accountSecretHash(account) === item.secretHash;
      });
      if (fakeAccount === undefined) {
        next = this.upsertRawOtpTombstone(next, item);
      } else {
        next = this.upsertOtpTombstone(next, fakeAccount, item.deletedAtEpochSeconds);
      }
    });
    return next;
  }

  private upsertRawOtpTombstone(
    tombstones: DeletedOtpTombstonePayload[],
    tombstone: DeletedOtpTombstonePayload,
  ): DeletedOtpTombstonePayload[] {
    let found = false;
    const next = tombstones.map((item: DeletedOtpTombstonePayload): DeletedOtpTombstonePayload => {
      if (item.accountId !== tombstone.accountId && item.secretHash !== tombstone.secretHash) {
        return item;
      }
      found = true;
      return item.deletedAtEpochSeconds >= tombstone.deletedAtEpochSeconds ? item : this.copyDeletedOtpTombstone(tombstone);
    });
    return found ? next : next.concat([this.copyDeletedOtpTombstone(tombstone)]);
  }

  private mergeVaultTombstones(
    local: DeletedVaultTombstonePayload[],
    remote: DeletedVaultTombstonePayload[],
  ): DeletedVaultTombstonePayload[] {
    let next = local.slice();
    remote.forEach((item: DeletedVaultTombstonePayload) => {
      next = this.upsertVaultTombstone(next, item.entityType, item.entityId, item.deletedAtEpochSeconds);
    });
    return next;
  }

  private accountContentEquals(left: OtpDisplayAccount, right: OtpDisplayAccount): boolean {
    return left.issuer === right.issuer &&
      left.accountName === right.accountName &&
      this.accountSecretHash(left) === this.accountSecretHash(right) &&
      left.type === right.type &&
      left.algorithm === right.algorithm &&
      left.digits === right.digits &&
      left.periodSeconds === right.periodSeconds &&
      left.counter === right.counter &&
      left.favorite === right.favorite &&
      left.sortIndex === right.sortIndex &&
      left.deletedAtEpochSeconds === right.deletedAtEpochSeconds;
  }

  private groupContentEquals(left: VaultGroup, right: VaultGroup): boolean {
    return left.name === right.name &&
      left.sortIndex === right.sortIndex &&
      left.deletedAtEpochSeconds === right.deletedAtEpochSeconds;
  }

  private groupUrlContentEquals(left: VaultGroupUrl, right: VaultGroupUrl): boolean {
    return left.groupId === right.groupId &&
      left.label === right.label &&
      left.url === right.url &&
      left.sortIndex === right.sortIndex;
  }

  private loginContentEquals(left: VaultLogin, right: VaultLogin): boolean {
    return left.groupId === right.groupId &&
      left.title === right.title &&
      left.username === right.username &&
      left.password === right.password &&
      left.notes === right.notes &&
      left.linkedOtpAccountId === right.linkedOtpAccountId &&
      left.sortIndex === right.sortIndex &&
      left.deletedAtEpochSeconds === right.deletedAtEpochSeconds;
  }

  private mergeAccounts(existing: OtpDisplayAccount[], imported: OtpDisplayAccount[]): OtpDisplayAccount[] {
    let next = existing.slice();
    imported.forEach((account: OtpDisplayAccount) => {
      const duplicate = next.find((item: OtpDisplayAccount): boolean => {
        return item.secretBase32 === account.secretBase32 || item.id === account.id;
      });
      if (duplicate === undefined) {
        next = next.concat([account]);
      } else {
        next = next.map((item: OtpDisplayAccount): OtpDisplayAccount => {
          if (item.id !== duplicate.id) {
            return item;
          }
          return account.updatedAtEpochSeconds >= item.updatedAtEpochSeconds ? account : item;
        });
      }
    });
    return this.sortAccounts(next);
  }

  private mergeGroups(existing: VaultGroup[], imported: VaultGroup[]): VaultGroup[] {
    let next = existing.slice();
    imported.forEach((group: VaultGroup) => {
      const duplicate = next.find((item: VaultGroup): boolean => item.id === group.id);
      if (duplicate === undefined) {
        next = next.concat([group]);
      } else {
        next = next.map((item: VaultGroup): VaultGroup => {
          if (item.id !== group.id) {
            return item;
          }
          return group.updatedAtEpochSeconds >= item.updatedAtEpochSeconds ? group : item;
        });
      }
    });
    return this.sortGroups(next);
  }

  private mergeUrls(existing: VaultGroupUrl[], imported: VaultGroupUrl[]): VaultGroupUrl[] {
    let next = existing.slice();
    imported.forEach((url: VaultGroupUrl) => {
      const duplicate = next.find((item: VaultGroupUrl): boolean => item.id === url.id);
      if (duplicate === undefined) {
        next = next.concat([url]);
      } else if (!this.hasPendingLocalChange('VAULT_URL', url.id)) {
        // 地址没有独立更新时间，保留尚未上传的本地编辑。
        next = next.map((item: VaultGroupUrl): VaultGroupUrl => item.id === url.id ? url : item);
      }
    });
    return this.sortUrls(next);
  }

  private mergeLogins(existing: VaultLogin[], imported: VaultLogin[]): VaultLogin[] {
    let next = existing.slice();
    imported.forEach((login: VaultLogin) => {
      const duplicate = next.find((item: VaultLogin): boolean => item.id === login.id);
      if (duplicate === undefined) {
        next = next.concat([login]);
      } else {
        next = next.map((item: VaultLogin): VaultLogin => {
          if (item.id !== login.id) {
            return item;
          }
          return login.updatedAtEpochSeconds >= item.updatedAtEpochSeconds ? login : item;
        });
      }
    });
    return this.sortLogins(next);
  }

  private buildSyncConflicts(payload: HarmonyBackupPayload): SyncConflictItem[] {
    try {
      const rustConflicts = buildWebDavConflicts(
        this.createWebDavSyncPayload(true, this.ensureWebDavDeviceId()),
        this.payloadToWebDavSyncText(payload),
        this.webDavConfig.lastSuccessAtEpochSeconds,
      );
      return rustConflicts.map((item: Object): SyncConflictItem => {
        const value = item as Record<string, Object>;
        return {
          key: `${value['key'] ?? ''}`,
          entityType: `${value['type'] ?? ''}`,
          title: `${value['title'] ?? ''}`,
          localSummary: `${value['local_summary'] ?? ''}`,
          remoteSummary: `${value['remote_summary'] ?? ''}`,
          localUpdatedAtEpochSeconds: Number.parseInt(`${value['local_updated_at_epoch_seconds'] ?? 0}`, 10),
          remoteUpdatedAtEpochSeconds: Number.parseInt(`${value['remote_updated_at_epoch_seconds'] ?? 0}`, 10),
          choice: `${value['default_choice'] ?? 'REMOTE'}`,
        };
      });
    } catch (_error) {
    }
    let conflicts: SyncConflictItem[] = [];
    const lastSyncedAt = this.webDavConfig.lastSuccessAtEpochSeconds;
    payload.accounts.forEach((remote: OtpDisplayAccount) => {
      const local = this.accounts.find((item: OtpDisplayAccount): boolean => item.id === remote.id) ??
        this.accounts.find((item: OtpDisplayAccount): boolean => this.accountSecretHash(item) === this.accountSecretHash(remote));
      if (local !== undefined &&
        !this.accountContentEquals(local, remote) &&
        this.isUpdateConflict(local.updatedAtEpochSeconds, remote.updatedAtEpochSeconds, lastSyncedAt)) {
        conflicts = conflicts.concat([this.createConflictItem(
          `OTP:${remote.id}`,
          'OTP',
          `2FA：${remote.issuer} / ${remote.accountName}`,
          this.otpSummary(local),
          this.otpSummary(remote),
          local.updatedAtEpochSeconds,
          remote.updatedAtEpochSeconds,
        )]);
      }
    });
    payload.vaultGroups.forEach((remote: VaultGroup) => {
      const local = this.vaultGroups.find((item: VaultGroup): boolean => item.id === remote.id);
      if (local !== undefined &&
        !this.groupContentEquals(local, remote) &&
        this.isUpdateConflict(local.updatedAtEpochSeconds, remote.updatedAtEpochSeconds, lastSyncedAt)) {
        conflicts = conflicts.concat([this.createConflictItem(
          `VAULT_GROUP:${remote.id}`,
          'VAULT_GROUP',
          `密码库分组：${remote.name}`,
          this.groupSummary(local),
          this.groupSummary(remote),
          local.updatedAtEpochSeconds,
          remote.updatedAtEpochSeconds,
        )]);
      }
    });
    payload.vaultLogins.forEach((remote: VaultLogin) => {
      const local = this.vaultLogins.find((item: VaultLogin): boolean => item.id === remote.id);
      if (local !== undefined &&
        !this.loginContentEquals(local, remote) &&
        this.isUpdateConflict(local.updatedAtEpochSeconds, remote.updatedAtEpochSeconds, lastSyncedAt)) {
        conflicts = conflicts.concat([this.createConflictItem(
          `VAULT_LOGIN:${remote.id}`,
          'VAULT_LOGIN',
          `账号密码：${remote.title}`,
          this.loginSummary(local),
          this.loginSummary(remote),
          local.updatedAtEpochSeconds,
          remote.updatedAtEpochSeconds,
        )]);
      }
    });
    return conflicts;
  }

  private isUpdateConflict(localUpdatedAtEpochSeconds: number, remoteUpdatedAtEpochSeconds: number, lastSyncedAtEpochSeconds: number): boolean {
    if (lastSyncedAtEpochSeconds <= 0) {
      return true;
    }
    return localUpdatedAtEpochSeconds > lastSyncedAtEpochSeconds && remoteUpdatedAtEpochSeconds > lastSyncedAtEpochSeconds;
  }

  private createConflictItem(
    key: string,
    entityType: string,
    title: string,
    localSummary: string,
    remoteSummary: string,
    localUpdatedAtEpochSeconds: number,
    remoteUpdatedAtEpochSeconds: number,
  ): SyncConflictItem {
    return {
      key,
      entityType,
      title,
      localSummary,
      remoteSummary,
      localUpdatedAtEpochSeconds,
      remoteUpdatedAtEpochSeconds,
      choice: remoteUpdatedAtEpochSeconds >= localUpdatedAtEpochSeconds ? 'REMOTE' : 'LOCAL',
    };
  }

  private applyRemotePayload(payload: HarmonyBackupPayload, conflicts: SyncConflictItem[]): void {
    try {
      const decisions: WebDavMergeDecisionsJson = {
        last_synced_at_epoch_seconds: this.webDavConfig.lastSuccessAtEpochSeconds > 0 ? this.webDavConfig.lastSuccessAtEpochSeconds : null,
        decisions: conflicts.map((item: SyncConflictItem): WebDavMergeDecisionJson => {
          return {
            key: item.key,
            choice: item.choice,
          };
        }),
      };
      const merged = mergeWebDavSnapshot(
        this.createWebDavSyncPayload(true, this.ensureWebDavDeviceId()),
        this.payloadToWebDavSyncText(payload),
        JSON.stringify(decisions),
      );
      payload = this.parseWebDavPayload(merged['snapshot'] as Record<string, Object>);
      conflicts = [];
    } catch (_error) {
    }
    const remoteAccounts = this.filterAccountsByLocalTombstones(payload.accounts);
    const remoteGroups = this.filterGroupsByLocalTombstones(payload.vaultGroups);
    const remoteGroupIds = remoteGroups.map((group: VaultGroup): string => group.id);
    const remoteUrls = payload.vaultUrls.filter((url: VaultGroupUrl): boolean => remoteGroupIds.indexOf(url.groupId) >= 0);
    const remoteLogins = this.filterLoginsByLocalTombstones(payload.vaultLogins);
    const mergedAccounts = this.applyOtpTombstones(
      this.mergeAccountsWithChoices(this.accounts, remoteAccounts, conflicts, 'OTP'),
      payload.deletedOtpTombstones,
      conflicts,
    );
    const sanitizedRemoteLogins = this.sanitizeLoginOtpLinks(remoteLogins, remoteAccounts, mergedAccounts);
    this.accounts = mergedAccounts;
    this.vaultGroups = this.mergeGroupsWithChoices(this.vaultGroups, remoteGroups, conflicts);
    this.vaultUrls = this.mergeUrls(this.vaultUrls, remoteUrls);
    this.vaultLogins = this.sanitizeLoginOtpLinks(
      this.mergeLoginsWithChoices(this.vaultLogins, sanitizedRemoteLogins, conflicts),
      remoteAccounts,
      this.accounts,
    );
    this.applyVaultTombstones(payload.deletedVaultTombstones, conflicts);
    this.deletedOtpTombstones = this.mergeOtpTombstones(this.deletedOtpTombstones, payload.deletedOtpTombstones);
    this.deletedVaultTombstones = this.mergeVaultTombstones(this.deletedVaultTombstones, payload.deletedVaultTombstones);
    // Rust 合并结果不含已删除地址，但本地增量合并还保留旧行；回退路径也需同时应用两侧墓碑。
    const deletedUrlIds = new Set<string>();
    this.deletedVaultTombstones.forEach((item: DeletedVaultTombstonePayload) => {
      if (item.entityType === 'URL') deletedUrlIds.add(item.entityId);
    });
    this.vaultUrls = this.vaultUrls.filter((url: VaultGroupUrl): boolean => !deletedUrlIds.has(url.id));
    this.vaultLogins = this.sanitizeLoginOtpLinks(this.vaultLogins, remoteAccounts, this.accounts);
  }

  private replaceLocalPayload(payload: HarmonyBackupPayload): void {
    const activeAccounts = this.sortAccounts(payload.accounts.map((account: OtpDisplayAccount): OtpDisplayAccount => {
      return this.copyAccount(account, { deletedAtEpochSeconds: 0 });
    }));
    const activeGroups = this.sortGroups(payload.vaultGroups.map((group: VaultGroup): VaultGroup => {
      return this.copyGroup(group, { deletedAtEpochSeconds: 0 });
    }));
    const activeGroupIds = activeGroups.map((group: VaultGroup): string => group.id);
    const activeUrls = payload.vaultUrls.filter((url: VaultGroupUrl): boolean => activeGroupIds.indexOf(url.groupId) >= 0)
      .map((url: VaultGroupUrl): VaultGroupUrl => this.copyGroupUrl(url, {}));
    const activeLogins = payload.vaultLogins.filter((login: VaultLogin): boolean => activeGroupIds.indexOf(login.groupId) >= 0)
      .map((login: VaultLogin): VaultLogin => this.copyLogin(login, { deletedAtEpochSeconds: 0 }));
    this.accounts = activeAccounts;
    this.vaultGroups = activeGroups;
    this.vaultUrls = activeUrls;
    this.vaultLogins = this.sanitizeLoginOtpLinks(this.sortLogins(activeLogins), activeAccounts, activeAccounts);
    this.deletedOtpTombstones = payload.deletedOtpTombstones.map((tombstone: DeletedOtpTombstonePayload): DeletedOtpTombstonePayload => {
      return this.copyDeletedOtpTombstone(tombstone);
    });
    this.deletedVaultTombstones = payload.deletedVaultTombstones.map((tombstone: DeletedVaultTombstonePayload): DeletedVaultTombstonePayload => {
      return this.copyDeletedVaultTombstone(tombstone);
    });
  }

  // 与 Android 的恢复事务对齐：先规划独立快照，落盘成功后才提交到页面。
  private async persistWebDavRestore(
    payload: HarmonyBackupPayload, conflicts: SyncConflictItem[], endpointUrl: string, etag: string, replace: boolean,
  ): Promise<void> {
    if (!this.isUnlocked || !this.appDataLoaded || !this.isForeground) {
      throw new Error('恢复已取消，请解锁后重新恢复。');
    }
    const generation = this.unlockedDataGeneration;
    const before: HarmonyAppData = {
      otpAccounts: this.accounts, vaultGroups: this.vaultGroups, vaultUrls: this.vaultUrls, vaultLogins: this.vaultLogins,
      deletedOtpTombstones: this.deletedOtpTombstones, deletedVaultTombstones: this.deletedVaultTombstones,
      webDavConfig: this.webDavConfig, syncOutbox: this.syncOutbox, security: defaultAppData().security,
    };
    let candidate: HarmonyAppData;
    try {
      if (replace) {
        this.replaceLocalPayload(payload);
        this.syncOutbox = [];
      } else {
        this.applyRemotePayload(payload, conflicts);
        if (conflicts.length > 0) this.clearRemoteAcceptedPendingItems(conflicts);
      }
      // 本地回收站的账号不在活动快照中，合并后还要检查是否重复占用了其关联。
      const linkedIds = new Set<string>();
      for (const login of this.vaultLogins) {
        if (login.linkedOtpAccountId.length === 0) continue;
        if (linkedIds.has(login.linkedOtpAccountId)) throw new Error('验证码关联冲突，请检查原账号和回收站。');
        linkedIds.add(login.linkedOtpAccountId);
      }
      // 明文目录恢复不能授权覆盖加密快照。
      this.updateWebDavSuccess(endpointUrl, replace ? '' : etag);
      this.applyRetentionPolicy();
      candidate = {
        otpAccounts: this.accounts, vaultGroups: this.vaultGroups, vaultUrls: this.vaultUrls, vaultLogins: this.vaultLogins,
        deletedOtpTombstones: this.deletedOtpTombstones, deletedVaultTombstones: this.deletedVaultTombstones,
        webDavConfig: this.webDavConfig, syncOutbox: this.syncOutbox, security: before.security,
      };
    } finally {
      this.accounts = before.otpAccounts;
      this.vaultGroups = before.vaultGroups;
      this.vaultUrls = before.vaultUrls;
      this.vaultLogins = before.vaultLogins;
      this.deletedOtpTombstones = before.deletedOtpTombstones;
      this.deletedVaultTombstones = before.deletedVaultTombstones;
      this.webDavConfig = before.webDavConfig;
      this.syncOutbox = before.syncOutbox;
    }
    await OtpStore.saveAppData(getContext(this), candidate);
    if (generation === this.unlockedDataGeneration && this.isUnlocked && this.appDataLoaded && this.isForeground) {
      this.lastSavedAppData = JSON.parse(JSON.stringify(candidate)) as HarmonyAppData;
      this.accounts = candidate.otpAccounts;
      this.vaultGroups = candidate.vaultGroups;
      this.vaultUrls = candidate.vaultUrls;
      this.vaultLogins = candidate.vaultLogins;
      this.deletedOtpTombstones = candidate.deletedOtpTombstones;
      this.deletedVaultTombstones = candidate.deletedVaultTombstones;
      this.webDavConfig = candidate.webDavConfig;
      this.syncOutbox = candidate.syncOutbox;
    }
  }

  private filterAccountsByLocalTombstones(accounts: OtpDisplayAccount[]): OtpDisplayAccount[] {
    const tombstones = this.currentOtpTombstones();
    return accounts.filter((account: OtpDisplayAccount): boolean => {
      return tombstones.every((tombstone: DeletedOtpTombstonePayload): boolean => {
        const match = tombstone.accountId === account.id || tombstone.secretHash === this.accountSecretHash(account);
        return !match || tombstone.deletedAtEpochSeconds < account.updatedAtEpochSeconds;
      });
    });
  }

  private filterGroupsByLocalTombstones(groups: VaultGroup[]): VaultGroup[] {
    const tombstones = this.currentVaultTombstones();
    return groups.filter((group: VaultGroup): boolean => {
      return tombstones.every((tombstone: DeletedVaultTombstonePayload): boolean => {
        const match = tombstone.entityType === 'GROUP' && tombstone.entityId === group.id;
        return !match || tombstone.deletedAtEpochSeconds < group.updatedAtEpochSeconds;
      });
    });
  }

  private filterLoginsByLocalTombstones(logins: VaultLogin[]): VaultLogin[] {
    const tombstones = this.currentVaultTombstones();
    return logins.filter((login: VaultLogin): boolean => {
      return tombstones.every((tombstone: DeletedVaultTombstonePayload): boolean => {
        const groupMatch = tombstone.entityType === 'GROUP' && tombstone.entityId === login.groupId;
        const loginMatch = tombstone.entityType === 'LOGIN' && tombstone.entityId === login.id;
        return (!groupMatch && !loginMatch) || tombstone.deletedAtEpochSeconds < login.updatedAtEpochSeconds;
      });
    });
  }

  private normalizeRemotePayloadOtpLinks(payload: HarmonyBackupPayload): HarmonyBackupPayload {
    return {
      accounts: payload.accounts,
      vaultGroups: payload.vaultGroups,
      vaultUrls: payload.vaultUrls,
      // 新设备本地 OTP 为空时必须先保留远端关联；最终合并后再映射稳定的本地 OTP id。
      vaultLogins: this.sanitizeLoginOtpLinks(payload.vaultLogins, payload.accounts, payload.accounts),
      deletedOtpTombstones: payload.deletedOtpTombstones,
      deletedVaultTombstones: payload.deletedVaultTombstones,
      deviceId: payload.deviceId,
    };
  }

  private sanitizeLoginOtpLinks(
    logins: VaultLogin[],
    remoteAccounts: OtpDisplayAccount[],
    targetAccounts: OtpDisplayAccount[],
  ): VaultLogin[] {
    return logins.map((login: VaultLogin): VaultLogin => {
      if (login.linkedOtpAccountId.length === 0) {
        return login;
      }
      const resolvedId = this.resolveLinkedOtpAccountId(login.linkedOtpAccountId, remoteAccounts, targetAccounts);
      const exists = targetAccounts.some((account: OtpDisplayAccount): boolean => {
        // 软删除的验证码保留关联，前台只允许复制活动验证码。
        return account.id === resolvedId;
      });
      const nextId = exists ? resolvedId : '';
      if (nextId === login.linkedOtpAccountId) {
        return login;
      }
      return this.copyLogin(login, { linkedOtpAccountId: nextId });
    });
  }

  private resolveLinkedOtpAccountId(
    linkedOtpAccountId: string,
    remoteAccounts: OtpDisplayAccount[],
    targetAccounts: OtpDisplayAccount[],
  ): string {
    const direct = targetAccounts.find((account: OtpDisplayAccount): boolean => account.id === linkedOtpAccountId);
    if (direct !== undefined) {
      return direct.id;
    }
    const remote = remoteAccounts.find((account: OtpDisplayAccount): boolean => account.id === linkedOtpAccountId);
    if (remote === undefined) {
      return linkedOtpAccountId;
    }
    const remoteHash = this.accountSecretHash(remote);
    const matched = targetAccounts.find((account: OtpDisplayAccount): boolean => {
      return this.accountSecretHash(account) === remoteHash;
    });
    return matched === undefined ? linkedOtpAccountId : matched.id;
  }

  private mergeAccountsWithChoices(
    existing: OtpDisplayAccount[],
    remoteItems: OtpDisplayAccount[],
    conflicts: SyncConflictItem[],
    entityType: string,
  ): OtpDisplayAccount[] {
    let next = existing.slice();
    remoteItems.forEach((remote: OtpDisplayAccount) => {
      const choice = this.conflictChoice(conflicts, `${entityType}:${remote.id}`);
      if (choice === 'LOCAL') {
        return;
      }
      const index = next.findIndex((item: OtpDisplayAccount): boolean => {
        return item.id === remote.id || this.accountSecretHash(item) === this.accountSecretHash(remote);
      });
      if (index < 0) {
        next = next.concat([remote]);
      } else {
        const localId = next[index].id;
        next = next.map((item: OtpDisplayAccount): OtpDisplayAccount => {
          if (item.id !== localId) {
            return item;
          }
          return this.copyAccount(remote, { id: localId });
        });
      }
    });
    return this.sortAccounts(next);
  }

  private mergeGroupsWithChoices(
    existing: VaultGroup[],
    remoteItems: VaultGroup[],
    conflicts: SyncConflictItem[],
  ): VaultGroup[] {
    let next = existing.slice();
    remoteItems.forEach((remote: VaultGroup) => {
      const choice = this.conflictChoice(conflicts, `VAULT_GROUP:${remote.id}`);
      if (choice === 'LOCAL') {
        return;
      }
      const index = next.findIndex((item: VaultGroup): boolean => item.id === remote.id);
      if (index < 0) {
        next = next.concat([remote]);
      } else {
        next = next.map((item: VaultGroup): VaultGroup => item.id === remote.id ? remote : item);
      }
    });
    return this.sortGroups(next);
  }

  private mergeLoginsWithChoices(
    existing: VaultLogin[],
    remoteItems: VaultLogin[],
    conflicts: SyncConflictItem[],
  ): VaultLogin[] {
    let next = existing.slice();
    remoteItems.forEach((remote: VaultLogin) => {
      const choice = this.conflictChoice(conflicts, `VAULT_LOGIN:${remote.id}`);
      if (choice === 'LOCAL') {
        return;
      }
      const index = next.findIndex((item: VaultLogin): boolean => item.id === remote.id);
      if (index < 0) {
        next = next.concat([remote]);
      } else {
        next = next.map((item: VaultLogin): VaultLogin => item.id === remote.id ? remote : item);
      }
    });
    return this.sortLogins(next);
  }

  private applyOtpTombstones(
    accounts: OtpDisplayAccount[],
    tombstones: DeletedOtpTombstonePayload[],
    conflicts: SyncConflictItem[],
  ): OtpDisplayAccount[] {
    let next = accounts.slice();
    tombstones.forEach((tombstone: DeletedOtpTombstonePayload) => {
      const choice = this.conflictChoice(conflicts, `OTP:${tombstone.accountId}`);
      if (choice === 'LOCAL') {
        return;
      }
      next = next.map((account: OtpDisplayAccount): OtpDisplayAccount => {
        if (account.id !== tombstone.accountId && this.accountSecretHash(account) !== tombstone.secretHash) {
          return account;
        }
        if (account.updatedAtEpochSeconds > tombstone.deletedAtEpochSeconds) {
          return account;
        }
        return this.copyAccount(account, {
          deletedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
          updatedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
        });
      });
    });
    return this.sortAccounts(next);
  }

  private applyVaultTombstones(tombstones: DeletedVaultTombstonePayload[], conflicts: SyncConflictItem[]): void {
    tombstones.forEach((tombstone: DeletedVaultTombstonePayload) => {
      const conflictKey = `VAULT_${tombstone.entityType}:${tombstone.entityId}`;
      if (this.conflictChoice(conflicts, conflictKey) === 'LOCAL') {
        return;
      }
      if (tombstone.entityType === 'GROUP') {
        this.vaultGroups = this.vaultGroups.map((group: VaultGroup): VaultGroup => {
          if (group.id !== tombstone.entityId || group.updatedAtEpochSeconds > tombstone.deletedAtEpochSeconds) {
            return group;
          }
          return this.copyGroup(group, {
            deletedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
            updatedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
          });
        });
      }
      if (tombstone.entityType === 'LOGIN') {
        this.vaultLogins = this.vaultLogins.map((login: VaultLogin): VaultLogin => {
          if (login.id !== tombstone.entityId || login.updatedAtEpochSeconds > tombstone.deletedAtEpochSeconds) {
            return login;
          }
          return this.copyLogin(login, {
            deletedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
            updatedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
          });
        });
      }
    });
    this.vaultGroups = this.sortGroups(this.vaultGroups);
    this.vaultLogins = this.sortLogins(this.vaultLogins);
  }

  private conflictChoice(conflicts: SyncConflictItem[], key: string): string {
    const conflict = conflicts.find((item: SyncConflictItem): boolean => item.key === key);
    return conflict === undefined ? 'REMOTE' : conflict.choice;
  }

  private selectAllConflicts(choice: string): void {
    this.conflictItems = this.conflictItems.map((item: SyncConflictItem): SyncConflictItem => {
      return this.copyConflictItem(item, choice);
    });
  }

  private selectConflict(key: string, choice: string): void {
    this.conflictItems = this.conflictItems.map((item: SyncConflictItem): SyncConflictItem => {
      if (item.key !== key) {
        return item;
      }
      return this.copyConflictItem(item, choice);
    });
  }

  private async confirmConflictChoices(): Promise<void> {
    if (!this.isUnlocked || !this.appDataLoaded || !this.isForeground) return;
    const generation = this.unlockedDataGeneration;
    if (this.isLocalImportConflict) {
      await this.confirmLocalImport();
      return;
    }
    const payload: HarmonyBackupPayload = {
      accounts: this.pendingRemoteAccounts,
      vaultGroups: this.pendingRemoteGroups,
      vaultUrls: this.pendingRemoteUrls,
      vaultLogins: this.pendingRemoteLogins,
      deletedOtpTombstones: this.pendingRemoteOtpTombstones,
      deletedVaultTombstones: this.pendingRemoteVaultTombstones,
      deviceId: '',
    };
    try {
      await this.persistWebDavRestore(payload, this.conflictItems, this.pendingPullEndpointUrl, this.pendingPullEtag, false);
    } catch (error) {
      if (this.isUnlocked) this.toast(`本地数据未能持久化：${(error as Error).message}`);
      return;
    }
    if (generation !== this.unlockedDataGeneration || !this.isUnlocked || !this.isForeground) return;
    this.showConflictDialog = false;
    this.pendingRemoteAccounts = [];
    this.pendingRemoteGroups = [];
    this.pendingRemoteUrls = [];
    this.pendingRemoteLogins = [];
    this.pendingRemoteOtpTombstones = [];
    this.pendingRemoteVaultTombstones = [];
    this.pendingPullEndpointUrl = '';
    this.pendingPullEtag = '';
    this.conflictItems = [];
    if (this.isUnlocked) this.toast('冲突已按选择同步。');
  }

  private copyConflictItem(item: SyncConflictItem, choice: string): SyncConflictItem {
    return {
      key: item.key,
      entityType: item.entityType,
      title: item.title,
      localSummary: item.localSummary,
      remoteSummary: item.remoteSummary,
      localUpdatedAtEpochSeconds: item.localUpdatedAtEpochSeconds,
      remoteUpdatedAtEpochSeconds: item.remoteUpdatedAtEpochSeconds,
      choice,
    };
  }

  private otpSummary(account: OtpDisplayAccount): string {
    return `${account.issuer} / ${account.accountName} / ${account.type} / 更新 ${account.updatedAtEpochSeconds}`;
  }

  private groupSummary(group: VaultGroup): string {
    return `${group.name} / ${group.deletedAtEpochSeconds > 0 ? '已删除' : '正常'} / 更新 ${group.updatedAtEpochSeconds}`;
  }

  private loginSummary(login: VaultLogin): string {
    return `${login.title} / ${login.username} / ${login.deletedAtEpochSeconds > 0 ? '已删除' : '正常'} / 更新 ${login.updatedAtEpochSeconds}`;
  }

  private changedAccountIds(existing: OtpDisplayAccount[], next: OtpDisplayAccount[]): string[] {
    let ids: string[] = [];
    existing.forEach((item: OtpDisplayAccount) => {
      const nextItem = next.find((candidate: OtpDisplayAccount): boolean => candidate.id === item.id);
      if (nextItem === undefined || nextItem.updatedAtEpochSeconds !== item.updatedAtEpochSeconds) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    next.forEach((item: OtpDisplayAccount) => {
      const existingItem = existing.find((candidate: OtpDisplayAccount): boolean => candidate.id === item.id);
      if (existingItem === undefined) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    return ids;
  }

  private changedGroupIds(existing: VaultGroup[], next: VaultGroup[]): string[] {
    let ids: string[] = [];
    existing.forEach((item: VaultGroup) => {
      const nextItem = next.find((candidate: VaultGroup): boolean => candidate.id === item.id);
      if (nextItem === undefined || nextItem.updatedAtEpochSeconds !== item.updatedAtEpochSeconds) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    next.forEach((item: VaultGroup) => {
      const existingItem = existing.find((candidate: VaultGroup): boolean => candidate.id === item.id);
      if (existingItem === undefined) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    return ids;
  }

  private changedLoginIds(existing: VaultLogin[], next: VaultLogin[]): string[] {
    let ids: string[] = [];
    existing.forEach((item: VaultLogin) => {
      const nextItem = next.find((candidate: VaultLogin): boolean => candidate.id === item.id);
      if (nextItem === undefined || nextItem.updatedAtEpochSeconds !== item.updatedAtEpochSeconds) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    next.forEach((item: VaultLogin) => {
      const existingItem = existing.find((candidate: VaultLogin): boolean => candidate.id === item.id);
      if (existingItem === undefined) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    return ids;
  }

  private changedUrlIds(existing: VaultGroupUrl[], next: VaultGroupUrl[]): string[] {
    let ids: string[] = [];
    existing.forEach((item: VaultGroupUrl) => {
      const nextItem = next.find((candidate: VaultGroupUrl): boolean => candidate.id === item.id);
      if (nextItem === undefined || !this.groupUrlContentEquals(item, nextItem)) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    next.forEach((item: VaultGroupUrl) => {
      const existingItem = existing.find((candidate: VaultGroupUrl): boolean => candidate.id === item.id);
      if (existingItem === undefined) {
        ids = this.addChangedId(ids, item.id);
      }
    });
    return ids;
  }

  private addChangedId(ids: string[], id: string): string[] {
    return ids.indexOf(id) >= 0 ? ids : ids.concat([id]);
  }

  private hasPendingLocalChange(entityType: string, entityId: string): boolean {
    return this.syncOutbox.some((item: SyncOutboxItem): boolean => {
      if (item.status !== 'PENDING') {
        return false;
      }
      if (item.entityType === entityType && (item.entityId === entityId || item.entityId.length === 0)) {
        return true;
      }
      return (entityType === 'GROUP' || entityType === 'LOGIN') &&
        item.entityType === 'VAULT' &&
        (item.entityId === entityId || item.entityId.length === 0);
    });
  }

  private clearRemoteAcceptedPendingItems(conflicts: SyncConflictItem[]): void {
    this.syncOutbox = this.syncOutbox.filter((item: SyncOutboxItem): boolean => {
      if (item.status !== 'PENDING' || item.entityId.length === 0) {
        return true;
      }
      const acceptedRemote = conflicts.find((conflict: SyncConflictItem): boolean => {
        const entityType = item.entityType === 'GROUP' ? 'VAULT_GROUP' :
          item.entityType === 'LOGIN' ? 'VAULT_LOGIN' : item.entityType;
        return conflict.choice === 'REMOTE' &&
          conflict.entityType === entityType &&
          conflict.key === `${entityType}:${item.entityId}`;
      });
      return acceptedRemote === undefined;
    });
  }

  private enqueueSync(operation: string, label: string, entityType: string, entityId: string): void {
    const now = this.now();
    this.nextAutoSyncAt = now + 5;
    let operationLabel = label;
    try {
      const rustLabel = syncOperationLabel(operation);
      operationLabel = rustLabel === operation ? label : rustLabel;
    } catch (_error) {
    }
    this.syncOutbox = this.syncOutbox.concat([{
      id: this.newId('sync'),
      operation,
      operationLabel,
      entityType,
      entityId,
      status: 'PENDING',
      createdAtEpochSeconds: now,
      updatedAtEpochSeconds: now,
      attempts: 0,
      lastError: '',
    }]);
  }

  private markSyncFailure(message: string, attemptedIds: string[]): void {
    const now = this.now();
    const retrySeconds = this.webDavOutboxRetrySeconds();
    this.syncOutbox = this.syncOutbox.map((item: SyncOutboxItem): SyncOutboxItem => {
      if (item.status !== 'PENDING' || attemptedIds.indexOf(item.id) < 0) {
        return item;
      }
      return {
        id: item.id,
        operation: item.operation,
        operationLabel: item.operationLabel,
        entityType: item.entityType,
        entityId: item.entityId,
        status: now - item.createdAtEpochSeconds > retrySeconds ? 'EXPIRED' : 'PENDING',
        createdAtEpochSeconds: item.createdAtEpochSeconds,
        updatedAtEpochSeconds: now,
        attempts: item.attempts + 1,
        lastError: message,
      };
    });
    this.webDavConfig = {
      externalUrl: this.webDavConfig.externalUrl,
      internalUrl: this.webDavConfig.internalUrl,
      username: this.webDavConfig.username,
      password: this.webDavConfig.password,
      syncPassword: this.webDavConfig.syncPassword,
      enabled: this.webDavConfig.enabled,
      allowUntrustedHttps: this.webDavConfig.allowUntrustedHttps,
      updatedAtEpochSeconds: this.webDavConfig.updatedAtEpochSeconds,
      lastSuccessAtEpochSeconds: this.webDavConfig.lastSuccessAtEpochSeconds,
      lastError: message,
      lastEndpointUrl: this.webDavConfig.lastEndpointUrl,
      lastRemoteEtag: this.webDavConfig.lastRemoteEtag,
      deviceId: this.ensureWebDavDeviceId(),
    };
  }

  private normalizeWebDavUrl(value: string): string {
    const trimmed = value.trim();
    if (trimmed.length === 0) {
      return '';
    }
    try {
      return normalizeWebDavRootUrl(trimmed);
    } catch (_error) {
      throw new Error('WebDAV 地址必须以 http:// 或 https:// 开头，并包含主机名。');
    }
  }

  private ensureWebDavDeviceId(): string {
    if (this.webDavConfig.deviceId.length > 0) {
      return this.webDavConfig.deviceId;
    }
    const deviceId = this.newId('device');
    this.webDavConfig = {
      externalUrl: this.webDavConfig.externalUrl,
      internalUrl: this.webDavConfig.internalUrl,
      username: this.webDavConfig.username,
      password: this.webDavConfig.password,
      syncPassword: this.webDavConfig.syncPassword,
      enabled: this.webDavConfig.enabled,
      allowUntrustedHttps: this.webDavConfig.allowUntrustedHttps,
      updatedAtEpochSeconds: this.webDavConfig.updatedAtEpochSeconds,
      lastSuccessAtEpochSeconds: this.webDavConfig.lastSuccessAtEpochSeconds,
      lastError: this.webDavConfig.lastError,
      lastEndpointUrl: this.webDavConfig.lastEndpointUrl,
      lastRemoteEtag: this.webDavConfig.lastRemoteEtag,
      deviceId,
    };
    return deviceId;
  }

  private updateWebDavSuccess(endpointUrl: string, etag: string): void {
    this.webDavConfig = {
      externalUrl: this.webDavConfig.externalUrl,
      internalUrl: this.webDavConfig.internalUrl,
      username: this.webDavConfig.username,
      password: this.webDavConfig.password,
      syncPassword: this.webDavConfig.syncPassword,
      enabled: this.webDavConfig.enabled,
      allowUntrustedHttps: this.webDavConfig.allowUntrustedHttps,
      updatedAtEpochSeconds: this.webDavConfig.updatedAtEpochSeconds,
      lastSuccessAtEpochSeconds: this.now(),
      lastError: '',
      lastEndpointUrl: endpointUrl,
      lastRemoteEtag: etag,
      deviceId: this.ensureWebDavDeviceId(),
    };
  }

  private copyAccount(account: OtpDisplayAccount, patch: Partial<OtpDisplayAccount>): OtpDisplayAccount {
    return {
      id: patch.id ?? account.id,
      issuer: patch.issuer ?? account.issuer,
      accountName: patch.accountName ?? account.accountName,
      secretBase32: patch.secretBase32 ?? account.secretBase32,
      algorithm: patch.algorithm ?? account.algorithm,
      digits: patch.digits ?? account.digits,
      counter: patch.counter ?? account.counter,
      periodSeconds: patch.periodSeconds ?? account.periodSeconds,
      type: patch.type ?? account.type,
      favorite: patch.favorite ?? account.favorite,
      sortIndex: patch.sortIndex ?? account.sortIndex,
      createdAtEpochSeconds: patch.createdAtEpochSeconds ?? account.createdAtEpochSeconds,
      updatedAtEpochSeconds: patch.updatedAtEpochSeconds ?? account.updatedAtEpochSeconds,
      deletedAtEpochSeconds: patch.deletedAtEpochSeconds ?? account.deletedAtEpochSeconds,
    };
  }

  private copyGroup(group: VaultGroup, patch: Partial<VaultGroup>): VaultGroup {
    return {
      id: patch.id ?? group.id,
      name: patch.name ?? group.name,
      sortIndex: patch.sortIndex ?? group.sortIndex,
      createdAtEpochSeconds: patch.createdAtEpochSeconds ?? group.createdAtEpochSeconds,
      updatedAtEpochSeconds: patch.updatedAtEpochSeconds ?? group.updatedAtEpochSeconds,
      deletedAtEpochSeconds: patch.deletedAtEpochSeconds ?? group.deletedAtEpochSeconds,
    };
  }

  private copyGroupUrl(url: VaultGroupUrl, patch: Partial<VaultGroupUrl>): VaultGroupUrl {
    return {
      id: patch.id ?? url.id,
      groupId: patch.groupId ?? url.groupId,
      label: patch.label ?? url.label,
      url: patch.url ?? url.url,
      sortIndex: patch.sortIndex ?? url.sortIndex,
    };
  }

  private copyLogin(login: VaultLogin, patch: Partial<VaultLogin>): VaultLogin {
    return {
      id: patch.id ?? login.id,
      groupId: patch.groupId ?? login.groupId,
      title: patch.title ?? login.title,
      username: patch.username ?? login.username,
      password: patch.password ?? login.password,
      notes: patch.notes ?? login.notes,
      linkedOtpAccountId: patch.linkedOtpAccountId ?? login.linkedOtpAccountId,
      sortIndex: patch.sortIndex ?? login.sortIndex,
      createdAtEpochSeconds: patch.createdAtEpochSeconds ?? login.createdAtEpochSeconds,
      updatedAtEpochSeconds: patch.updatedAtEpochSeconds ?? login.updatedAtEpochSeconds,
      deletedAtEpochSeconds: patch.deletedAtEpochSeconds ?? login.deletedAtEpochSeconds,
    };
  }

  private copyDeletedOtpTombstone(tombstone: DeletedOtpTombstonePayload): DeletedOtpTombstonePayload {
    return {
      accountId: tombstone.accountId,
      secretHash: tombstone.secretHash,
      deletedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
    };
  }

  private copyDeletedVaultTombstone(tombstone: DeletedVaultTombstonePayload): DeletedVaultTombstonePayload {
    return {
      entityType: tombstone.entityType,
      entityId: tombstone.entityId,
      deletedAtEpochSeconds: tombstone.deletedAtEpochSeconds,
    };
  }

  private now(): number {
    return Math.floor(Date.now() / 1000);
  }

  private newId(prefix: string): string {
    return `${prefix}-${this.now()}-${Math.floor(Math.random() * 1000000)}`;
  }

  private toast(message: string): void {
    promptAction.showToast({ message });
  }

  @Builder
  private TabButton(tab: HomeTab, title: string, icon: string) {
    Column() {
      Text(icon)
        .fontSize(16)
        .fontColor(this.selectedTab === tab ? APP_BLUE : APP_MUTED)
        .textAlign(TextAlign.Center)
        .width(28)
        .height(28)
        .backgroundColor(this.selectedTab === tab ? '#EAF1FF' : Color.Transparent)
        .borderRadius(14)
      Text(title)
        .fontSize(12)
        .fontWeight(this.selectedTab === tab ? FontWeight.Bold : FontWeight.Medium)
        .fontColor(this.selectedTab === tab ? APP_BLUE : APP_MUTED)
    }
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .layoutWeight(1)
    .height(62)
    .backgroundColor(CARD_BACKGROUND)
    .onClick(() => {
      this.showAddMenu = false;
      if (tab !== HomeTab.Settings) {
        this.showTrashPage = false;
      }
      this.selectedTab = tab;
    })
  }

  @Builder
  private CodeCard(account: OtpDisplayAccount) {
    Row() {
      Text(this.avatarLabel(account.issuer))
        .fontSize(22)
        .fontWeight(FontWeight.Bold)
        .fontColor(Color.White)
        .textAlign(TextAlign.Center)
        .width(58)
        .height(58)
        .backgroundColor(APP_BLUE)
        .borderRadius(8)
        .margin({ right: 14 })

      Column() {
        Text(account.issuer)
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(account.accountName)
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 4 })
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(this.accountTypeSummary(account))
          .fontSize(12)
          .fontColor(APP_MUTED)
          .margin({ top: 3 })
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        if (this.linkedLoginsForAccount(account.id).length > 0) {
          Text(`关联账号：${this.linkedLoginsForAccount(account.id).map((login: VaultLogin): string => login.title).join('、')}`)
            .fontSize(12)
            .fontColor(APP_GREEN)
            .margin({ top: 3 })
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        Text(this.displayOtp(account))
          .fontSize(account.type === OtpType.STEAM ? 30 : 34)
          .fontWeight(FontWeight.Bold)
          .letterSpacing(1)
          .fontColor(APP_BLUE)
          .margin({ top: 8 })
          .maxLines(1)
        Row() {
          Button('复制验证码')
            .height(30)
            .backgroundColor(Color.Transparent)
            .fontColor(APP_BLUE)
            .padding({ left: 0, right: 12 })
            .onClick(() => this.copyCode(account))
          if (account.type === OtpType.HOTP) {
            Button('下一个 HOTP')
              .height(30)
              .backgroundColor(Color.Transparent)
              .fontColor(APP_AMBER)
              .padding({ left: 0, right: 12 })
              .onClick(() => this.incrementHotp(account))
          }
        }
        .margin({ top: 4 })
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)

      Column() {
        if (this.linkedLoginsForAccount(account.id).length === 0) {
          Button('⋮')
            .width(42)
            .height(34)
            .fontSize(22)
            .backgroundColor(Color.Transparent)
            .fontColor(APP_MUTED)
            .borderRadius(17)
            .bindMenu([
              {
                value: '编辑',
                action: () => this.openEditForm(account),
              },
              {
                value: '显示二维码',
                action: () => this.requestShowQr(account),
              },
              {
                value: '关联到账号',
                action: () => this.linkingAccountId = account.id,
              },
              {
                value: '删除',
                action: () => this.requestDeleteAccount(account),
              },
            ])
        } else {
          Button('⋮')
            .width(42)
            .height(34)
            .fontSize(22)
            .backgroundColor(Color.Transparent)
            .fontColor(APP_MUTED)
            .borderRadius(17)
            .bindMenu([
              {
                value: '编辑',
                action: () => this.openEditForm(account),
              },
              {
                value: '显示二维码',
                action: () => this.requestShowQr(account),
              },
              {
                value: '取消关联',
                action: () => this.unlinkOtpFromLogin(account),
              },
              {
                value: '删除',
                action: () => this.requestDeleteAccount(account),
              },
            ])
        }
        Stack() {
          Progress({
            value: account.type === OtpType.HOTP ? 1 : secondsRemaining(account, this.currentEpochSeconds),
            total: account.type === OtpType.HOTP ? 1 : account.periodSeconds,
            type: ProgressType.Ring,
          })
            .width(58)
            .height(58)
            .color(account.type === OtpType.HOTP ? APP_GREEN : APP_BLUE)
            .backgroundColor('#E5E7EB')
          Text(account.type === OtpType.HOTP ? `${account.counter}` : `${secondsRemaining(account, this.currentEpochSeconds)}`)
            .fontSize(13)
            .fontColor(APP_TEXT)
            .fontWeight(FontWeight.Bold)
        }
        .margin({ top: 8 })
      }
      .alignItems(HorizontalAlign.Center)
    }
    .alignItems(VerticalAlign.Top)
    .padding({ left: 16, right: 10, top: 16, bottom: 16 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .margin({ bottom: 14 })
    .width('100%')
  }

  @Builder
  private CodesPage() {
    Column() {
      Row() {
        Column() {
          Text('2FA')
            .fontSize(30)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
          Text(this.activeOtpCount() === 0 ? '还没有保存的验证码' : `${this.activeOtpCount()} 个验证码账号`)
            .fontSize(14)
            .fontColor(APP_MUTED)
            .margin({ top: 6 })
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)

        Text('2A')
          .fontSize(16)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_BLUE)
          .textAlign(TextAlign.Center)
          .width(44)
          .height(44)
          .backgroundColor(CARD_BACKGROUND)
          .border({ width: 1, color: APP_BORDER })
          .borderRadius(22)
      }
      .width('100%')
      .margin({ bottom: 18 })

      TextInput({ text: this.searchQuery, placeholder: '搜索账号或服务' })
        .height(52)
        .backgroundColor(CARD_BACKGROUND)
        .borderRadius(26)
        .border({ width: 1, color: APP_BORDER })
        .margin({ bottom: 16 })
        .onChange((value: string) => {
          this.searchQuery = value;
        })

      if (this.visibleAccounts().length === 0) {
        this.EmptyState(
          this.activeOtpCount() === 0 ? '还没有验证码' : '没有匹配账号',
          this.activeOtpCount() === 0 ? '点击右下角加号，扫描二维码或手动输入 issuer、账号和 Base32 secret。' : '换一个 issuer 或账号关键词再试。'
        )
      } else {
        List({ space: 0 }) {
          ForEach(this.visibleAccounts(), (account: OtpDisplayAccount) => {
            ListItem() {
              this.CodeCard(account)
            }
            .editable(EditMode.Movable)
          }, (account: OtpDisplayAccount) => account.id)
            .onMove((from: number, to: number): void => {
              this.reorderVisibleAccounts(from, to);
            }, {
              onLongPress: (_: number): void => {
                this.showAddMenu = false;
              },
            })
        }
        .editMode(true)
        .layoutWeight(1)
        .width('100%')
      }
    }
    .padding({ left: 22, right: 22, top: 24, bottom: 24 })
    .width('100%')
    .height('100%')
    .align(Alignment.TopStart)
    .justifyContent(FlexAlign.Start)
    .alignItems(HorizontalAlign.Start)
    .layoutWeight(1)
  }

  @Builder
  private VaultPage() {
    Scroll() {
      Column() {
        if (this.selectedGroup() === undefined) {
          this.VaultGroupsPage()
        } else {
          ForEach(this.vaultGroups.filter((group: VaultGroup): boolean => group.id === this.selectedVaultGroupId), (group: VaultGroup) => {
            this.VaultGroupDetailPage(group)
          }, (group: VaultGroup) => group.id)
        }
      }
      .padding({ left: 22, right: 22, top: 24, bottom: 24 })
      .width('100%')
      .constraintSize({ minHeight: '100%' })
      .justifyContent(FlexAlign.Start)
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
    .align(Alignment.TopStart)
    .layoutWeight(1)
  }

  @Builder
  private VaultGroupsPage() {
    Column() {
      Column() {
        Text('账号')
          .fontSize(30)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text(this.vaultGroups.filter((item: VaultGroup): boolean => item.deletedAtEpochSeconds === 0).length === 0 ? '还没有账号分组' : `${this.vaultGroups.filter((item: VaultGroup): boolean => item.deletedAtEpochSeconds === 0).length} 个账号分组`)
          .fontSize(14)
          .fontColor(APP_MUTED)
          .margin({ top: 6 })
      }
      .alignItems(HorizontalAlign.Start)
      .width('100%')
      .margin({ bottom: 16 })

      TextInput({ text: this.vaultSearchQuery, placeholder: '搜索分组或账号' })
        .height(52)
        .backgroundColor(CARD_BACKGROUND)
        .borderRadius(26)
        .border({ width: 1, color: APP_BORDER })
        .margin({ bottom: 16 })
        .onChange((value: string) => {
          this.vaultSearchQuery = value;
        })

      if (this.visibleGroups().length === 0) {
        this.EmptyState(
          this.vaultGroups.filter((item: VaultGroup): boolean => item.deletedAtEpochSeconds === 0).length === 0 ? '还没有账号分组' : '没有匹配分组',
          this.vaultGroups.filter((item: VaultGroup): boolean => item.deletedAtEpochSeconds === 0).length === 0 ? '点击右下角加号，创建 Apple ID、Google、GitHub 等分组。' : '换一个分组名称、账号或用户名再试。'
        )
      } else {
        ForEach(this.visibleGroups(), (group: VaultGroup) => {
          this.VaultGroupCard(group)
        }, (group: VaultGroup) => group.id)
      }
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
  }

  @Builder
  private VaultGroupCard(group: VaultGroup) {
    Row() {
      Text(this.avatarLabel(group.name))
        .fontSize(17)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_BLUE)
        .textAlign(TextAlign.Center)
        .width(46)
        .height(46)
        .backgroundColor('#EFF6FF')
        .borderRadius(23)
        .margin({ right: 14 })
      Column() {
        Text(group.name)
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(`${this.visibleUrls(group.id).length} 个网站 · ${this.activeLogins(group.id).length} 个账号 · ${this.groupOtpCount(group.id)} 个 2FA`)
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 4 })
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
      Button('删除')
        .height(36)
        .backgroundColor('#FEF2F2')
        .fontColor(APP_RED)
        .borderRadius(18)
        .onClick(() => this.requestDeleteGroup(group))
    }
    .padding(16)
    .margin({ bottom: 14 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
    .onClick(() => {
      this.selectedVaultGroupId = group.id;
      this.vaultSearchQuery = '';
      this.showAddMenu = false;
    })
  }

  @Builder
  private VaultGroupDetailPage(group: VaultGroup) {
    Column() {
      Row() {
        Button('‹')
          .width(44)
          .height(44)
          .fontSize(28)
          .fontColor(APP_TEXT)
          .backgroundColor(Color.Transparent)
          .borderRadius(22)
          .onClick(() => {
            this.selectedVaultGroupId = '';
            this.vaultSearchQuery = '';
            this.showAddMenu = false;
          })
        Column() {
          Text(group.name)
            .fontSize(26)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
          Text(`${this.visibleUrls(group.id).length} 个网站 · ${this.activeLogins(group.id).length} 个账号`)
            .fontSize(14)
            .fontColor(APP_MUTED)
            .margin({ top: 4 })
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)
        Button('删除')
          .height(36)
          .backgroundColor('#FEF2F2')
          .fontColor(APP_RED)
          .borderRadius(18)
          .onClick(() => this.requestDeleteGroup(group))
      }
      .width('100%')
      .margin({ bottom: 16 })

      this.GroupUrlsSection(group)

      Column() {
        Row() {
          Text('账号密码')
            .fontSize(18)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
            .layoutWeight(1)
          Button('添加账号')
            .height(34)
            .backgroundColor('#EFF6FF')
            .fontColor(APP_BLUE)
            .borderRadius(17)
            .onClick(() => this.openLoginForm())
        }
        .width('100%')

        TextInput({ text: this.vaultSearchQuery, placeholder: '搜索账号、用户名或备注' })
          .height(52)
          .backgroundColor(CARD_BACKGROUND)
          .borderRadius(26)
          .border({ width: 1, color: APP_BORDER })
          .margin({ top: 12, bottom: 14 })
          .onChange((value: string) => {
            this.vaultSearchQuery = value;
          })

        if (this.visibleLogins(group.id).length === 0) {
          this.EmptyState(
            this.activeLogins(group.id).length === 0 ? '暂无账号' : '没有匹配账号',
            this.activeLogins(group.id).length === 0 ? '添加账号密码后，可以直接扫码或选择已有 2FA 进行关联。' : '换一个关键词再试。'
          )
        } else {
          ForEach(this.visibleLogins(group.id), (login: VaultLogin) => {
            this.LoginCard(login)
          }, (login: VaultLogin) => `${login.id}-${login.linkedOtpAccountId}-${login.updatedAtEpochSeconds}`)
        }
      }
      .alignItems(HorizontalAlign.Start)
      .width('100%')
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
  }

  @Builder
  private GroupUrlsSection(group: VaultGroup) {
    Column() {
      Row() {
        Text('网站')
          .fontSize(16)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .layoutWeight(1)
        Button('添加网站')
          .height(34)
          .backgroundColor('#EFF6FF')
          .fontColor(APP_BLUE)
          .borderRadius(17)
          .onClick(() => this.openUrlForm(group))
      }
      .width('100%')
      if (this.visibleUrls(group.id).length === 0) {
        Text('还没有网站地址。')
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
      } else {
        ForEach(this.visibleUrls(group.id), (url: VaultGroupUrl) => {
          Row() {
            Column() {
              Text(url.label.length === 0 ? group.name : url.label)
                .fontSize(14)
                .fontColor(APP_TEXT)
              Text(url.url)
                .fontSize(12)
                .fontColor(APP_MUTED)
                .margin({ top: 3 })
            }
            .alignItems(HorizontalAlign.Start)
            .layoutWeight(1)
            Button('复制')
              .height(30)
              .backgroundColor('#EFF6FF')
              .fontColor(APP_BLUE)
              .borderRadius(15)
              .onClick(() => this.copySensitiveText(url.url, '网址'))
            Button('⋮')
              .width(42)
              .height(34)
              .fontSize(22)
              .backgroundColor(Color.Transparent)
              .fontColor(APP_MUTED)
              .accessibilityText('网站操作')
              .bindMenu([
                { value: '编辑网站', action: () => this.openUrlForm(group, url) },
                { value: '删除网站', action: () => { this.pendingDeleteUrlId = url.id; } },
              ])
          }
          .margin({ top: 10 })
          .width('100%')
        }, (url: VaultGroupUrl) => JSON.stringify([url.id, url.label, url.url]))
      }
    }
    .alignItems(HorizontalAlign.Start)
    .padding(14)
    .margin({ bottom: 12 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
  }

  @Builder
  private LoginCard(login: VaultLogin) {
    Column() {
      Row() {
        Column() {
          Text(login.title)
            .fontSize(17)
            .fontWeight(FontWeight.Medium)
            .fontColor(APP_TEXT)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
          Text(login.username.length === 0 ? '未填写用户名' : login.username)
            .fontSize(13)
            .fontColor(APP_MUTED)
            .margin({ top: 4 })
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
          Text(`${this.groupForLogin(login)?.name ?? '未知分组'}${this.primaryUrlForGroup(login.groupId) === undefined ? '' : ` · ${this.primaryUrlForGroup(login.groupId)?.url ?? ''}`}`)
            .fontSize(12)
            .fontColor(APP_MUTED)
            .margin({ top: 3 })
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)
        Button('⋮')
          .width(42)
          .height(34)
          .fontSize(22)
          .backgroundColor(Color.Transparent)
          .fontColor(APP_MUTED)
          .borderRadius(17)
          .bindMenu([
            {
              value: '查看',
              action: () => {
                this.viewingLoginId = login.id;
                this.viewingLoginPasswordVisible = false;
              },
            },
            {
              value: '编辑',
              action: () => this.openLoginForm(login),
            },
            {
              value: '扫码关联 2FA',
              action: () => this.startCameraScan(login),
            },
            {
              value: '删除',
              action: () => this.requestDeleteLogin(login),
            },
          ])
      }
      Row() {
        Button('复制密码')
          .height(30)
          .backgroundColor(Color.Transparent)
          .fontColor(APP_BLUE)
          .borderRadius(15)
          .onClick(() => this.copySensitiveText(login.password, '密码'))
        if (this.linkedOtpAccount(login) !== undefined) {
          Button('复制验证码')
            .height(30)
            .backgroundColor(Color.Transparent)
            .fontColor(APP_GREEN)
            .borderRadius(15)
            .margin({ left: 16 })
            .onClick(() => {
              const account = this.linkedOtpAccount(login);
              if (account !== undefined) {
                this.copyCode(account);
              } else {
                this.toast('关联的验证码不存在。');
              }
            })
        }
      }
      .margin({ top: 12 })
      .width('100%')
      if (login.linkedOtpAccountId.length === 0) {
        Text('未关联 2FA')
          .fontSize(12)
          .fontColor(APP_AMBER)
          .margin({ top: 4 })
          .width('100%')
      } else if (this.linkedOtpAccount(login) === undefined) {
        Text('2FA：关联的验证码不存在')
          .fontSize(12)
          .fontColor(APP_AMBER)
          .margin({ top: 4 })
          .width('100%')
          .textAlign(TextAlign.Start)
      } else {
        Text(`2FA：${this.linkedOtpAccount(login)?.issuer ?? '未知服务'} / ${this.linkedOtpAccount(login)?.accountName ?? '未知账号'}`)
          .fontSize(12)
          .fontColor(APP_MUTED)
          .margin({ top: 4 })
          .width('100%')
          .textAlign(TextAlign.Start)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      if (login.notes.length > 0) {
        Text(login.notes)
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 10 })
          .maxLines(2)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .width('100%')
      }
    }
    .alignItems(HorizontalAlign.Start)
    .padding({ left: 16, right: 10, top: 16, bottom: 16 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .margin({ bottom: 12 })
    .width('100%')
  }

  @Builder
  private SettingsPage() {
    Scroll() {
      Column() {
        if (this.showTrashPage) {
          this.TrashPage()
        } else {
          Text('设置')
            .fontSize(30)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
            .width('100%')
          Text('备份、恢复和回收站')
            .fontSize(14)
            .fontColor(APP_MUTED)
            .margin({ top: 6 })
            .width('100%')
          this.BackupCard()
          this.WebDavCard()
          this.TrashCard()
        }
      }
      .padding({ left: 22, right: 22, top: 24, bottom: 24 })
      .width('100%')
      .constraintSize({ minHeight: '100%' })
      .justifyContent(FlexAlign.Start)
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
    .align(Alignment.TopStart)
    .layoutWeight(1)
  }

  @Builder
  private BackupCard() {
    Column() {
      Text('备份')
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
      Text('导出和导入备份；导入会自动识别加密 JSON、明文 JSON、otpauth 文本和 2FAS JSON。')
        .fontSize(14)
        .fontColor(APP_MUTED)
        .margin({ top: 8 })
      Row() {
        Button('导出备份')
          .height(38)
          .backgroundColor(APP_BLUE)
          .fontColor(Color.White)
          .borderRadius(19)
          .onClick(() => this.openBackupDialog('export'))
        Button('导入备份')
          .height(38)
          .backgroundColor('#ECFDF5')
          .fontColor(APP_GREEN)
          .borderRadius(19)
          .margin({ left: 10 })
          .onClick(() => this.openBackupDialog('import'))
      }
      .margin({ top: 14 })
    }
    .alignItems(HorizontalAlign.Start)
    .padding(18)
    .margin({ top: 16 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
  }

  @Builder
  private WebDavCard() {
    Column() {
      Text('WebDAV 同步')
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
      Text(this.webDavConfig.enabled ? `已配置：${this.webDavConfig.username}` : '尚未配置 WebDAV')
        .fontSize(14)
        .fontColor(APP_MUTED)
        .margin({ top: 8 })
      Text(this.webDavConfig.enabled ? this.webDavEndpointSummary() : '自动同步使用加密快照；内网明文备份只在手动确认后执行。')
        .fontSize(13)
        .fontColor(APP_MUTED)
        .margin({ top: 6 })
      Text(`待同步 ${this.syncOutbox.filter((item: SyncOutboxItem): boolean => item.status === 'PENDING').length} 条`)
        .fontSize(13)
        .fontColor(APP_AMBER)
        .margin({ top: 8 })
      if (this.syncOutbox.filter((item: SyncOutboxItem): boolean => item.lastError.length > 0).length > 0) {
        Text(`最近错误：${this.syncOutbox.filter((item: SyncOutboxItem): boolean => item.lastError.length > 0)[0].lastError}`)
          .fontSize(12)
          .fontColor(APP_RED)
          .margin({ top: 6 })
      }
      Row() {
        Button('配置')
          .height(38)
          .backgroundColor(APP_BLUE)
          .fontColor(Color.White)
          .borderRadius(19)
          .onClick(() => this.openWebDavDialog())
        Button('同步到远端')
          .height(38)
          .backgroundColor('#EFF6FF')
          .fontColor(APP_BLUE)
          .borderRadius(19)
          .margin({ left: 10 })
          .enabled(!this.isWebDavSyncing)
          .onClick(() => this.triggerWebDavPush())
        Button('从远端恢复')
          .height(38)
          .backgroundColor('#F3F4F6')
          .fontColor(APP_TEXT)
          .borderRadius(19)
          .margin({ left: 10 })
          .enabled(!this.isWebDavSyncing)
          .onClick(() => this.triggerWebDavPull())
      }
      .margin({ top: 14 })
      Row({ space: 10 }) {
        Button('测试连接')
          .enabled(this.webDavConfig.enabled && !this.isWebDavSyncing)
          .onClick(() => this.testWebDavConnection())
        Button('同步详情')
          .onClick(() => {
            this.syncOutbox = expireSyncItems(this.syncOutbox, this.now(), this.webDavOutboxRetrySeconds());
            this.showSyncDetails = true;
          })
      }
      .margin({ top: 10 })
      Button('内网明文备份')
        .height(38)
        .backgroundColor('#ECFDF5')
        .fontColor(APP_GREEN)
        .borderRadius(19)
        .margin({ top: 10 })
        .enabled(!this.isWebDavSyncing)
        .onClick(() => this.showPlaintextWebDavBackupConfirm = true)
      Button('WebDAV 备份恢复')
        .height(38)
        .backgroundColor('#FEF2F2')
        .fontColor(APP_RED)
        .borderRadius(19)
        .margin({ top: 10 })
        .enabled(!this.isWebDavSyncing)
        .onClick(() => this.triggerWebDavPlaintextRestorePicker())
      if (this.webDavDiagnosticLines.length > 0) {
        Column() {
          Row() {
            Text('诊断日志')
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor(APP_TEXT)
              .layoutWeight(1)
            Button('清空')
              .height(30)
              .backgroundColor('#F3F4F6')
              .fontColor(APP_MUTED)
              .borderRadius(15)
              .onClick(() => this.webDavDiagnosticLines = [])
          }
          .width('100%')
          Scroll() {
            Column() {
              ForEach(this.webDavDiagnosticLines, (line: WebDavDiagnosticLine) => {
                Text(line.text)
                  .fontSize(12)
                  .fontColor(APP_MUTED)
                  .width('100%')
                  .margin({ top: 6 })
              }, (line: WebDavDiagnosticLine) => line.id)
            }
            .width('100%')
          }
          .height(180)
          .margin({ top: 8 })
          .width('100%')
        }
        .padding(12)
        .margin({ top: 14 })
        .backgroundColor('#F9FAFB')
        .borderRadius(8)
        .border({ width: 1, color: APP_BORDER })
        .width('100%')
      }
    }
    .alignItems(HorizontalAlign.Start)
    .padding(18)
    .margin({ top: 16 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
  }

  @Builder
  private SyncDetailsDialog() {
    this.ModalScrim()
    Column({ space: 12 }) {
      Text('同步详情').fontSize(20).fontWeight(FontWeight.Bold)
      Scroll() {
        Column({ space: 12 }) {
          if (this.syncOutbox.length === 0) {
            Text('暂无待同步或已放弃记录。')
          }
          ForEach(this.syncOutbox, (item: SyncOutboxItem) => {
            Column({ space: 4 }) {
              Text(item.operationLabel).fontWeight(FontWeight.Bold)
              Text(`${item.status === 'EXPIRED' ? '已放弃' : '待同步'} · 尝试 ${item.attempts} 次`)
              Text(`${item.entityType} · ${item.entityId}`).fontSize(12)
              Text(new Date(item.updatedAtEpochSeconds * 1000).toLocaleString()).fontSize(12)
              if (item.lastError.length > 0) {
                Text(item.lastError).fontColor(APP_RED).fontSize(12)
              }
            }.width('100%').alignItems(HorizontalAlign.Start)
          }, (item: SyncOutboxItem) => item.id)
        }.width('100%')
      }.height(300).width('100%')
      Row({ space: 8 }) {
        Button('复制详情').enabled(this.syncOutbox.length > 0).onClick(() => {
          const details = this.syncOutbox.map((item: SyncOutboxItem): string =>
            `${item.operationLabel}\n${item.status} · 尝试 ${item.attempts} 次\n${item.entityType} · ${item.entityId}\n${new Date(item.updatedAtEpochSeconds * 1000).toLocaleString()}\n${item.lastError}`).join('\n\n');
          this.copySensitiveText(details, '同步详情');
        })
        Button('清除已放弃')
          .enabled(this.syncOutbox.some((item: SyncOutboxItem): boolean => item.status === 'EXPIRED'))
          .onClick(() => {
            this.syncOutbox = this.syncOutbox.filter((item: SyncOutboxItem): boolean => item.status !== 'EXPIRED');
            this.saveAll();
          })
      }
      Row({ space: 8 }) {
        Button('立即重试')
          .enabled(this.webDavConfig.enabled && !this.isWebDavSyncing &&
            this.syncOutbox.some((item: SyncOutboxItem): boolean => item.status === 'PENDING'))
          .onClick(() => this.triggerWebDavPush())
        Button('关闭').onClick(() => this.showSyncDetails = false)
      }
    }
    .padding(20).width('92%').backgroundColor(CARD_BACKGROUND).borderRadius(12)
    .align(Alignment.Center).zIndex(40)
  }

  @Builder
  private TrashCard() {
    Column() {
      Text('回收站')
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
      Text(this.deletedAccounts().length + this.deletedGroups().length + this.deletedLogins().length === 0 ? '回收站为空' : `${this.deletedAccounts().length + this.deletedGroups().length + this.deletedLogins().length} 项已删除内容`)
        .fontSize(14)
        .fontColor(APP_MUTED)
        .margin({ top: 8 })
      Text('已删除内容默认保留 30 天；点击进入后可以恢复或彻底删除。')
        .fontSize(13)
        .fontColor(APP_MUTED)
        .margin({ top: 6 })
      Button('进入回收站')
        .height(38)
        .backgroundColor('#F3F4F6')
        .fontColor(APP_TEXT)
        .borderRadius(19)
        .margin({ top: 14 })
        .onClick(() => this.showTrashPage = true)
    }
    .alignItems(HorizontalAlign.Start)
    .padding(18)
    .margin({ top: 16 })
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
  }

  @Builder
  private TrashPage() {
    Column() {
      Row() {
        Button('‹')
          .width(44)
          .height(44)
          .fontSize(28)
          .fontColor(APP_TEXT)
          .backgroundColor(Color.Transparent)
          .borderRadius(22)
          .onClick(() => this.showTrashPage = false)
        Column() {
          Text('回收站')
            .fontSize(30)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
          Text('已删除内容默认保留 30 天。')
            .fontSize(14)
            .fontColor(APP_MUTED)
            .margin({ top: 4 })
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)
      }
      .width('100%')
      .margin({ bottom: 16 })

      ForEach(this.deletedAccounts(), (account: OtpDisplayAccount) => {
        this.TrashOtpRow(account)
      }, (account: OtpDisplayAccount) => account.id)
      ForEach(this.deletedGroups(), (group: VaultGroup) => {
        this.TrashGroupRow(group)
      }, (group: VaultGroup) => group.id)
      ForEach(this.deletedLogins(), (login: VaultLogin) => {
        this.TrashLoginRow(login)
      }, (login: VaultLogin) => login.id)
      if (this.deletedAccounts().length === 0 && this.deletedGroups().length === 0 && this.deletedLogins().length === 0) {
        this.EmptyState('回收站为空', '删除账号后可在这里恢复或彻底删除。')
      }
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
  }

  @Builder
  private TrashOtpRow(account: OtpDisplayAccount) {
    Row() {
      Text(`${account.issuer} / ${account.accountName}`)
        .fontSize(14)
        .fontColor(APP_TEXT)
        .layoutWeight(1)
      Button('恢复')
        .height(32)
        .backgroundColor('#ECFDF5')
        .fontColor(APP_GREEN)
        .borderRadius(16)
        .onClick(() => this.restoreAccount(account))
      Button('彻底删除')
        .height(32)
        .backgroundColor('#FEF2F2')
        .fontColor(APP_RED)
        .borderRadius(16)
        .margin({ left: 8 })
        .onClick(() => this.pendingPermanentDeleteAccountId = account.id)
    }
    .margin({ top: 8 })
    .width('100%')
  }

  @Builder
  private TrashGroupRow(group: VaultGroup) {
    Row() {
      Column() {
        Text(`密码库分组：${group.name}`)
          .fontSize(14)
          .fontColor(APP_TEXT)
        Text(`${this.visibleUrls(group.id).length} 个网站 · ${this.totalLoginCount(group.id)} 个账号`)
          .fontSize(12)
          .fontColor(APP_MUTED)
          .margin({ top: 3 })
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
      Button('恢复')
        .height(32)
        .backgroundColor('#ECFDF5')
        .fontColor(APP_GREEN)
        .borderRadius(16)
        .onClick(() => this.restoreGroup(group))
      Button('彻底删除')
        .height(32)
        .backgroundColor('#FEF2F2')
        .fontColor(APP_RED)
        .borderRadius(16)
        .margin({ left: 8 })
        .onClick(() => this.pendingPermanentDeleteGroupId = group.id)
    }
    .margin({ top: 8 })
    .width('100%')
  }

  @Builder
  private TrashLoginRow(login: VaultLogin) {
    Row() {
      Text(`${login.title} / ${login.username}`)
        .fontSize(14)
        .fontColor(APP_TEXT)
        .layoutWeight(1)
      Button('恢复')
        .height(32)
        .backgroundColor('#ECFDF5')
        .fontColor(APP_GREEN)
        .borderRadius(16)
        .onClick(() => this.requestRestoreLogin(login))
      Button('彻底删除')
        .height(32)
        .backgroundColor('#FEF2F2')
        .fontColor(APP_RED)
        .borderRadius(16)
        .margin({ left: 8 })
        .onClick(() => this.pendingPermanentDeleteLoginId = login.id)
    }
    .margin({ top: 8 })
    .width('100%')
  }

  @Builder
  private EmptyState(title: string, message: string) {
    Column() {
      Text(title)
        .fontSize(20)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
      Text(message)
        .fontSize(14)
        .fontColor(APP_MUTED)
        .margin({ top: 8 })
        .textAlign(TextAlign.Start)
    }
    .alignItems(HorizontalAlign.Start)
    .padding(28)
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
    .margin({ top: 16 })
  }

  @Builder
  private AccountFormOverlay() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(this.editingAccountId.length > 0 ? '编辑账号' : '添加验证码')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        TextInput({ text: this.formUri, placeholder: '可直接粘贴 otpauth:// 链接' })
          .type(InputType.Password)
          .height(44)
          .margin({ top: 14 })
          .onChange((value: string) => this.formUri = value)
        TextInput({ text: this.formIssuer, placeholder: '发行方，例如 OpenAI' })
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.formIssuer = value)
        TextInput({ text: this.formAccountName, placeholder: '账号，例如 name@example.com' })
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.formAccountName = value)
        Row() {
          TextInput({ text: this.formSecret, placeholder: this.editingAccountId.length > 0 ? '新密钥（Base32，留空则不修改）' : '密钥（Base32）' })
            .height(44)
            .layoutWeight(1)
            .type(this.formSecretVisible ? InputType.Normal : InputType.Password)
            .onChange((value: string) => this.formSecret = value)
          Button(this.formSecretVisible ? '隐藏' : '显示')
            .height(36)
            .margin({ left: 8 })
            .backgroundColor('#EFF6FF')
            .fontColor(APP_BLUE)
            .borderRadius(18)
            .onClick(() => this.formSecretVisible = !this.formSecretVisible)
        }
        .margin({ top: 10 })
        Row() {
          this.TypeChip(OtpType.TOTP, 'TOTP')
          this.TypeChip(OtpType.HOTP, 'HOTP')
          this.TypeChip(OtpType.STEAM, 'Steam')
        }
        .margin({ top: 12 })
        .width('100%')
        Row() {
          this.AlgorithmChip(OtpAlgorithm.SHA1)
          this.AlgorithmChip(OtpAlgorithm.SHA256)
          this.AlgorithmChip(OtpAlgorithm.SHA512)
        }
        .margin({ top: 10 })
        .width('100%')
        Row() {
          TextInput({ text: this.formDigits, placeholder: '位数' })
            .height(44)
            .layoutWeight(1)
            .enabled(this.formType !== OtpType.STEAM)
            .onChange((value: string) => this.formDigits = value)
          TextInput({ text: this.formPeriod, placeholder: '周期秒' })
            .height(44)
            .layoutWeight(1)
            .margin({ left: 10 })
            .enabled(this.formType !== OtpType.HOTP)
            .onChange((value: string) => this.formPeriod = value)
          TextInput({ text: this.formCounter, placeholder: '计数器' })
            .height(44)
            .layoutWeight(1)
            .margin({ left: 10 })
            .enabled(this.formType === OtpType.HOTP)
            .onChange((value: string) => this.formCounter = value)
        }
        .margin({ top: 10 })
        Row() {
          Button('取消')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => {
              this.showAccountForm = false;
              this.resetForm();
            })
          Button('保存')
            .height(42)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => {
              this.submitForm();
            })
        }
        .margin({ top: 18 })
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .margin({ left: 22, right: 22 })
      .width('88%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private TypeChip(type: OtpType, title: string) {
    Button(title)
      .height(36)
      .layoutWeight(1)
      .backgroundColor(this.formType === type ? APP_BLUE : '#F3F4F6')
      .fontColor(this.formType === type ? Color.White : APP_TEXT)
      .borderRadius(18)
      .margin({ right: 8 })
      .onClick(() => {
        this.formType = type;
        if (type === OtpType.STEAM) {
          this.formDigits = '5';
          this.formAlgorithm = OtpAlgorithm.SHA1;
        }
      })
  }

  @Builder
  private AlgorithmChip(algorithm: OtpAlgorithm) {
    Button(algorithm)
      .height(34)
      .layoutWeight(1)
      .backgroundColor(this.formAlgorithm === algorithm ? APP_BLUE : '#F3F4F6')
      .fontColor(this.formAlgorithm === algorithm ? Color.White : APP_TEXT)
      .borderRadius(17)
      .margin({ right: 8 })
      .enabled(this.formType !== OtpType.STEAM)
      .onClick(() => {
        this.formAlgorithm = algorithm;
      })
  }

  @Builder
  private GroupFormOverlay() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(this.editingGroupId.length > 0 ? '编辑分组' : '新建分组')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        TextInput({ text: this.groupNameInput, placeholder: '分组名称' })
          .height(44)
          .margin({ top: 16 })
          .onChange((value: string) => this.groupNameInput = value)
        TextInput({ text: this.groupUrlInput, placeholder: '网站地址（可选）' })
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.groupUrlInput = value)
        Row() {
          Button('取消')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => this.showGroupForm = false)
          Button('保存')
            .height(42)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => {
              this.submitGroup();
            })
        }
        .margin({ top: 18 })
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('84%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private UrlFormOverlay() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(this.editingUrl === undefined ? '添加网站' : '编辑网站')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        TextInput({ text: this.urlLabelInput, placeholder: '名称' })
          .height(44)
          .margin({ top: 16 })
          .onChange((value: string) => this.urlLabelInput = value)
        TextInput({ text: this.urlValueInput, placeholder: 'URL，例如 https://example.com' })
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.urlValueInput = value)
        Row() {
          Button('取消')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .enabled(!this.savingUrl)
            .onClick(() => {
              this.showUrlForm = false;
              this.editingUrl = undefined;
            })
          Button(this.editingUrl === undefined ? '添加' : '保存')
            .enabled(!this.savingUrl)
            .height(42)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => {
              this.submitGroupUrl();
            })
        }
        .margin({ top: 18 })
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('84%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private LoginFormOverlay() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(this.editingLoginId.length > 0 ? '编辑账号' : '添加账号')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        TextInput({ text: this.loginTitle, placeholder: '标题，例如 OpenAI' })
          .height(44)
          .margin({ top: 14 })
          .onChange((value: string) => this.loginTitle = value)
        TextInput({ text: this.loginUsername, placeholder: '用户名' })
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.loginUsername = value)
        TextInput({ text: this.loginPassword, placeholder: '密码' })
          .type(InputType.Password)
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.loginPassword = value)
        TextArea({ text: this.loginNotes, placeholder: '备注' })
          .height(88)
          .margin({ top: 10 })
          .onChange((value: string) => this.loginNotes = value)
        Column() {
          Text('关联已有 2FA（单选）')
            .fontSize(14)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
            .width('100%')
          if (this.availableOtpAccountsForLogin(this.editingLoginId).length === 0) {
            Text('没有可关联的验证码。未关联或当前账号已关联的验证码会显示在这里。')
              .fontSize(13)
              .fontColor(APP_MUTED)
              .margin({ top: 8 })
              .width('100%')
          } else {
            Scroll() {
              Column() {
                ForEach(this.availableOtpAccountsForLogin(this.editingLoginId), (account: OtpDisplayAccount) => {
                  Button(`${account.issuer} / ${account.accountName}`)
                    .height(38)
                    .width('100%')
                    .backgroundColor(this.loginOtpId === account.id ? '#ECFDF5' : '#F3F4F6')
                    .fontColor(this.loginOtpId === account.id ? APP_GREEN : APP_TEXT)
                    .borderRadius(19)
                    .margin({ top: 8 })
                    .onClick(() => {
                      this.loginOtpId = this.loginOtpId === account.id ? '' : account.id;
                    })
                }, (account: OtpDisplayAccount) => account.id)
              }
              .width('100%')
              .padding({ right: 8 })
            }
            .height(Math.min(this.availableOtpAccountsForLogin(this.editingLoginId).length * 46, 200))
            .width('100%')
            .scrollBar(BarState.Auto)
          }
        }
        .alignItems(HorizontalAlign.Start)
        .margin({ top: 12 })
        .width('100%')
        Row() {
          Button('取消')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => this.showLoginForm = false)
          Button('保存')
            .height(42)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => {
              this.submitLogin();
            })
        }
        .margin({ top: 18 })
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('88%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private DuplicateOverlay() {
    this.ConfirmOverlay('此密钥已存在，是否覆盖', '覆盖会更新已有账号的信息。', '覆盖', () => {
      this.submitForm(true);
    }, () => this.pendingDuplicateId = '')
  }

  @Builder
  private DuplicateLoginOverlay() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text('账号已存在')
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text('当前分组已有相同标题和用户名的账号。可以保留两条记录，或覆盖已有记录。')
          .fontSize(14)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
        Row({ space: 8 }) {
          Button('取消')
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => this.pendingDuplicateLoginId = '')
          Button('新增')
            .layoutWeight(1)
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => {
              this.submitLogin(false, true);
            })
          Button('覆盖')
            .layoutWeight(1)
            .backgroundColor(APP_RED)
            .fontColor(Color.White)
            .onClick(() => {
              this.submitLogin(true);
            })
        }
        .margin({ top: 18 })
        .width('100%')
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('90%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private DuplicateImportOverlay() {
    this.ConfirmOverlay(
      '此密钥已存在，是否覆盖',
      `导入内容中有 ${this.pendingDuplicateImportCount} 个密钥已存在。覆盖会更新已有验证码账号的信息。`,
      '覆盖导入',
      () => this.confirmDuplicateImport(),
      () => this.cancelDuplicateImport(),
    )
  }

  @Builder
  private DeleteAccountOverlay() {
    ForEach(this.accounts.filter((account: OtpDisplayAccount): boolean => account.id === this.pendingDeleteAccountId), (account: OtpDisplayAccount) => {
      this.ConfirmOverlay(
        '删除账号',
        `确认将“${account.issuer} / ${account.accountName}”移入回收站？30 天内可以恢复。`,
        '删除',
        () => {
          this.moveToTrash(account);
          this.pendingDeleteAccountId = '';
        },
        () => this.pendingDeleteAccountId = '',
      )
    }, (account: OtpDisplayAccount) => account.id)
  }

  @Builder
  private DeleteGroupOverlay() {
    ForEach(this.vaultGroups.filter((group: VaultGroup): boolean => group.id === this.pendingDeleteGroupId), (group: VaultGroup) => {
      this.ConfirmOverlay(
        '删除分组',
        this.totalLoginCount(group.id) > 0 ?
          `“${group.name}”包含 ${this.totalLoginCount(group.id)} 个账号密码（含回收站）。继续后会将该分组和组内账号移入回收站，并同步到 WebDAV。30 天内可以恢复。` :
          `确认将分组“${group.name}”移入回收站？将同步到 WebDAV。`,
        '删除',
        () => {
          if (this.totalLoginCount(group.id) === 0) {
            this.confirmDeleteGroup();
            return;
          }
          this.requestSystemAuth(
            '删除账号分组',
            '删除分组身份验证失败。',
            () => this.confirmDeleteGroup(),
          );
        },
        () => this.pendingDeleteGroupId = '',
      )
    }, (group: VaultGroup) => group.id)
  }

  @Builder
  private PermanentDeleteOverlays() {
    ForEach(this.accounts.filter((account: OtpDisplayAccount): boolean => account.id === this.pendingPermanentDeleteAccountId), (account: OtpDisplayAccount) => {
      this.ConfirmOverlay(
        '彻底删除验证码账号',
        `确认彻底删除“${account.issuer} / ${account.accountName}”？此操作不能撤销。`,
        '彻底删除',
        () => {
          this.pendingPermanentDeleteAccountId = '';
          this.permanentlyDelete(account);
        },
        () => this.pendingPermanentDeleteAccountId = '',
      )
    }, (account: OtpDisplayAccount) => account.id)
    ForEach(this.vaultGroups.filter((group: VaultGroup): boolean => group.id === this.pendingPermanentDeleteGroupId), (group: VaultGroup) => {
      this.ConfirmOverlay(
        '彻底删除密码分组',
        `确认彻底删除“${group.name}”？将同时删除 ${this.visibleUrls(group.id).length} 个网站地址和 ${this.totalLoginCount(group.id)} 个账号密码，此操作不能撤销。`,
        '彻底删除',
        () => {
          const deleteGroup = (): void => {
            this.pendingPermanentDeleteGroupId = '';
            this.permanentlyDeleteGroup(group);
          };
          if (this.totalLoginCount(group.id) > 0) {
            this.requestSystemAuth('彻底删除账号分组', '彻底删除分组身份验证失败。', deleteGroup);
          } else {
            deleteGroup();
          }
        },
        () => this.pendingPermanentDeleteGroupId = '',
      )
    }, (group: VaultGroup) => group.id)
    ForEach(this.vaultLogins.filter((login: VaultLogin): boolean => login.id === this.pendingPermanentDeleteLoginId), (login: VaultLogin) => {
      this.ConfirmOverlay(
        '彻底删除密码账号',
        `确认彻底删除“${login.title}”？此操作不能撤销。`,
        '彻底删除',
        () => {
          this.pendingPermanentDeleteLoginId = '';
          this.permanentlyDeleteLogin(login);
        },
        () => this.pendingPermanentDeleteLoginId = '',
      )
    }, (login: VaultLogin) => login.id)
  }

  @Builder
  private DeleteLoginOverlay() {
    ForEach(this.vaultLogins.filter((login: VaultLogin): boolean => login.id === this.pendingDeleteLoginId), (login: VaultLogin) => {
      this.ConfirmOverlay(
        '删除账号',
        `确认将“${login.title}”移入回收站？密码不会在这里明文展示，30 天内可以恢复。`,
        '删除',
        () => this.confirmDeleteLogin(login),
        () => this.pendingDeleteLoginId = '',
      )
    }, (login: VaultLogin) => login.id)
  }

  @Builder
  private RestoreLoginWithGroupOverlay() {
    ForEach(this.vaultLogins.filter((login: VaultLogin): boolean => login.id === this.pendingRestoreLoginId), (login: VaultLogin) => {
      Stack() {
        this.ModalScrim()
        Column() {
          Text('恢复账号')
            .fontSize(20)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
          Text(`该账号所属分组“${this.groupForLogin(login)?.name ?? '未知分组'}”已删除。是否同步恢复分组？`)
            .fontSize(14)
            .fontColor(APP_MUTED)
            .margin({ top: 8 })
          Row() {
            Button('取消')
              .height(40)
              .layoutWeight(1)
              .backgroundColor('#F3F4F6')
              .fontColor(APP_TEXT)
              .onClick(() => this.pendingRestoreLoginId = '')
            Button('恢复账号和分组')
              .height(40)
              .layoutWeight(1)
              .margin({ left: 12 })
              .backgroundColor(APP_GREEN)
              .fontColor(Color.White)
              .onClick(() => this.restoreLogin(login, true))
          }
          .margin({ top: 18 })
        }
        .padding(20)
        .backgroundColor(CARD_BACKGROUND)
        .borderRadius(12)
        .margin({ left: 24, right: 24 })
        .width('86%')
      }
      .width('100%')
      .height('100%')
    }, (login: VaultLogin) => login.id)
  }

  @Builder
  private LinkOtpToLoginOverlay() {
    ForEach(this.accounts.filter((account: OtpDisplayAccount): boolean => account.id === this.linkingAccountId), (account: OtpDisplayAccount) => {
      Stack() {
        this.ModalScrim()
        Column() {
          Text('关联到账号')
            .fontSize(20)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
          Text(`${account.issuer} / ${account.accountName}`)
            .fontSize(14)
            .fontColor(APP_MUTED)
            .margin({ top: 8 })
            .width('100%')
          if (this.linkableLoginsForAccount(account.id).length === 0) {
            Text('没有可关联的账号。请先在账号页创建账号，或取消其他账号的验证码关联。')
              .fontSize(14)
              .fontColor(APP_MUTED)
              .margin({ top: 16 })
              .width('100%')
          } else {
            ForEach(this.linkableLoginsForAccount(account.id), (login: VaultLogin) => {
              Row() {
                Column() {
                  Text(login.title)
                    .fontSize(16)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(APP_TEXT)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                  Text(`${this.groupForLogin(login)?.name ?? '账号'} · ${login.username}`)
                    .fontSize(12)
                    .fontColor(APP_MUTED)
                    .margin({ top: 3 })
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                }
                .alignItems(HorizontalAlign.Start)
                .layoutWeight(1)
              }
                .padding(12)
                .width('100%')
                .backgroundColor('#F3F4F6')
                .borderRadius(8)
                .border({ width: 1, color: APP_BORDER })
                .margin({ top: 10 })
                .onClick(() => this.linkOtpToLogin(account, login))
            }, (login: VaultLogin) => login.id)
          }
          Button('关闭')
            .height(40)
            .width('100%')
            .backgroundColor(Color.Transparent)
            .fontColor(APP_MUTED)
            .margin({ top: 14 })
            .onClick(() => this.linkingAccountId = '')
        }
        .alignItems(HorizontalAlign.Start)
        .padding(20)
        .backgroundColor(CARD_BACKGROUND)
        .borderRadius(12)
        .margin({ left: 24, right: 24 })
        .width('86%')
      }
      .width('100%')
      .height('100%')
    }, (account: OtpDisplayAccount) => account.id)
  }

  @Builder
  private ViewLoginOverlay() {
    ForEach(this.vaultLogins.filter((login: VaultLogin): boolean => login.id === this.viewingLoginId && this.isActiveLogin(login)), (login: VaultLogin) => {
      Stack() {
        this.ModalScrim()
        Column() {
          Text('查看账号')
            .fontSize(20)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
            .width('100%')

          Column() {
            Text('账号名称')
              .fontSize(12)
              .fontColor(APP_MUTED)
            Text(login.title)
              .fontSize(16)
              .fontColor(APP_TEXT)
              .margin({ top: 4 })
          }
          .alignItems(HorizontalAlign.Start)
          .padding(12)
          .margin({ top: 14 })
          .backgroundColor('#F9FAFB')
          .borderRadius(8)
          .border({ width: 1, color: APP_BORDER })
          .width('100%')

          Column() {
            Text('用户名')
              .fontSize(12)
              .fontColor(APP_MUTED)
            Text(login.username.length === 0 ? '未填写用户名' : login.username)
              .fontSize(16)
              .fontColor(APP_TEXT)
              .margin({ top: 4 })
          }
          .alignItems(HorizontalAlign.Start)
          .padding(12)
          .margin({ top: 10 })
          .backgroundColor('#F9FAFB')
          .borderRadius(8)
          .border({ width: 1, color: APP_BORDER })
          .width('100%')

          Column() {
            Text('所属分组')
              .fontSize(12)
              .fontColor(APP_MUTED)
            Text(this.groupForLogin(login)?.name ?? '未知分组')
              .fontSize(16)
              .fontColor(APP_TEXT)
              .margin({ top: 4 })
            if (this.primaryUrlForGroup(login.groupId) !== undefined) {
              Text(this.primaryUrlForGroup(login.groupId)?.url ?? '')
                .fontSize(13)
                .fontColor(APP_MUTED)
                .margin({ top: 4 })
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
          }
          .alignItems(HorizontalAlign.Start)
          .padding(12)
          .margin({ top: 10 })
          .backgroundColor('#F9FAFB')
          .borderRadius(8)
          .border({ width: 1, color: APP_BORDER })
          .width('100%')

          Row() {
            Column() {
              Text('密码')
                .fontSize(12)
                .fontColor(APP_MUTED)
              Text(this.viewingLoginPasswordVisible ? login.password : '********')
                .fontSize(16)
                .fontColor(APP_TEXT)
                .margin({ top: 4 })
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .alignItems(HorizontalAlign.Start)
            .layoutWeight(1)
            Button(this.viewingLoginPasswordVisible ? '隐藏' : '显示')
              .height(34)
              .backgroundColor('#EFF6FF')
              .fontColor(APP_BLUE)
              .borderRadius(17)
              .onClick(() => this.viewingLoginPasswordVisible = !this.viewingLoginPasswordVisible)
          }
          .padding(12)
          .margin({ top: 10 })
          .backgroundColor('#F9FAFB')
          .borderRadius(8)
          .border({ width: 1, color: APP_BORDER })
          .width('100%')

          Row() {
            Button('复制密码')
              .height(36)
              .layoutWeight(1)
              .backgroundColor('#EFF6FF')
              .fontColor(APP_BLUE)
              .borderRadius(18)
              .onClick(() => this.copySensitiveText(login.password, '密码'))
          }
          .margin({ top: 10 })
          .width('100%')

          if (login.linkedOtpAccountId.length > 0 && this.linkedOtpAccount(login) === undefined) {
            Text('关联 2FA')
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor(APP_TEXT)
              .margin({ top: 14 })
              .width('100%')
            Text('关联的验证码不存在，可能已删除或尚未从远端恢复。')
              .fontSize(13)
              .fontColor(APP_AMBER)
              .margin({ top: 8 })
              .width('100%')
          } else if (login.linkedOtpAccountId.length > 0) {
            Text('关联 2FA')
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor(APP_TEXT)
              .margin({ top: 14 })
              .width('100%')
            ForEach(this.accounts.filter((account: OtpDisplayAccount): boolean => account.id === login.linkedOtpAccountId), (account: OtpDisplayAccount) => {
              Row() {
                Column() {
                  Text(`${account.issuer} / ${account.accountName}`)
                    .fontSize(13)
                    .fontColor(APP_MUTED)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                  Text(this.displayOtp(account))
                    .fontSize(24)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(APP_BLUE)
                    .letterSpacing(1)
                    .margin({ top: 4 })
                }
                .alignItems(HorizontalAlign.Start)
                .layoutWeight(1)
                if (account.type === OtpType.HOTP) {
                  Text('HOTP')
                    .fontSize(12)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(APP_AMBER)
                } else {
                  Stack() {
                    Progress({
                      value: secondsRemaining(account, this.currentEpochSeconds),
                      total: account.periodSeconds,
                      type: ProgressType.Ring,
                    })
                      .width(42)
                      .height(42)
                      .color(secondsRemaining(account, this.currentEpochSeconds) <= 7 ? APP_AMBER : secondsRemaining(account, this.currentEpochSeconds) <= 12 ? APP_GREEN : APP_BLUE)
                      .backgroundColor('#E5E7EB')
                    Text(`${secondsRemaining(account, this.currentEpochSeconds)}`)
                      .fontSize(11)
                      .fontColor(APP_TEXT)
                      .fontWeight(FontWeight.Bold)
                  }
                }
              }
              .alignItems(VerticalAlign.Center)
              .padding(12)
              .margin({ top: 8 })
              .backgroundColor('#F9FAFB')
              .borderRadius(8)
              .border({ width: 1, color: APP_BORDER })
              .width('100%')
            }, (account: OtpDisplayAccount) => account.id)
          }

          if (login.notes.length > 0) {
            Column() {
              Text('备注')
                .fontSize(12)
                .fontColor(APP_MUTED)
              Text(login.notes)
                .fontSize(15)
                .fontColor(APP_TEXT)
                .margin({ top: 4 })
            }
            .alignItems(HorizontalAlign.Start)
            .padding(12)
            .margin({ top: 10 })
            .backgroundColor('#F9FAFB')
            .borderRadius(8)
            .border({ width: 1, color: APP_BORDER })
            .width('100%')
          }

          Row() {
            Button('编辑')
              .height(40)
              .layoutWeight(1)
              .backgroundColor('#EFF6FF')
              .fontColor(APP_BLUE)
              .borderRadius(20)
              .onClick(() => {
                this.viewingLoginId = '';
                this.viewingLoginPasswordVisible = false;
                this.openLoginForm(login);
              })
            Button('删除')
              .height(40)
              .layoutWeight(1)
              .margin({ left: 12 })
              .backgroundColor('#FEF2F2')
              .fontColor(APP_RED)
              .borderRadius(20)
              .onClick(() => {
                this.viewingLoginId = '';
                this.viewingLoginPasswordVisible = false;
                this.requestDeleteLogin(login);
              })
          }
          .margin({ top: 16 })
          .width('100%')

          Button('完成')
            .height(42)
            .width('100%')
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .borderRadius(21)
            .margin({ top: 18 })
            .onClick(() => {
              this.viewingLoginId = '';
              this.viewingLoginPasswordVisible = false;
            })
        }
        .alignItems(HorizontalAlign.Start)
        .padding(20)
        .backgroundColor(CARD_BACKGROUND)
        .borderRadius(12)
        .margin({ left: 24, right: 24 })
        .width('88%')
      }
      .width('100%')
      .height('100%')
    }, (login: VaultLogin) => login.id)
  }

  @Builder
  private QrOverlay(account: OtpDisplayAccount) {
    Stack() {
      this.ModalScrim()
      Column() {
        Text('账号二维码')
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        Text(account.issuer)
          .fontSize(16)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .margin({ top: 14 })
        Text(account.accountName)
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 4, bottom: 14 })
        QRCode(formatOtpAuthUri(account))
          .width(260)
          .height(260)
          .backgroundColor(Color.White)
          .padding(14)
          .border({ width: 1, color: APP_BORDER })
          .borderRadius(8)
        Text('二维码包含完整 secret，其他验证器扫描后可导入该账号。只分享给可信设备或可信的人。')
          .fontSize(12)
          .fontColor(APP_AMBER)
          .margin({ top: 16 })
        Button('关闭')
          .height(42)
          .margin({ top: 16 })
          .backgroundColor(APP_BLUE)
          .fontColor(Color.White)
          .width('100%')
          .onClick(() => this.showQrAccountId = '')
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('82%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private BackupDialog() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(this.backupMode === 'export' ? '导出备份' : '导入备份')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        if (this.backupMode === 'export' || this.backupText.length > 0) {
          TextInput({ text: this.backupPassword, placeholder: this.backupMode === 'import' ?
            '输入备份密码' : (this.backupRequiresPassword ? '请重新输入备份密码' : '备份密码，留空将导出明文') })
            .type(InputType.Password)
            .enabled(!this.isBackupBusy)
            .height(44)
            .margin({ top: 14 })
            .onChange((value: string) => this.backupPassword = value)
        }
        if (this.backupMode === 'export' && this.backupPassword.length === 0 && !this.backupRequiresPassword) {
          Text('明文文件包含验证码密钥和登录密码，任何人拿到文件都能查看。')
            .fontColor(APP_RED).fontSize(14).width('100%').margin({ top: 10 })
        } else if (this.backupMode === 'import' && this.backupText.length > 0) {
          Text('已选择加密备份。输入密码后可预览内容。')
            .fontColor(APP_MUTED).fontSize(14).width('100%').margin({ top: 10 })
          Button('重选文件').backgroundColor(Color.Transparent).fontColor(APP_BLUE)
            .enabled(!this.isBackupBusy).onClick(() => this.openBackupDialog('import'))
        } else if (this.backupFileUri.length > 0) {
          Text('文件已选好，请再次确认。')
            .fontColor(APP_MUTED).fontSize(14).width('100%').margin({ top: 10 })
        }
        Row() {
          Button('取消')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => this.dismissBackupDialog())
          if (this.backupMode === 'export') {
            Button(this.backupPassword.length === 0 && !this.backupRequiresPassword ? '确认明文导出' : '加密导出')
              .height(42)
              .layoutWeight(1)
              .margin({ left: 12 })
              .backgroundColor(APP_BLUE)
              .fontColor(Color.White)
              .enabled(!this.isBackupBusy)
              .onClick(() => this.processBackupFile())
          } else {
            Button(this.backupText.length > 0 ? '解密并预览' : (this.backupFileUri.length > 0 ? '读取文件' : '选择文件'))
              .height(42)
              .layoutWeight(1)
              .margin({ left: 12 })
              .backgroundColor('#EFF6FF')
              .fontColor(APP_BLUE)
              .enabled(!this.isBackupBusy)
              .onClick(() => {
                if (this.backupText.length > 0) this.importBackupText();
                else this.processBackupFile();
              })
          }
        }
        .margin({ top: 18 })
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('90%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private WebDavDialog() {
    Stack() {
      this.ModalScrim()
      Scroll() {
        Column() {
          Text('WebDAV 同步')
            .fontSize(22)
            .fontWeight(FontWeight.Bold)
            .fontColor(APP_TEXT)
            .width('100%')
          Text('外网和内网地址至少填写一个；地址末尾不是 2fa 时会自动使用 2fa/ 目录。')
            .fontSize(12)
            .fontColor(APP_MUTED)
            .margin({ top: 8 })
            .width('100%')
          TextInput({ text: this.webDavExternalUrl, placeholder: 'WebDAV 外网地址' })
            .height(44)
            .margin({ top: 14 })
            .onChange((value: string) => this.webDavExternalUrl = value)
          TextInput({ text: this.webDavInternalUrl, placeholder: 'WebDAV 内网地址' })
            .height(44)
            .margin({ top: 10 })
            .onChange((value: string) => this.webDavInternalUrl = value)
          TextInput({ text: this.webDavUsername, placeholder: '用户名' })
            .height(44)
            .margin({ top: 10 })
            .onChange((value: string) => this.webDavUsername = value)
          TextInput({ text: this.webDavPassword, placeholder: 'WebDAV 密码（留空保持不变）' })
            .type(this.webDavSecretsVisible ? InputType.Normal : InputType.Password)
            .height(44)
            .margin({ top: 10 })
            .onChange((value: string) => this.webDavPassword = value)
          TextInput({ text: this.webDavSyncPassword, placeholder: '同步加密密码（留空保持不变）' })
            .type(this.webDavSecretsVisible ? InputType.Normal : InputType.Password)
            .height(44)
            .margin({ top: 10 })
            .onChange((value: string) => this.webDavSyncPassword = value)
          if (this.webDavConfig.password.length > 0 && this.webDavConfig.syncPassword.length > 0) {
            Button(this.webDavSecretsVisible ? '已显示已保存密码' : '验证后查看已保存密码')
              .height(38)
              .margin({ top: 10 })
              .backgroundColor('#EFF6FF')
              .fontColor(APP_BLUE)
              .borderRadius(19)
              .onClick(() => {
                if (this.webDavSecretsVisible) return;
                this.requestSystemAuth('查看 WebDAV 密码', '查看密码身份验证失败。', () => {
                  if (!this.showWebDavDialog || this.isSavingWebDavConfig) return;
                  this.webDavPassword = this.webDavConfig.password;
                  this.webDavSyncPassword = this.webDavConfig.syncPassword;
                  this.webDavSecretsVisible = true;
                });
              })
          }
          Button(this.webDavAllowUntrustedHttps ? '允许不受信任 HTTPS 证书' : '不允许不受信任 HTTPS 证书')
            .height(38)
            .margin({ top: 12 })
            .backgroundColor(this.webDavAllowUntrustedHttps ? '#FEF3C7' : '#F3F4F6')
            .fontColor(this.webDavAllowUntrustedHttps ? APP_AMBER : APP_TEXT)
            .borderRadius(19)
            .onClick(() => this.webDavAllowUntrustedHttps = !this.webDavAllowUntrustedHttps)
          Text('对内网和外网 WebDAV 地址都生效；开启后会跳过证书链和主机名校验。')
            .fontSize(12)
            .fontColor(this.webDavAllowUntrustedHttps ? APP_RED : APP_MUTED)
            .margin({ top: 6 })
          Text('自动同步只上传加密快照；内网明文备份需手动确认。')
            .fontSize(12)
            .fontColor(APP_MUTED)
            .margin({ top: 8 })
          Button(this.webDavEnabled ? '同步已启用' : '同步未启用')
            .height(38)
            .margin({ top: 12 })
            .backgroundColor(this.webDavEnabled ? '#ECFDF5' : '#F3F4F6')
            .fontColor(this.webDavEnabled ? APP_GREEN : APP_TEXT)
            .borderRadius(19)
            .onClick(() => this.webDavEnabled = !this.webDavEnabled)
          Row() {
            Button('取消')
              .height(42)
              .layoutWeight(1)
              .backgroundColor('#F3F4F6')
              .fontColor(APP_TEXT)
              .onClick(() => this.dismissWebDavDialog())
            Button(this.isSavingWebDavConfig ? '保存中…' : '保存')
              .height(42)
              .layoutWeight(1)
              .margin({ left: 12 })
              .backgroundColor(APP_BLUE)
              .fontColor(Color.White)
              .onClick(() => this.submitWebDavConfig())
          }
          .margin({ top: 18 })
        }
        .width('100%')
        .padding(20)
        .enabled(!this.isSavingWebDavConfig)
      }
      .constraintSize({ maxHeight: '90%' })
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('90%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private WebDavRestoreDialog() {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(this.pendingWebDavRestoreFolderUrl.length === 0 ? '选择明文备份目录' : '覆盖恢复本机数据')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        if (this.pendingWebDavRestoreFolderUrl.length === 0) {
          Text('选择 WebDAV 内网 2fa 目录下的备份文件夹。')
            .fontSize(13)
            .fontColor(APP_MUTED)
            .margin({ top: 8 })
            .width('100%')
          Scroll() {
            Column() {
              ForEach(this.webDavRestoreFolders, (folder: WebDavPlaintextBackupFolder) => {
                Column() {
                  Text(folder.name)
                    .fontSize(16)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(APP_TEXT)
                    .width('100%')
                  Text(folder.url)
                    .fontSize(12)
                    .fontColor(APP_MUTED)
                    .margin({ top: 6 })
                    .maxLines(2)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                    .width('100%')
                }
                .padding(14)
                .backgroundColor(CARD_BACKGROUND)
                .borderRadius(8)
                .border({ width: 1, color: APP_BORDER })
                .margin({ bottom: 10 })
                .width('100%')
                .onClick(() => this.selectWebDavPlaintextRestoreFolder(folder))
              }, (folder: WebDavPlaintextBackupFolder) => folder.url)
            }
            .width('100%')
          }
          .height(360)
          .margin({ top: 14 })
          .width('100%')
        } else {
          Text(`将从“${this.pendingWebDavRestoreFolderName}”恢复明文备份，并覆盖本机全部验证码、密码库、回收站和删除同步记录。`)
            .fontSize(14)
            .fontColor(APP_TEXT)
            .margin({ top: 12 })
            .width('100%')
          Text('WebDAV 配置会保留。此操作不能撤销，请确认已经选中正确目录。')
            .fontSize(13)
            .fontColor(APP_RED)
            .margin({ top: 10 })
            .width('100%')
        }
        Row() {
          Button(this.pendingWebDavRestoreFolderUrl.length === 0 ? '取消' : '返回选择')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => {
              if (this.pendingWebDavRestoreFolderUrl.length === 0) {
                this.showWebDavRestoreDialog = false;
              } else {
                this.pendingWebDavRestoreFolderName = '';
                this.pendingWebDavRestoreFolderUrl = '';
              }
            })
          if (this.pendingWebDavRestoreFolderUrl.length > 0) {
            Button('覆盖恢复')
              .height(42)
              .layoutWeight(1)
              .margin({ left: 12 })
              .backgroundColor(APP_RED)
              .fontColor(Color.White)
              .enabled(!this.isWebDavSyncing)
              .onClick(() => this.confirmWebDavPlaintextRestore())
          }
        }
        .margin({ top: 16 })
        .width('100%')
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('92%')
      .height(this.pendingWebDavRestoreFolderUrl.length === 0 ? '70%' : '38%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private ConflictDialog() {
    Stack() {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor('#66000000')
      Column() {
        Text(this.isLocalImportConflict ? '本地备份合并确认' : '同步冲突确认')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        Text(this.isLocalImportConflict ? '默认保留本地；选择备份可覆盖或恢复已删除条目。备份删除记录不执行。恢复父条目后可能需要继续确认子条目。' : `仅展示本地和远端同时变更的 ${this.conflictItems.length} 项，默认选择更新时间较晚的一侧。`)
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
          .width('100%')
        Row() {
          Button('全部选本地')
            .height(36)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .borderRadius(18)
            .onClick(() => this.selectAllConflicts('LOCAL'))
          Button(this.isLocalImportConflict ? '全部使用备份' : '全部选远端')
            .height(36)
            .layoutWeight(1)
            .margin({ left: 10 })
            .backgroundColor('#EFF6FF')
            .fontColor(APP_BLUE)
            .borderRadius(18)
            .onClick(() => this.selectAllConflicts('REMOTE'))
        }
        .margin({ top: 14 })
        .width('100%')
        Scroll() {
          Column() {
            ForEach(this.conflictItems, (item: SyncConflictItem) => {
              this.ConflictRow(item)
            }, (item: SyncConflictItem) => item.key)
          }
          .width('100%')
        }
        .height(360)
        .margin({ top: 12 })
        .width('100%')
        Row() {
          Button('取消')
            .height(42)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => {
              if (this.isLocalImportRunning) return;
              if (this.isLocalImportConflict) this.pendingLocalImportText = '';
              this.isLocalImportConflict = false;
              this.showConflictDialog = false;
              this.conflictItems = [];
              this.pendingRemoteAccounts = [];
              this.pendingRemoteGroups = [];
              this.pendingRemoteUrls = [];
              this.pendingRemoteLogins = [];
              this.pendingRemoteOtpTombstones = [];
              this.pendingRemoteVaultTombstones = [];
              this.pendingPullEndpointUrl = '';
              this.pendingPullEtag = '';
            })
          Button(this.isLocalImportConflict ? '确认合并' : '确认同步')
            .height(42)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => this.confirmConflictChoices())
        }
        .margin({ top: 16 })
        .width('100%')
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .width('92%')
      .height('82%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private ConflictRow(item: SyncConflictItem) {
    Column() {
      Row() {
        Text(item.title)
          .fontSize(16)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .layoutWeight(1)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(item.entityType)
          .fontSize(12)
          .fontColor(APP_MUTED)
      }
      .width('100%')
      Text(`本地：${item.localSummary}`)
        .fontSize(12)
        .fontColor(item.choice === 'LOCAL' ? APP_BLUE : APP_MUTED)
        .margin({ top: 8 })
        .width('100%')
        .maxLines(2)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
      Text(`${this.isLocalImportConflict ? '备份' : '远端'}：${item.remoteSummary}`)
        .fontSize(12)
        .fontColor(item.choice === 'REMOTE' ? APP_BLUE : APP_MUTED)
        .margin({ top: 6 })
        .width('100%')
        .maxLines(2)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
      Row() {
        Button('选本地')
          .height(34)
          .layoutWeight(1)
          .backgroundColor(item.choice === 'LOCAL' ? APP_BLUE : '#F3F4F6')
          .fontColor(item.choice === 'LOCAL' ? Color.White : APP_TEXT)
          .borderRadius(17)
          .onClick(() => this.selectConflict(item.key, 'LOCAL'))
        Button(this.isLocalImportConflict ? '使用备份 / 恢复' : '选远端')
          .height(34)
          .layoutWeight(1)
          .margin({ left: 10 })
          .backgroundColor(item.choice === 'REMOTE' ? APP_BLUE : '#F3F4F6')
          .fontColor(item.choice === 'REMOTE' ? Color.White : APP_TEXT)
          .borderRadius(17)
          .onClick(() => this.selectConflict(item.key, 'REMOTE'))
      }
      .margin({ top: 10 })
      .width('100%')
    }
    .padding(14)
    .margin({ bottom: 10 })
    .backgroundColor('#F9FAFB')
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
  }

  @Builder
  private LocalRecoveryOverlay() {
    Stack() {
      Column().width('100%').height('100%').backgroundColor('#99000000')
      Scroll() {
        Column({ space: 12 }) {
          Text('从完整备份恢复').fontSize(22).fontWeight(FontWeight.Bold)
          Text('将用完整备份覆盖本地数据。先加密归档原始存储，归档失败不会覆盖。WebDAV 配置需要重新设置。')
            .fontSize(14).fontColor(APP_RED)
          if (this.localRecoveryPreview.length === 0) {
            Button('选择完整备份文件').enabled(!this.isLocalRecoveryRunning).onClick(() => this.selectLocalRecoveryFile())
            TextArea({ text: this.backupText, placeholder: '或粘贴完整 JSON 备份' })
              .height(160).enabled(!this.isLocalRecoveryRunning).onChange((value: string) => this.backupText = value)
            TextInput({ text: this.backupPassword, placeholder: '加密备份密码（明文备份留空）' })
              .type(InputType.Password).enabled(!this.isLocalRecoveryRunning).onChange((value: string) => this.backupPassword = value)
            Button('检查备份').enabled(!this.isLocalRecoveryRunning).onClick(() => this.recoverLocalBackup())
          } else {
            Text(`备份预览：${this.pendingLocalImportOtpCount} 个验证码、${this.pendingLocalImportGroupCount} 个分组、${this.pendingLocalImportLoginCount} 个密码账号。确认后覆盖恢复。`)
            Button('确认覆盖恢复').backgroundColor(APP_RED).enabled(!this.isLocalRecoveryRunning)
              .onClick(() => this.recoverLocalBackup(true))
            Button('重新选择').enabled(!this.isLocalRecoveryRunning).onClick(() => this.localRecoveryPreview = '')
          }
          Button('取消').enabled(!this.isLocalRecoveryRunning).onClick(() => {
            this.showLocalRecoveryDialog = false;
            this.localRecoveryPreview = '';
            this.backupText = '';
            this.backupPassword = '';
          })
        }.padding(24).backgroundColor(CARD_BACKGROUND).borderRadius(12).width('100%')
      }.width('92%').constraintSize({ maxHeight: '85%' })
    }.width('100%').height('100%')
  }

  @Builder
  private UnlockOverlay() {
    Stack() {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor(APP_BACKGROUND)
      Column() {
        Text('2FA')
          .fontSize(34)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text('需要系统密码或生物识别解锁')
          .fontSize(14)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
        if (this.authMessage.length > 0) {
          Text(this.authMessage)
            .fontSize(12)
            .fontColor(this.isAuthPromptVisible ? APP_MUTED : APP_RED)
            .margin({ top: 10 })
            .textAlign(TextAlign.Center)
            .width('100%')
        }
        Button(this.isAuthPromptVisible ? '等待验证' : (this.localReadError ? '重试读取' : '验证身份'))
          .height(44)
          .width('100%')
          .margin({ top: 18 })
          .backgroundColor(APP_BLUE)
          .fontColor(Color.White)
          .borderRadius(22)
          .enabled(!this.isAuthPromptVisible)
          .onClick(() => this.requestAppUnlock())
        if (this.localReadError) {
          Button('从完整备份恢复')
            .width('100%')
            .margin({ top: 12 })
            .enabled(!this.isAuthPromptVisible && !this.isLocalRecoveryRunning)
            .onClick(() => this.beginLocalRecovery())
        }
      }
      .padding(24)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .border({ width: 1, color: APP_BORDER })
      .width('84%')
    }
    .width('100%')
    .height('100%')
    .onAppear(() => this.scheduleAppUnlock())
  }

  @Builder
  private ConfirmOverlay(title: string, message: string, confirmText: string, onConfirm: () => void, onCancel: () => void, confirmColor: string = APP_RED) {
    Stack() {
      this.ModalScrim()
      Column() {
        Text(title)
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text(message)
          .fontSize(14)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
        Row() {
          Button('取消')
            .height(40)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(onCancel)
          Button(confirmText)
            .height(40)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(confirmColor)
            .fontColor(Color.White)
            .onClick(onConfirm)
        }
        .margin({ top: 18 })
      }
      .padding(20)
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(12)
      .margin({ left: 24, right: 24 })
      .width('86%')
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  private ModalScrim() {
    Column()
      .width('100%')
      .height('100%')
      .backgroundColor('#66000000')
      .onClick(() => {
        if (this.isSavingWebDavConfig) return;
        this.showSyncDetails = false;
        this.pendingDuplicateLoginId = '';
        this.showAddMenu = false;
        this.showAccountForm = false;
        this.showGroupForm = false;
        this.showUrlForm = false;
        this.editingUrl = undefined;
        this.pendingDeleteUrlId = '';
        this.showLoginForm = false;
        if (this.showBackupDialog) this.dismissBackupDialog();
        this.showTrashDialog = false;
        if (this.showWebDavDialog) this.dismissWebDavDialog();
        this.showWebDavRestoreDialog = false;
        this.showPlaintextWebDavBackupConfirm = false;
        this.pendingWebDavRestoreFolderName = '';
        this.pendingWebDavRestoreFolderUrl = '';
        this.pendingDuplicateId = '';
        this.pendingDeleteAccountId = '';
        this.pendingDeleteGroupId = '';
        this.pendingDeleteLoginId = '';
        this.pendingPermanentDeleteAccountId = '';
        this.pendingPermanentDeleteGroupId = '';
        this.pendingPermanentDeleteLoginId = '';
        this.pendingRestoreLoginId = '';
        this.linkingAccountId = '';
        this.viewingLoginId = '';
        this.viewingLoginPasswordVisible = false;
        this.showQrAccountId = '';
      })
  }

  @Builder
  private FloatingAddButton() {
    if (this.isUnlocked && (this.selectedTab === HomeTab.Codes || this.selectedTab === HomeTab.Accounts)) {
      Column() {
        if (this.showAddMenu) {
          Column() {
            if (this.selectedTab === HomeTab.Codes) {
              Button('扫码添加')
                .height(40)
                .width(132)
                .backgroundColor(CARD_BACKGROUND)
                .fontColor(APP_TEXT)
                .borderRadius(20)
                .border({ width: 1, color: APP_BORDER })
                .margin({ bottom: 8 })
                .onClick(() => this.startCameraScan())
              Button('手动添加')
                .height(40)
                .width(132)
                .backgroundColor(CARD_BACKGROUND)
                .fontColor(APP_TEXT)
                .borderRadius(20)
                .border({ width: 1, color: APP_BORDER })
                .margin({ bottom: 10 })
                .onClick(() => this.openAddForm())
            } else if (this.selectedGroup() === undefined) {
              Button('新建分组')
                .height(40)
                .width(132)
                .backgroundColor(CARD_BACKGROUND)
                .fontColor(APP_TEXT)
                .borderRadius(20)
                .border({ width: 1, color: APP_BORDER })
                .margin({ bottom: 10 })
                .onClick(() => this.openGroupForm())
            } else {
              Button('添加网站')
                .height(40)
                .width(132)
                .backgroundColor(CARD_BACKGROUND)
                .fontColor(APP_TEXT)
                .borderRadius(20)
                .border({ width: 1, color: APP_BORDER })
                .margin({ bottom: 8 })
                .onClick(() => {
                  const group = this.selectedGroup();
                  if (group !== undefined) {
                    this.openUrlForm(group);
                  }
                })
              Button('添加账号')
                .height(40)
                .width(132)
                .backgroundColor(CARD_BACKGROUND)
                .fontColor(APP_TEXT)
                .borderRadius(20)
                .border({ width: 1, color: APP_BORDER })
                .margin({ bottom: 10 })
                .onClick(() => this.openLoginForm())
            }
          }
          .alignItems(HorizontalAlign.End)
        }
        Button(this.showAddMenu ? '×' : '+')
          .width(56)
          .height(56)
          .fontSize(30)
          .fontColor(Color.White)
          .backgroundColor(APP_BLUE)
          .borderRadius(28)
          .onClick(() => {
            this.showAddMenu = !this.showAddMenu;
          })
      }
      .alignItems(HorizontalAlign.End)
      .margin({ right: 22, bottom: 88 })
      .zIndex(10)
    }
  }

  onBackPress(): boolean {
    if (this.isLocalImportRunning || this.isLocalRecoveryRunning || this.isSavingWebDavConfig) return true;
    if (this.showLocalRecoveryDialog) {
      this.showLocalRecoveryDialog = false;
      this.localRecoveryPreview = '';
      this.backupText = '';
      this.backupPassword = '';
      return true;
    }
    if (this.pendingDuplicateLoginId.length > 0) {
      this.pendingDuplicateLoginId = '';
      return true;
    }
    if (this.showSyncDetails) {
      this.showSyncDetails = false;
      return true;
    }
    if (this.showAddMenu || this.activeAccountMenuId.length > 0 || this.activeLoginMenuId.length > 0) {
      this.showAddMenu = false;
      this.activeAccountMenuId = '';
      this.activeLoginMenuId = '';
      return true;
    }
    if (this.showAccountForm || this.showGroupForm || this.showUrlForm || this.showLoginForm ||
      this.showBackupDialog || this.showTrashDialog || this.showWebDavDialog || this.showWebDavRestoreDialog ||
      this.showPlaintextWebDavBackupConfirm || this.showConflictDialog ||
      this.showQrAccountId.length > 0 || this.pendingDuplicateId.length > 0 || this.pendingDuplicateImportAccounts.length > 0 ||
      this.pendingDeleteAccountId.length > 0 || this.pendingDeleteGroupId.length > 0 || this.pendingDeleteUrlId.length > 0 ||
      this.pendingDeleteLoginId.length > 0 || this.pendingRestoreLoginId.length > 0 ||
      this.pendingPermanentDeleteAccountId.length > 0 || this.pendingPermanentDeleteGroupId.length > 0 ||
      this.pendingPermanentDeleteLoginId.length > 0 ||
      this.pendingLocalImportText.length > 0 ||
      this.linkingAccountId.length > 0 || this.viewingLoginId.length > 0) {
      this.showAccountForm = false;
      this.showGroupForm = false;
      this.showUrlForm = false;
      this.editingUrl = undefined;
      this.pendingDeleteUrlId = '';
      this.showLoginForm = false;
      if (this.showBackupDialog) this.dismissBackupDialog();
      this.showTrashDialog = false;
      if (this.showWebDavDialog) this.dismissWebDavDialog();
      this.showWebDavRestoreDialog = false;
      this.showPlaintextWebDavBackupConfirm = false;
      this.showConflictDialog = false;
      this.showQrAccountId = '';
      this.pendingDuplicateId = '';
      this.pendingDuplicateImportAccounts = [];
      this.pendingDuplicateImportCount = 0;
      this.pendingDeleteAccountId = '';
      this.pendingDeleteGroupId = '';
      this.pendingDeleteLoginId = '';
      this.pendingPermanentDeleteAccountId = '';
      this.pendingPermanentDeleteGroupId = '';
      this.pendingPermanentDeleteLoginId = '';
      this.pendingLocalImportText = '';
      this.pendingRestoreLoginId = '';
      this.linkingAccountId = '';
      this.viewingLoginId = '';
      this.viewingLoginPasswordVisible = false;
      this.pendingWebDavRestoreFolderName = '';
      this.pendingWebDavRestoreFolderUrl = '';
      return true;
    }
    if (this.selectedTab === HomeTab.Settings && this.showTrashPage) {
      this.showTrashPage = false;
      return true;
    }
    if (this.selectedTab === HomeTab.Accounts && this.selectedVaultGroupId.length > 0) {
      this.selectedVaultGroupId = '';
      this.vaultSearchQuery = '';
      return true;
    }
    return false;
  }

  build() {
    Stack({ alignContent: Alignment.BottomEnd }) {
      Column() {
        if (this.selectedTab === HomeTab.Accounts) {
          this.VaultPage()
        } else if (this.selectedTab === HomeTab.Codes) {
          this.CodesPage()
        } else {
          this.SettingsPage()
        }

        Row() {
          this.TabButton(HomeTab.Accounts, '账号', '▦')
          this.TabButton(HomeTab.Codes, '验证码', '◈')
          this.TabButton(HomeTab.Settings, '设置', '⚙')
        }
        .padding({ left: 6, right: 6, top: 4, bottom: 4 })
        .height(70)
        .backgroundColor(CARD_BACKGROUND)
        .border({ width: 1, color: APP_BORDER })
      }
      .width('100%')
      .height('100%')
      .justifyContent(FlexAlign.Start)
      .backgroundColor(APP_BACKGROUND)

      this.FloatingAddButton()

      if (!this.isUnlocked) {
        this.UnlockOverlay()
      }
      if (this.showLocalRecoveryDialog && this.isForeground) {
        this.LocalRecoveryOverlay()
      }
      if (this.isUnlocked && this.showAccountForm) {
        this.AccountFormOverlay()
      }
      if (this.isUnlocked && this.showGroupForm) {
        this.GroupFormOverlay()
      }
      if (this.isUnlocked && this.showUrlForm) {
        this.UrlFormOverlay()
      }
      if (this.isUnlocked && this.showLoginForm) {
        this.LoginFormOverlay()
      }
      if (this.isUnlocked && this.pendingDuplicateLoginId.length > 0) {
        this.DuplicateLoginOverlay()
      }
      if (this.isUnlocked && this.pendingDuplicateId.length > 0) {
        this.DuplicateOverlay()
      }
      if (this.isUnlocked && this.pendingDuplicateImportAccounts.length > 0) {
        this.DuplicateImportOverlay()
      }
      if (this.isUnlocked && this.pendingDeleteAccountId.length > 0) {
        this.DeleteAccountOverlay()
      }
      if (this.isUnlocked && this.pendingDeleteGroupId.length > 0) {
        this.DeleteGroupOverlay()
      }
      if (this.isUnlocked && this.pendingDeleteUrlId.length > 0) {
        ForEach(this.vaultUrls.filter((url: VaultGroupUrl): boolean => url.id === this.pendingDeleteUrlId), (url: VaultGroupUrl) => {
          this.ConfirmOverlay(
            '删除网站',
            `确认删除网站地址“${url.url}”？不会删除分组或账号，此操作不能撤销。`,
            '删除',
            () => { this.confirmDeleteUrl(url); },
            () => { this.pendingDeleteUrlId = ''; },
          )
        }, (url: VaultGroupUrl) => url.id)
      }
      if (this.isUnlocked && this.pendingDeleteLoginId.length > 0) {
        this.DeleteLoginOverlay()
      }
      if (this.isUnlocked && (this.pendingPermanentDeleteAccountId.length > 0 || this.pendingPermanentDeleteGroupId.length > 0 ||
        this.pendingPermanentDeleteLoginId.length > 0)) {
        this.PermanentDeleteOverlays()
      }
      if (this.isUnlocked && this.pendingRestoreLoginId.length > 0) {
        this.RestoreLoginWithGroupOverlay()
      }
      if (this.isUnlocked && this.linkingAccountId.length > 0) {
        this.LinkOtpToLoginOverlay()
      }
      if (this.isUnlocked && this.viewingLoginId.length > 0) {
        this.ViewLoginOverlay()
      }
      if (this.isUnlocked && this.showBackupDialog) {
        this.BackupDialog()
      }
      if (this.isUnlocked && this.pendingLocalImportText.length > 0 && !this.isLocalImportConflict) {
        this.ConfirmOverlay(
          '确认导入备份',
          `将导入 ${this.pendingLocalImportOtpCount} 个验证码账号、${this.pendingLocalImportGroupCount} 个密码分组和 ${this.pendingLocalImportLoginCount} 个密码账号。重复内容会在下一步单独确认。`,
          '确认导入',
          () => this.confirmLocalImport(),
          () => this.pendingLocalImportText = '',
          APP_BLUE,
        )
      }
      if (this.isUnlocked && this.showWebDavDialog) {
        this.WebDavDialog()
      }
      if (this.isUnlocked && this.showSyncDetails) {
        this.SyncDetailsDialog()
      }
      if (this.isUnlocked && this.showWebDavRestoreDialog) {
        this.WebDavRestoreDialog()
      }
      if (this.isUnlocked && this.showPlaintextWebDavBackupConfirm) {
        this.ConfirmOverlay(
          '内网明文备份',
          '明文备份会暴露所有 2FA 密钥和账号密码，任何能读取该目录的人都可以生成验证码或查看密码。是否继续？',
          '继续备份',
          () => {
            this.showPlaintextWebDavBackupConfirm = false;
            this.requestSystemAuth(
              '内网明文备份',
              '身份验证未通过，未执行明文备份。',
              () => this.triggerWebDavInternalPlaintextBackup(),
            );
          },
          () => this.showPlaintextWebDavBackupConfirm = false,
          APP_GREEN,
        )
      }
      if (this.isUnlocked && this.showConflictDialog) {
        this.ConflictDialog()
      }
      if (this.isUnlocked && this.showQrAccountId.length > 0) {
        ForEach(this.accounts.filter((account: OtpDisplayAccount): boolean => account.id === this.showQrAccountId), (account: OtpDisplayAccount) => {
          this.QrOverlay(account)
        }, (account: OtpDisplayAccount) => account.id)
      }
      if (this.isUnlocked && this.isLocalImportRunning) {
        Column() {
          LoadingProgress().width(48).height(48)
          Text('正在保存，请稍候')
        }
        .width('100%').height('100%').justifyContent(FlexAlign.Center)
        .backgroundColor('#CCFFFFFF').onClick(() => {})
      }
    }
    .onTouch(() => {
      const now = this.now();
      // 定时器延迟时，第一次触摸也不能为已超时的会话续期。
      if ((this.isUnlocked || this.showLocalRecoveryDialog) && now - this.lastInteractionEpochSeconds >= 5 * 60) {
        this.clearUnlockedData();
        return;
      }
      this.lastInteractionEpochSeconds = now;
    })
  }
}

function bytesToHex(bytes: Uint8Array): string {
  const alphabet = '0123456789abcdef';
  let output = '';
  for (let index = 0; index < bytes.length; index += 1) {
    const value = bytes[index];
    output += alphabet.charAt((value >> 4) & 0x0f);
    output += alphabet.charAt(value & 0x0f);
  }
  return output;
}
