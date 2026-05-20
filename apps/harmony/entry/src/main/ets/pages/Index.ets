import { pasteboard } from '@kit.BasicServicesKit';
import { promptAction } from '@kit.ArkUI';
import {
  createOtpAccount,
  CreateOtpAccountInput,
  formatOtpAuthUri,
  generateOtp,
  parseOtpAuthUri,
  secondsRemaining,
} from '../core/OtpCore';
import { OtpStore } from '../data/OtpStore';
import { OtpAlgorithm, OtpDisplayAccount, OtpType } from '../model/OtpModels';

const APP_BACKGROUND = '#F6F8FC';
const CARD_BACKGROUND = '#FFFFFF';
const APP_TEXT = '#111827';
const APP_MUTED = '#6B7280';
const APP_BLUE = '#2563EB';
const APP_GREEN = '#059669';
const APP_RED = '#DC2626';
const APP_BORDER = '#E5E7EB';

enum HomeTab {
  Codes = 0,
  Vault = 1,
  Settings = 2,
}

@Entry
@Component
struct Index {
  @State private selectedTab: HomeTab = HomeTab.Codes;
  @State private accounts: OtpDisplayAccount[] = [];
  @State private searchQuery: string = '';
  @State private currentEpochSeconds: number = Math.floor(Date.now() / 1000);
  @State private showAccountForm: boolean = false;
  @State private editingAccountId: string = '';
  @State private pendingDuplicateId: string = '';
  @State private showQrAccountId: string = '';
  @State private formIssuer: string = '';
  @State private formAccountName: string = '';
  @State private formSecret: string = '';
  @State private formUri: string = '';
  @State private formType: OtpType = OtpType.TOTP;
  @State private formDigits: string = '6';
  @State private formPeriod: string = '30';
  @State private formCounter: string = '0';
  private timerId: number = -1;

  aboutToAppear(): void {
    this.timerId = setInterval(() => {
      this.currentEpochSeconds = Math.floor(Date.now() / 1000);
    }, 1000);
    this.loadAccounts();
  }

  aboutToDisappear(): void {
    if (this.timerId >= 0) {
      clearInterval(this.timerId);
      this.timerId = -1;
    }
  }

  private loadAccounts(): void {
    OtpStore.load(getContext(this)).then((storedAccounts: OtpDisplayAccount[]) => {
      this.accounts = storedAccounts.sort((left: OtpDisplayAccount, right: OtpDisplayAccount) => {
        return left.sortIndex - right.sortIndex;
      });
    }).catch(() => {
      this.toast('读取本地数据失败。');
    });
  }

  private saveAccounts(nextAccounts: OtpDisplayAccount[]): void {
    this.accounts = nextAccounts.sort((left: OtpDisplayAccount, right: OtpDisplayAccount) => {
      return left.sortIndex - right.sortIndex;
    });
    OtpStore.save(getContext(this), this.accounts).catch(() => {
      this.toast('保存本地数据失败。');
    });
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
        account.accountName.toLowerCase().includes(query);
    });
  }

  private deletedAccounts(): OtpDisplayAccount[] {
    return this.accounts.filter((account: OtpDisplayAccount): boolean => account.deletedAtEpochSeconds > 0);
  }

  private resetForm(): void {
    this.editingAccountId = '';
    this.pendingDuplicateId = '';
    this.formIssuer = '';
    this.formAccountName = '';
    this.formSecret = '';
    this.formUri = '';
    this.formType = OtpType.TOTP;
    this.formDigits = '6';
    this.formPeriod = '30';
    this.formCounter = '0';
  }

  private openAddForm(): void {
    this.resetForm();
    this.showAccountForm = true;
  }

  private openEditForm(account: OtpDisplayAccount): void {
    this.editingAccountId = account.id;
    this.pendingDuplicateId = '';
    this.formIssuer = account.issuer;
    this.formAccountName = account.accountName;
    this.formSecret = account.secretBase32;
    this.formUri = '';
    this.formType = account.type;
    this.formDigits = account.digits.toString();
    this.formPeriod = account.periodSeconds.toString();
    this.formCounter = account.counter.toString();
    this.showAccountForm = true;
  }

  private buildFormAccount(): OtpDisplayAccount {
    if (this.formUri.trim().length > 0) {
      return parseOtpAuthUri(this.formUri);
    }
    const input: CreateOtpAccountInput = {
      issuer: this.formIssuer,
      accountName: this.formAccountName,
      secretBase32: this.formSecret,
      type: this.formType,
      algorithm: OtpAlgorithm.SHA1,
      digits: this.formType === OtpType.STEAM ? 5 : Number.parseInt(this.formDigits, 10),
      periodSeconds: Number.parseInt(this.formPeriod, 10),
      counter: Number.parseInt(this.formCounter, 10),
    };
    return createOtpAccount(input);
  }

  private submitForm(overwriteDuplicate: boolean = false): void {
    try {
      const builtAccount = this.buildFormAccount();
      const now = Math.floor(Date.now() / 1000);
      const duplicate = this.accounts.find((account: OtpDisplayAccount): boolean => {
        return account.secretBase32 === builtAccount.secretBase32 &&
          account.id !== this.editingAccountId &&
          account.deletedAtEpochSeconds === 0;
      });
      if (duplicate !== undefined && !overwriteDuplicate) {
        this.pendingDuplicateId = duplicate.id;
        return;
      }

      if (this.editingAccountId.length > 0) {
        const nextAccounts = this.accounts.map((account: OtpDisplayAccount): OtpDisplayAccount => {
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
        this.saveAccounts(nextAccounts);
      } else if (duplicate !== undefined && overwriteDuplicate) {
        const nextAccounts = this.accounts.map((account: OtpDisplayAccount): OtpDisplayAccount => {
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
        this.saveAccounts(nextAccounts);
      } else {
        this.saveAccounts(this.accounts.concat([builtAccount]));
      }

      this.showAccountForm = false;
      this.resetForm();
      this.toast('已保存账号。');
    } catch (error) {
      this.toast((error as Error).message);
    }
  }

  private moveToTrash(account: OtpDisplayAccount): void {
    const now = Math.floor(Date.now() / 1000);
    this.saveAccounts(this.accounts.map((item: OtpDisplayAccount): OtpDisplayAccount => {
      if (item.id !== account.id) {
        return item;
      }
      return this.copyAccount(item, { deletedAtEpochSeconds: now, updatedAtEpochSeconds: now });
    }));
    this.toast(`已移入回收站：${account.issuer}`);
  }

  private restoreAccount(account: OtpDisplayAccount): void {
    const now = Math.floor(Date.now() / 1000);
    this.saveAccounts(this.accounts.map((item: OtpDisplayAccount): OtpDisplayAccount => {
      if (item.id !== account.id) {
        return item;
      }
      return this.copyAccount(item, { deletedAtEpochSeconds: 0, updatedAtEpochSeconds: now });
    }));
    this.toast(`已恢复：${account.issuer}`);
  }

  private permanentlyDelete(account: OtpDisplayAccount): void {
    this.saveAccounts(this.accounts.filter((item: OtpDisplayAccount): boolean => item.id !== account.id));
    this.toast(`已彻底删除：${account.issuer}`);
  }

  private incrementHotp(account: OtpDisplayAccount): void {
    const now = Math.floor(Date.now() / 1000);
    this.saveAccounts(this.accounts.map((item: OtpDisplayAccount): OtpDisplayAccount => {
      if (item.id !== account.id) {
        return item;
      }
      return this.copyAccount(item, { counter: item.counter + 1, updatedAtEpochSeconds: now });
    }));
  }

  private copyAccount(
    account: OtpDisplayAccount,
    patch: Partial<OtpDisplayAccount>,
  ): OtpDisplayAccount {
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

  private copyCode(account: OtpDisplayAccount): void {
    try {
      const code = generateOtp(account, this.currentEpochSeconds).replace(' ', '');
      const data = pasteboard.createPlainTextData(code);
      pasteboard.getSystemPasteboard().setData(data).then(() => {
        this.toast('验证码已复制。');
      }).catch(() => {
        this.toast('复制失败。');
      });
    } catch (error) {
      this.toast((error as Error).message);
    }
  }

  private toast(message: string): void {
    promptAction.showToast({ message });
  }

  @Builder
  private TabButton(tab: HomeTab, title: string, icon: string) {
    Column() {
      Text(icon)
        .fontSize(18)
        .fontColor(this.selectedTab === tab ? APP_BLUE : APP_MUTED)
      Text(title)
        .fontSize(12)
        .fontWeight(this.selectedTab === tab ? FontWeight.Bold : FontWeight.Medium)
        .fontColor(this.selectedTab === tab ? APP_BLUE : APP_MUTED)
    }
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .layoutWeight(1)
    .height(52)
    .backgroundColor(this.selectedTab === tab ? '#EAF1FF' : CARD_BACKGROUND)
    .borderRadius(18)
    .onClick(() => {
      this.selectedTab = tab;
    })
  }

  @Builder
  private CodeCard(account: OtpDisplayAccount) {
    Column() {
      Row() {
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
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)

        Stack() {
          Progress({
            value: secondsRemaining(account, this.currentEpochSeconds),
            total: account.periodSeconds,
            type: ProgressType.Ring,
          })
            .width(48)
            .height(48)
            .color(account.type === OtpType.HOTP ? APP_GREEN : APP_BLUE)
            .backgroundColor('#E5E7EB')
          Text(account.type === OtpType.HOTP ? 'H' : `${secondsRemaining(account, this.currentEpochSeconds)}`)
            .fontSize(13)
            .fontColor(APP_TEXT)
            .fontWeight(FontWeight.Bold)
        }
      }
      .width('100%')

      Text(generateOtp(account, this.currentEpochSeconds))
        .fontSize(account.type === OtpType.STEAM ? 34 : 38)
        .fontWeight(FontWeight.Bold)
        .letterSpacing(2)
        .fontColor(APP_TEXT)
        .margin({ top: 18 })
        .width('100%')

      Row() {
        Button('复制')
          .height(36)
          .backgroundColor(APP_BLUE)
          .fontColor(Color.White)
          .borderRadius(18)
          .onClick(() => this.copyCode(account))
        Button('二维码')
          .height(36)
          .backgroundColor('#EFF6FF')
          .fontColor(APP_BLUE)
          .borderRadius(18)
          .margin({ left: 10 })
          .onClick(() => {
            this.showQrAccountId = account.id;
          })
        Button('编辑')
          .height(36)
          .backgroundColor('#F3F4F6')
          .fontColor(APP_TEXT)
          .borderRadius(18)
          .margin({ left: 10 })
          .onClick(() => this.openEditForm(account))
        Button('删除')
          .height(36)
          .backgroundColor('#FEF2F2')
          .fontColor(APP_RED)
          .borderRadius(18)
          .margin({ left: 10 })
          .onClick(() => this.moveToTrash(account))
        if (account.type === OtpType.HOTP) {
          Button('+1')
            .height(36)
            .backgroundColor('#ECFDF5')
            .fontColor(APP_GREEN)
            .borderRadius(18)
            .margin({ left: 10 })
            .onClick(() => this.incrementHotp(account))
        }
      }
      .margin({ top: 16 })
      .width('100%')
    }
    .padding(18)
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .margin({ bottom: 14 })
    .width('100%')
  }

  @Builder
  private CodesPage() {
    Scroll() {
      Column() {
        Row() {
          Column() {
            Text('验证码')
              .fontSize(30)
              .fontWeight(FontWeight.Bold)
              .fontColor(APP_TEXT)
            Text(`${this.visibleAccounts().length} / ${this.accounts.filter((item: OtpDisplayAccount) => item.deletedAtEpochSeconds === 0).length} 个账号`)
              .fontSize(14)
              .fontColor(APP_MUTED)
              .margin({ top: 6 })
          }
          .layoutWeight(1)
          .alignItems(HorizontalAlign.Start)

          Button('+')
            .width(46)
            .height(46)
            .fontSize(26)
            .fontColor(Color.White)
            .backgroundColor(APP_BLUE)
            .borderRadius(23)
            .onClick(() => this.openAddForm())
        }
        .width('100%')
        .margin({ bottom: 16 })

        TextInput({ text: this.searchQuery, placeholder: '搜索发行方或账号' })
          .height(44)
          .backgroundColor(CARD_BACKGROUND)
          .borderRadius(8)
          .margin({ bottom: 16 })
          .onChange((value: string) => {
            this.searchQuery = value;
          })

        if (this.visibleAccounts().length === 0) {
          this.EmptyState('还没有令牌', '点击右上角 + 添加 TOTP、HOTP 或 Steam 令牌。')
        } else {
          ForEach(this.visibleAccounts(), (account: OtpDisplayAccount) => {
            this.CodeCard(account)
          }, (account: OtpDisplayAccount) => account.id)
        }
      }
      .padding({ left: 22, right: 22, top: 24, bottom: 24 })
      .width('100%')
    }
    .layoutWeight(1)
  }

  @Builder
  private VaultPage() {
    this.PlaceholderPage('密码库', 'Harmony 版下一批接入分组、账号密码、2FA 关联和回收站同步。')
  }

  @Builder
  private SettingsPage() {
    Scroll() {
      Column() {
        Text('设置')
          .fontSize(30)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        this.SettingsCard('备份导入导出', '下一批接入 Android 当前的明文/密文备份、2FAS 导入和 WebDAV 同步。')
        this.TrashCard()
      }
      .padding({ left: 22, right: 22, top: 24, bottom: 24 })
      .width('100%')
    }
    .layoutWeight(1)
  }

  @Builder
  private SettingsCard(title: string, subtitle: string) {
    Column() {
      Text(title)
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
      Text(subtitle)
        .fontSize(14)
        .fontColor(APP_MUTED)
        .margin({ top: 8 })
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
  private TrashCard() {
    Column() {
      Text('回收站')
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
      Text(`${this.deletedAccounts().length} 个已删除令牌`)
        .fontSize(14)
        .fontColor(APP_MUTED)
        .margin({ top: 8, bottom: 12 })
      if (this.deletedAccounts().length === 0) {
        Text('暂无已删除内容。')
          .fontSize(14)
          .fontColor(APP_MUTED)
      } else {
        ForEach(this.deletedAccounts(), (account: OtpDisplayAccount) => {
          Row() {
            Column() {
              Text(account.issuer)
                .fontSize(16)
                .fontWeight(FontWeight.Bold)
                .fontColor(APP_TEXT)
              Text(account.accountName)
                .fontSize(12)
                .fontColor(APP_MUTED)
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)
            Button('恢复')
              .height(34)
              .backgroundColor('#ECFDF5')
              .fontColor(APP_GREEN)
              .borderRadius(17)
              .onClick(() => this.restoreAccount(account))
            Button('彻底删除')
              .height(34)
              .backgroundColor('#FEF2F2')
              .fontColor(APP_RED)
              .borderRadius(17)
              .margin({ left: 8 })
              .onClick(() => this.permanentlyDelete(account))
          }
          .width('100%')
          .margin({ top: 10 })
        }, (account: OtpDisplayAccount) => account.id)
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
  private PlaceholderPage(title: string, message: string) {
    Column() {
      Text(title)
        .fontSize(30)
        .fontWeight(FontWeight.Bold)
        .fontColor(APP_TEXT)
        .width('100%')
      Column() {
        Text('功能开发中')
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text(message)
          .fontSize(14)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
          .textAlign(TextAlign.Center)
      }
      .padding(24)
      .margin({ top: 20 })
      .backgroundColor(CARD_BACKGROUND)
      .borderRadius(8)
      .border({ width: 1, color: APP_BORDER })
      .width('100%')
      .layoutWeight(1)
      .justifyContent(FlexAlign.Center)
    }
    .padding({ left: 22, right: 22, top: 24, bottom: 24 })
    .layoutWeight(1)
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
        .textAlign(TextAlign.Center)
    }
    .padding(28)
    .backgroundColor(CARD_BACKGROUND)
    .borderRadius(8)
    .border({ width: 1, color: APP_BORDER })
    .width('100%')
  }

  @Builder
  private AccountFormOverlay() {
    Stack() {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor('#66000000')
        .onClick(() => {
          this.showAccountForm = false;
          this.resetForm();
        })
      Column() {
        Text(this.editingAccountId.length > 0 ? '编辑令牌' : '添加令牌')
          .fontSize(22)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
          .width('100%')
        TextInput({ text: this.formUri, placeholder: '可直接粘贴 otpauth:// 链接' })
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
        TextInput({ text: this.formSecret, placeholder: 'Base32 密钥' })
          .height(44)
          .margin({ top: 10 })
          .onChange((value: string) => this.formSecret = value)
        Row() {
          this.TypeChip(OtpType.TOTP, 'TOTP')
          this.TypeChip(OtpType.HOTP, 'HOTP')
          this.TypeChip(OtpType.STEAM, 'Steam')
        }
        .margin({ top: 12 })
        .width('100%')
        Row() {
          TextInput({ text: this.formDigits, placeholder: '位数' })
            .height(44)
            .layoutWeight(1)
            .enabled(this.formType !== OtpType.STEAM)
            .onChange((value: string) => this.formDigits = value)
          TextInput({ text: this.formPeriod, placeholder: '周期' })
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
            .onClick(() => this.submitForm())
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
        }
      })
  }

  @Builder
  private DuplicateOverlay() {
    Stack() {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor('#66000000')
      Column() {
        Text('此密钥已存在，是否覆盖')
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text('覆盖会更新已有令牌的信息。')
          .fontSize(14)
          .fontColor(APP_MUTED)
          .margin({ top: 8 })
        Row() {
          Button('取消')
            .height(40)
            .layoutWeight(1)
            .backgroundColor('#F3F4F6')
            .fontColor(APP_TEXT)
            .onClick(() => this.pendingDuplicateId = '')
          Button('覆盖')
            .height(40)
            .layoutWeight(1)
            .margin({ left: 12 })
            .backgroundColor(APP_BLUE)
            .fontColor(Color.White)
            .onClick(() => this.submitForm(true))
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
  private QrOverlay(account: OtpDisplayAccount) {
    Stack() {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor('#66000000')
        .onClick(() => this.showQrAccountId = '')
      Column() {
        Text(account.issuer)
          .fontSize(20)
          .fontWeight(FontWeight.Bold)
          .fontColor(APP_TEXT)
        Text(account.accountName)
          .fontSize(13)
          .fontColor(APP_MUTED)
          .margin({ top: 4, bottom: 16 })
        QRCode(formatOtpAuthUri(account))
          .width(240)
          .height(240)
          .backgroundColor(Color.White)
        Text('二维码包含 secret，请只在可信环境展示。')
          .fontSize(12)
          .fontColor(APP_MUTED)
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

  build() {
    Stack() {
      Column() {
        if (this.selectedTab === HomeTab.Codes) {
          this.CodesPage()
        } else if (this.selectedTab === HomeTab.Vault) {
          this.VaultPage()
        } else {
          this.SettingsPage()
        }

        Row() {
          this.TabButton(HomeTab.Codes, '验证码', '◉')
          this.TabButton(HomeTab.Vault, '密码库', '▣')
          this.TabButton(HomeTab.Settings, '设置', '⚙')
        }
        .padding(6)
        .margin({ left: 18, right: 18, bottom: 14 })
        .height(64)
        .backgroundColor(CARD_BACKGROUND)
        .borderRadius(22)
        .border({ width: 1, color: APP_BORDER })
      }
      .width('100%')
      .height('100%')
      .backgroundColor(APP_BACKGROUND)

      if (this.showAccountForm) {
        this.AccountFormOverlay()
      }
      if (this.pendingDuplicateId.length > 0) {
        this.DuplicateOverlay()
      }
      if (this.showQrAccountId.length > 0) {
        ForEach(this.accounts.filter((account: OtpDisplayAccount): boolean => account.id === this.showQrAccountId), (account: OtpDisplayAccount) => {
          this.QrOverlay(account)
        }, (account: OtpDisplayAccount) => account.id)
      }
    }
  }
}
