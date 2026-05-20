import { preferences } from '@kit.ArkData';
import { OtpAlgorithm, OtpDisplayAccount, OtpType } from '../model/OtpModels';

const STORE_NAME = 'twofa_store';
const ACCOUNTS_KEY = 'otp_accounts';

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
  static async load(context: Context): Promise<OtpDisplayAccount[]> {
    const store = await preferences.getPreferences(context, { name: STORE_NAME });
    const rawValue = await store.get(ACCOUNTS_KEY, '[]');
    if (typeof rawValue !== 'string') {
      return [];
    }
    try {
      const parsed = JSON.parse(rawValue) as StoredOtpAccount[];
      return parsed.map((item: StoredOtpAccount): OtpDisplayAccount => ({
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
      }));
    } catch (_) {
      return [];
    }
  }

  static async save(context: Context, accounts: OtpDisplayAccount[]): Promise<void> {
    const store = await preferences.getPreferences(context, { name: STORE_NAME });
    const stored = accounts.map((account: OtpDisplayAccount): StoredOtpAccount => ({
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
    }));
    await store.put(ACCOUNTS_KEY, JSON.stringify(stored));
    await store.flush();
  }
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
