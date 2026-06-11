import { OtpAlgorithm, OtpDisplayAccount, OtpType } from '../model/OtpModels';
import twofaRust from './TwoFaRustNative';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function normalizeSecret(secret: string): string {
  return secret.trim().replace(/\s/g, '').replace(/-/g, '').replace(/=/g, '').toUpperCase();
}

export function decodeBase32(secret: string): number[] {
  const normalized = normalizeSecret(secret);
  if (normalized.length === 0) {
    throw new Error('secret 不是合法的 Base32。');
  }

  const output: number[] = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (let index = 0; index < normalized.length; index += 1) {
    const alphabetIndex = BASE32_ALPHABET.indexOf(normalized.charAt(index));
    if (alphabetIndex < 0) {
      throw new Error('secret 不是合法的 Base32。');
    }
    buffer = (buffer << 5) | alphabetIndex;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      output.push((buffer >> (bitsLeft - 8)) & 0xff);
      bitsLeft -= 8;
    }
  }
  if (output.length === 0) {
    throw new Error('secret 不是合法的 Base32。');
  }
  return output;
}

export function formatOtpAuthUri(account: OtpDisplayAccount): string {
  const value = rustOkValue(twofaRust.formatOtpAuthUri(accountToRustJson(account)));
  const uri = value['uri'] as string;
  if (uri === undefined || uri.length === 0) {
    throw new Error('Rust core 未返回 otpauth URI。');
  }
  return uri;
}

export function parseOtpAuthUri(uriText: string): OtpDisplayAccount {
  return createOtpAccountFromRustValue(rustOkValue(twofaRust.parseOtpAuthUri(uriText)));
}

export interface CreateOtpAccountInput {
  issuer: string;
  accountName: string;
  secretBase32: string;
  type: OtpType;
  algorithm: OtpAlgorithm;
  digits: number;
  periodSeconds: number;
  counter: number;
}

export function createOtpAccount(input: CreateOtpAccountInput): OtpDisplayAccount {
  const now = Math.floor(Date.now() / 1000);
  const secret = normalizeSecret(input.secretBase32);
  decodeBase32(secret);
  validateAccountFields(input.issuer, input.accountName, input.type, input.digits, input.periodSeconds, input.counter);
  return {
    id: `${now}-${Math.floor(Math.random() * 1000000)}`,
    issuer: input.issuer.trim(),
    accountName: input.accountName.trim(),
    secretBase32: secret,
    algorithm: input.algorithm,
    digits: input.type === OtpType.STEAM ? 5 : input.digits,
    counter: input.type === OtpType.HOTP ? input.counter : 0,
    periodSeconds: input.type === OtpType.HOTP ? 30 : input.periodSeconds,
    type: input.type,
    favorite: false,
    sortIndex: now,
    createdAtEpochSeconds: now,
    updatedAtEpochSeconds: now,
    deletedAtEpochSeconds: 0,
  };
}

export function generateOtp(account: OtpDisplayAccount, epochSeconds: number): string {
  const value = rustOkValue(twofaRust.generateOtp(accountToRustJson(account), Math.floor(epochSeconds)));
  const code = value['code'] as string;
  if (code === undefined || code.length === 0) {
    throw new Error('Rust core 未返回验证码。');
  }
  return code;
}

export function secondsRemaining(account: OtpDisplayAccount, epochSeconds: number): number {
  const value = rustOkValue(twofaRust.secondsRemaining(accountToRustJson(account), Math.floor(epochSeconds)));
  const remaining = value['seconds_remaining'] as number;
  if (!Number.isFinite(remaining)) {
    throw new Error('Rust core 未返回倒计时。');
  }
  return remaining;
}

function accountToRustJson(account: OtpDisplayAccount): string {
  const root: Record<string, Object> = {};
  root['id'] = account.id;
  root['issuer'] = account.issuer;
  root['account_name'] = account.accountName;
  root['secret_base32'] = normalizeSecret(account.secretBase32);
  root['token_type'] = account.type;
  root['algorithm'] = account.algorithm;
  root['digits'] = account.digits;
  root['period_seconds'] = account.periodSeconds;
  root['counter'] = account.counter;
  root['favorite'] = account.favorite;
  root['sort_index'] = account.sortIndex;
  root['created_at'] = epochSecondsToIso(account.createdAtEpochSeconds);
  root['updated_at'] = epochSecondsToIso(account.updatedAtEpochSeconds);
  return JSON.stringify(root);
}

export function createOtpAccountFromRustValue(value: Record<string, Object>): OtpDisplayAccount {
  const typeText = `${value['token_type'] ?? OtpType.TOTP}`.toUpperCase();
  const algorithmText = `${value['algorithm'] ?? OtpAlgorithm.SHA1}`.toUpperCase();
  const type = typeText === OtpType.HOTP ? OtpType.HOTP : typeText === OtpType.STEAM ? OtpType.STEAM : OtpType.TOTP;
  const algorithm = algorithmText === OtpAlgorithm.SHA256 ? OtpAlgorithm.SHA256 :
    algorithmText === OtpAlgorithm.SHA512 ? OtpAlgorithm.SHA512 : OtpAlgorithm.SHA1;
  return createOtpAccount({
    issuer: `${value['issuer'] ?? ''}`,
    accountName: `${value['account_name'] ?? value['account'] ?? ''}`,
    secretBase32: `${value['secret_base32'] ?? ''}`,
    type,
    algorithm,
    digits: Number.parseInt(`${value['digits'] ?? (type === OtpType.STEAM ? 5 : 6)}`, 10),
    periodSeconds: Number.parseInt(`${value['period_seconds'] ?? value['period'] ?? 30}`, 10),
    counter: Number.parseInt(`${value['counter'] ?? 0}`, 10),
  });
}

export function rustOkValue(resultText: string): Record<string, Object> {
  const root = JSON.parse(resultText) as Record<string, Object>;
  if (root['ok'] as boolean) {
    return root['value'] as Record<string, Object>;
  }
  const error = (root['error'] ?? {}) as Record<string, Object>;
  const messageKey = (error['message_key'] ?? error['code'] ?? 'rust_core_error') as string;
  throw new Error(`Rust core 错误：${messageKey}`);
}

function epochSecondsToIso(epochSeconds: number): string {
  return new Date(Math.floor(epochSeconds) * 1000).toISOString();
}

function validateAccountFields(
  issuer: string,
  accountName: string,
  type: OtpType,
  digits: number,
  periodSeconds: number,
  counter: number,
): void {
  if (issuer.trim().length === 0) {
    throw new Error('缺少 issuer。');
  }
  if (accountName.trim().length === 0) {
    throw new Error('缺少账号 label。');
  }
  if (type === OtpType.STEAM) {
    if (digits !== 5) {
      throw new Error('TOTP/HOTP 位数只支持 6、7、8；Steam 只支持 5。');
    }
  } else if (!Number.isFinite(digits) || digits < 6 || digits > 8) {
    throw new Error('TOTP/HOTP 位数只支持 6、7、8；Steam 只支持 5。');
  }
  if (!Number.isFinite(periodSeconds) || periodSeconds < 10) {
    throw new Error('周期不能小于 10 秒。');
  }
  if (!Number.isFinite(counter) || counter < 0) {
    throw new Error('HOTP counter 必须是非负整数。');
  }
}
