import { OtpDisplayAccount } from '../model/OtpModels';
import { createOtpAccountFromRustValue, rustOkValue } from './OtpCore';
import twofaRust from './TwoFaRustNative';

export function parseGoogleAuthenticatorMigrationUri(value: string): OtpDisplayAccount[] {
  const result = rustOkValue(twofaRust.parseGoogleMigration(value));
  const accounts = (result['accounts'] ?? []) as Object[];
  if (accounts.length === 0) {
    throw new Error('Google Authenticator 迁移二维码没有账号。');
  }
  return accounts.map((item: Object): OtpDisplayAccount => {
    return createOtpAccountFromRustValue(item as Record<string, Object>);
  });
}
