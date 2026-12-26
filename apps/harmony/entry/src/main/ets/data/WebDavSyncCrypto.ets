import { buffer } from '@kit.ArkTS';
import { rustOkValue } from '../core/OtpCore';
import twofaRust from '../core/TwoFaRustNative';

type CryptoStepReporter = (message: string) => void;

const MIN_PASSWORD_BYTES = 8;
const WEBDAV_SYNC_PLAINTEXT_FORMAT = 'com.liaofl.2fa.webdav-sync.plaintext';

export class WebDavSyncCrypto {
  static async encrypt(plainText: string, password: string): Promise<string> {
    validatePassword(password);
    const payloadJson = normalizePayloadJson(plainText);
    const value = rustOkValue(twofaRust.encodeEncryptedBackup(payloadJson, password));
    const document = value['document'] as Record<string, Object>;
    return JSON.stringify(document, null, 2);
  }

  static async decrypt(
    encryptedText: string,
    password: string,
    reportStep: CryptoStepReporter = (_message: string): void => {},
  ): Promise<string> {
    validatePassword(password);
    reportStep('步骤4.Rust 指令：调用 Rust core 解密 WebDAV 备份。');
    const value = rustOkValue(twofaRust.decodeEncryptedBackup(encryptedText, password));
    const payload = value['payload'] as Object;
    reportStep('步骤4.Rust 提示：Rust core 解密成功。');
    return JSON.stringify(payload, null, 2);
  }
}

function validatePassword(password: string): void {
  if (buffer.byteLength(password) < MIN_PASSWORD_BYTES) {
    throw new Error('加密密码至少需要 8 个 UTF-8 字节。');
  }
}

function normalizePayloadJson(text: string): string {
  const root = JSON.parse(text) as Record<string, Object>;
  if (`${root['format'] ?? ''}` === WEBDAV_SYNC_PLAINTEXT_FORMAT) {
    const payload = root['payload'] as Record<string, Object>;
    if (payload === undefined) {
      throw new Error('WebDAV 明文备份缺少 payload。');
    }
    return JSON.stringify(payload);
  }
  return JSON.stringify(root);
}
