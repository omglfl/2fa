import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { huks } from '@kit.UniversalKeystoreKit';

interface EncryptedLocalStoreDocument {
  format: string;
  version: number;
  created_at: string;
  cipher: EncryptedLocalStoreCipher;
  payload: string;
}

interface EncryptedLocalStoreCipher {
  name: string;
  nonce: string;
  tag: string;
  transformation?: string;
}

interface EncryptedPayloadParts {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

interface EncryptedPayloadResult {
  ciphertext: Uint8Array;
  tag: Uint8Array;
  transformation: string;
}

interface CipherCandidate {
  keyAlg: string;
  transformation: string;
}

const CIPHER_NAME = 'AES-256-GCM';
const CIPHER_CANDIDATES: CipherCandidate[] = [
  { keyAlg: 'AES256', transformation: 'AES256|GCM|PKCS7' },
  { keyAlg: 'AES256', transformation: 'AES256|GCM|NoPadding' },
  { keyAlg: 'AES256', transformation: 'AES256|GCM|PKCS5' },
  { keyAlg: 'AES', transformation: 'AES|GCM|PKCS7' },
  { keyAlg: 'AES', transformation: 'AES|GCM|NoPadding' },
  { keyAlg: 'AES', transformation: 'AES|GCM|PKCS5' },
];
const FORMAT = 'com.liaofl.2fa.harmony.local-store';
const GCM_TAG_BYTES = 16;
const LOCAL_KEY_BYTES = 32;
const NONCE_BYTES = 12;
const VERSION = 1;

// HUKS 主密钥不可导出，仅包裹本地数据密钥，不进入跨平台备份。
const HUKS_KEY_ALIAS = 'twofa_local_store_wrap_v1';

export class LocalStoreCrypto {
  static async wrapKey(keyBytes: Uint8Array): Promise<string> {
    validateKey(keyBytes);
    const properties: huks.HuksParam[] = [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
      { tag: huks.HuksTag.HUKS_TAG_PURPOSE,
        value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT | huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT },
      { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
    ];
    let keyExists = false;
    try {
      keyExists = await huks.isKeyItemExist(HUKS_KEY_ALIAS, { properties: [] });
    } catch (error) {
      // HUKS reports a missing alias as 12000011 instead of returning false.
      const code = (error as Object as Record<string, Object>)['code'];
      if (Number(code) !== 12000011) {
        throw error as Error;
      }
    }
    if (!keyExists) {
      await huks.generateKeyItem(HUKS_KEY_ALIAS, { properties });
    }
    const nonce = randomBytes(NONCE_BYTES);
    const wrapped = await cryptLocalKey(keyBytes, nonce, true);
    return JSON.stringify({ nonce: base64Encode(nonce), payload: base64Encode(wrapped) } as WrappedLocalKey);
  }

  static async unwrapKey(document: string): Promise<Uint8Array> {
    const wrapped = JSON.parse(document) as WrappedLocalKey;
    const nonce = base64Decode(wrapped.nonce);
    const payload = base64Decode(wrapped.payload);
    if (nonce.length !== NONCE_BYTES || payload.length !== LOCAL_KEY_BYTES + GCM_TAG_BYTES) {
      throw new Error('本地密钥保护数据无效。');
    }
    // 解密失败必须向上报告，不能生成新密钥覆盖仍可恢复的旧数据。
    const keyBytes = await cryptLocalKey(payload, nonce, false);
    validateKey(keyBytes);
    return keyBytes;
  }

  static randomKey(): Uint8Array {
    return randomBytes(LOCAL_KEY_BYTES);
  }

  static encodeKey(keyBytes: Uint8Array): string {
    validateKey(keyBytes);
    return base64Encode(keyBytes);
  }

  static decodeKey(value: string): Uint8Array {
    const keyBytes = base64Decode(value);
    validateKey(keyBytes);
    return keyBytes;
  }

  static async encrypt(plainText: string, keyBytes: Uint8Array): Promise<string> {
    validateKey(keyBytes);
    const nonce = randomBytes(NONCE_BYTES);
    const encrypted = await encryptPayloadWithFallback(utf8Bytes(plainText), keyBytes, nonce);
    const document: EncryptedLocalStoreDocument = {
      format: FORMAT,
      version: VERSION,
      created_at: new Date().toISOString(),
      cipher: {
        name: CIPHER_NAME,
        nonce: base64Encode(nonce),
        tag: base64Encode(encrypted.tag),
        transformation: encrypted.transformation,
      },
      payload: base64Encode(encrypted.ciphertext),
    };
    return JSON.stringify(document);
  }

  static async decrypt(encryptedText: string, keyBytes: Uint8Array): Promise<string> {
    validateKey(keyBytes);
    const root = JSON.parse(encryptedText) as Record<string, Object>;
    if (`${root['format'] ?? ''}` !== FORMAT) {
      throw new Error('本地加密存储格式不受支持。');
    }
    if (Number.parseInt(`${root['version'] ?? 0}`, 10) !== VERSION) {
      throw new Error('本地加密存储版本不受支持。');
    }
    const cipherInfo = root['cipher'] as Record<string, Object>;
    if (`${cipherInfo['name'] ?? ''}` !== CIPHER_NAME) {
      throw new Error('本地加密存储算法不受支持。');
    }
    const decrypted = await decryptPayloadWithFallback(
      base64Decode(`${root['payload'] ?? ''}`),
      base64Decode(`${cipherInfo['tag'] ?? ''}`),
      keyBytes,
      base64Decode(`${cipherInfo['nonce'] ?? ''}`),
      `${cipherInfo['transformation'] ?? ''}`,
    );
    return utf8String(decrypted);
  }
}

function validateKey(keyBytes: Uint8Array): void {
  if (keyBytes.length !== LOCAL_KEY_BYTES) {
    throw new Error('本地加密密钥长度无效。');
  }
}

async function encryptPayloadWithFallback(
  plainBytes: Uint8Array,
  keyBytes: Uint8Array,
  nonce: Uint8Array,
): Promise<EncryptedPayloadResult> {
  let lastError = '';
  for (let index = 0; index < CIPHER_CANDIDATES.length; index += 1) {
    const candidate = CIPHER_CANDIDATES[index];
    let symKey: cryptoFramework.SymKey | null = null;
    try {
      symKey = await cryptoFramework.createSymKeyGenerator(candidate.keyAlg).convertKey({ data: keyBytes });
      const cipher = cryptoFramework.createCipher(candidate.transformation);
      const params = createGcmParams(nonce, new Uint8Array(GCM_TAG_BYTES));
      await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, symKey, params);
      const encrypted = await cipher.update({ data: plainBytes });
      const tag = await cipher.doFinal(null);
      const split = splitCiphertextAndTag(encrypted.data, tag.data);
      return {
        ciphertext: split.ciphertext,
        tag: split.tag,
        transformation: candidate.transformation,
      };
    } catch (error) {
      lastError = `${candidate.keyAlg}/${candidate.transformation}: ${formatThrownError(error)}`;
    } finally {
      if (symKey !== null) {
        symKey.clearMem();
      }
    }
  }
  throw new Error(lastError.length > 0 ? `本地加密存储写入失败：${lastError}` : '本地加密存储写入失败。');
}

async function decryptPayloadWithFallback(
  ciphertext: Uint8Array,
  tag: Uint8Array,
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  preferredTransformation: string,
): Promise<Uint8Array> {
  const candidates = prioritizedCandidates(preferredTransformation);
  let lastError = '';
  for (let index = 0; index < candidates.length; index += 1) {
    const candidate = candidates[index];
    let symKey: cryptoFramework.SymKey | null = null;
    try {
      symKey = await cryptoFramework.createSymKeyGenerator(candidate.keyAlg).convertKey({ data: keyBytes });
      return await decryptPayload(candidate.transformation, ciphertext, tag, symKey, nonce);
    } catch (error) {
      lastError = `${candidate.keyAlg}/${candidate.transformation}: ${formatThrownError(error)}`;
    } finally {
      if (symKey !== null) {
        symKey.clearMem();
      }
    }
  }
  throw new Error(lastError.length > 0 ? `本地加密存储读取失败：${lastError}` : '本地加密存储读取失败。');
}

async function decryptPayload(
  transformation: string,
  payload: Uint8Array,
  tag: Uint8Array,
  symKey: cryptoFramework.SymKey,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  const cipher = cryptoFramework.createCipher(transformation);
  const params = createGcmParams(nonce, tag);
  await cipher.init(cryptoFramework.CryptoMode.DECRYPT_MODE, symKey, params);
  const updated = await cipher.update({ data: payload });
  const finalOutput = await cipher.doFinal(null);
  if (finalOutput === null || finalOutput.data.length === 0) {
    return updated.data;
  }
  return concatBytes(updated.data, finalOutput.data);
}

function createGcmParams(nonce: Uint8Array, tag: Uint8Array): cryptoFramework.GcmParamsSpec {
  return {
    algName: 'GcmParamsSpec',
    iv: { data: nonce },
    aad: { data: new Uint8Array() },
    authTag: { data: tag },
  };
}

function splitCiphertextAndTag(output: Uint8Array, authTag: Uint8Array): EncryptedPayloadParts {
  if (authTag.length > 0) {
    return {
      ciphertext: output,
      tag: authTag,
    };
  }
  if (output.length <= GCM_TAG_BYTES) {
    throw new Error('本地加密存储输出无效。');
  }
  return {
    ciphertext: output.slice(0, output.length - GCM_TAG_BYTES),
    tag: output.slice(output.length - GCM_TAG_BYTES),
  };
}

function prioritizedCandidates(preferredTransformation: string): CipherCandidate[] {
  const candidates: CipherCandidate[] = [];
  if (preferredTransformation.length > 0) {
    for (let index = 0; index < CIPHER_CANDIDATES.length; index += 1) {
      if (CIPHER_CANDIDATES[index].transformation === preferredTransformation) {
        candidates.push(CIPHER_CANDIDATES[index]);
      }
    }
  }
  for (let index = 0; index < CIPHER_CANDIDATES.length; index += 1) {
    if (!hasCandidate(candidates, CIPHER_CANDIDATES[index])) {
      candidates.push(CIPHER_CANDIDATES[index]);
    }
  }
  return candidates;
}

function hasCandidate(candidates: CipherCandidate[], candidate: CipherCandidate): boolean {
  return candidates.some((item: CipherCandidate): boolean => {
    return item.keyAlg === candidate.keyAlg && item.transformation === candidate.transformation;
  });
}

function concatBytes(left: Uint8Array, right: Uint8Array): Uint8Array {
  const output = new Uint8Array(left.length + right.length);
  output.set(left, 0);
  output.set(right, left.length);
  return output;
}

function formatThrownError(error: Object): string {
  const record = error as Record<string, Object>;
  const code = record['code'] === undefined ? '' : `code=${record['code']} `;
  const message = (error as Error).message;
  return `${code}${message ?? error}`.trim();
}

function randomBytes(length: number): Uint8Array {
  return cryptoFramework.createRandom().generateRandomSync(length).data;
}

function base64Encode(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let output = '';
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index];
    const second = index + 1 < bytes.length ? bytes[index + 1] : 0;
    const third = index + 2 < bytes.length ? bytes[index + 2] : 0;
    const triple = (first << 16) | (second << 8) | third;
    output += alphabet.charAt((triple >> 18) & 0x3f);
    output += alphabet.charAt((triple >> 12) & 0x3f);
    output += index + 1 < bytes.length ? alphabet.charAt((triple >> 6) & 0x3f) : '=';
    output += index + 2 < bytes.length ? alphabet.charAt(triple & 0x3f) : '=';
  }
  return output.replace(/=/g, '');
}

function base64Decode(value: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const normalized = value.split('-').join('+').split('_').join('/');
  const padded = normalized + '==='.slice((normalized.length + 3) % 4);
  let bytes: number[] = [];
  for (let index = 0; index < padded.length; index += 4) {
    const first = alphabet.indexOf(padded.charAt(index));
    const second = alphabet.indexOf(padded.charAt(index + 1));
    const thirdChar = padded.charAt(index + 2);
    const fourthChar = padded.charAt(index + 3);
    const third = thirdChar === '=' ? 0 : alphabet.indexOf(thirdChar);
    const fourth = fourthChar === '=' ? 0 : alphabet.indexOf(fourthChar);
    const triple = (first << 18) | (second << 12) | (third << 6) | fourth;
    bytes = bytes.concat([(triple >> 16) & 0xff]);
    if (thirdChar !== '=') {
      bytes = bytes.concat([(triple >> 8) & 0xff]);
    }
    if (fourthChar !== '=') {
      bytes = bytes.concat([triple & 0xff]);
    }
  }
  return new Uint8Array(bytes);
}

function utf8Bytes(value: string): Uint8Array {
  const bytes: number[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6));
      bytes.push(0x80 | (code & 0x3f));
    } else {
      bytes.push(0xe0 | (code >> 12));
      bytes.push(0x80 | ((code >> 6) & 0x3f));
      bytes.push(0x80 | (code & 0x3f));
    }
  }
  return new Uint8Array(bytes);
}

function utf8String(bytes: Uint8Array): string {
  let output = '';
  for (let index = 0; index < bytes.length;) {
    const first = bytes[index];
    if (first < 0x80) {
      output += String.fromCharCode(first);
      index += 1;
    } else if ((first & 0xe0) === 0xc0) {
      const second = bytes[index + 1];
      output += String.fromCharCode(((first & 0x1f) << 6) | (second & 0x3f));
      index += 2;
    } else {
      const second = bytes[index + 1];
      const third = bytes[index + 2];
      output += String.fromCharCode(((first & 0x0f) << 12) | ((second & 0x3f) << 6) | (third & 0x3f));
      index += 3;
    }
  }
  return output;
}

interface WrappedLocalKey {
  nonce: string;
  payload: string;
}

// HUKS GCM 加密返回 ciphertext || tag，解密时 tag 通过参数单独提供。
async function cryptLocalKey(input: Uint8Array, nonce: Uint8Array, encrypt: boolean): Promise<Uint8Array> {
  const properties: huks.HuksParam[] = [
    { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
    { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
    { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: encrypt ?
      huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT : huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT },
    { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
    { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
    { tag: huks.HuksTag.HUKS_TAG_NONCE, value: nonce },
    { tag: huks.HuksTag.HUKS_TAG_ASSOCIATED_DATA, value: new Uint8Array([50, 102, 97]) },
  ];
  if (!encrypt) {
    properties.push({ tag: huks.HuksTag.HUKS_TAG_AE_TAG, value: input.slice(input.length - GCM_TAG_BYTES) });
  }
  const session = await huks.initSession(HUKS_KEY_ALIAS, { properties });
  try {
    const result = await huks.finishSession(session.handle, {
      properties,
      inData: encrypt ? input : input.slice(0, input.length - GCM_TAG_BYTES),
    });
    if (result.outData === undefined || result.outData.length !== (encrypt ? 48 : 32)) {
      throw new Error('HUKS 本地密钥保护结果无效。');
    }
    return result.outData;
  } catch (error) {
    try {
      await huks.abortSession(session.handle, { properties: [] });
    } catch (_) {
      // finishSession 可能已释放会话，保留最初的失败原因。
    }
    const cause = error as Record<string, Object>;
    throw new Error(`HUKS ${encrypt ? '加密' : '解密'}失败：${cause['code'] ?? ''} ${(error as Error).message ?? ''}`.trim());
  }
}
