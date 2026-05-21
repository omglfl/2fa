import { cryptoFramework } from '@kit.CryptoArchitectureKit';

interface EncryptedWebDavSyncDocument {
  format: string;
  version: number;
  created_at: string;
  kdf: EncryptedWebDavKdf;
  cipher: EncryptedWebDavCipher;
  payload: string;
}

interface EncryptedWebDavKdf {
  name: string;
  iterations: number;
  salt: string;
}

interface EncryptedWebDavCipher {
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

type CryptoStepReporter = (message: string) => void;

const CIPHER_NAME = 'AES-256-GCM';
const CIPHER_CANDIDATES: CipherCandidate[] = [
  { keyAlg: 'AES256', transformation: 'AES256|GCM|PKCS7' },
  { keyAlg: 'AES256', transformation: 'AES256|GCM|NoPadding' },
  { keyAlg: 'AES256', transformation: 'AES256|GCM|PKCS5' },
  { keyAlg: 'AES', transformation: 'AES|GCM|PKCS7' },
  { keyAlg: 'AES', transformation: 'AES|GCM|NoPadding' },
  { keyAlg: 'AES', transformation: 'AES|GCM|PKCS5' },
];
const FORMAT = 'com.liaofl.2fa.webdav-sync';
const GCM_TAG_BYTES = 16;
const KDF_ITERATIONS = 600000;
const KDF_NAME = 'PBKDF2-HMAC-SHA256';
const KDF_SPEC_NAME = 'PBKDF2';
const KDF_TRANSFORMATION = 'PBKDF2|SHA256';
const MIN_PASSWORD_LENGTH = 8;
const NONCE_BYTES = 12;
const SALT_BYTES = 16;
const VERSION = 1;

export class WebDavSyncCrypto {
  static async encrypt(plainText: string, password: string): Promise<string> {
    validatePassword(password);
    const salt = randomBytes(SALT_BYTES);
    const nonce = randomBytes(NONCE_BYTES);
    const key = await deriveKey(password, salt);
    const encrypted = await encryptPayloadWithFallback(utf8Bytes(plainText), key, nonce);

    const document: EncryptedWebDavSyncDocument = {
      format: FORMAT,
      version: VERSION,
      created_at: new Date().toISOString(),
      kdf: {
        name: KDF_NAME,
        iterations: KDF_ITERATIONS,
        salt: base64Encode(salt),
      },
      cipher: {
        name: CIPHER_NAME,
        nonce: base64Encode(nonce),
        tag: base64Encode(encrypted.tag),
        transformation: encrypted.transformation,
      },
      payload: base64Encode(encrypted.ciphertext),
    };
    return JSON.stringify(document, null, 2);
  }

  static async decrypt(
    encryptedText: string,
    password: string,
    reportStep: CryptoStepReporter = (_message: string): void => {},
  ): Promise<string> {
    validatePassword(password);
    const root = JSON.parse(encryptedText) as Record<string, Object>;
    if (`${root['format'] ?? ''}` !== FORMAT) {
      throw new Error('WebDAV 同步备份格式不受支持。');
    }
    if (Number.parseInt(`${root['version'] ?? 0}`, 10) !== VERSION) {
      throw new Error('WebDAV 同步备份版本不受支持。');
    }
    const kdf = root['kdf'] as Record<string, Object>;
    const cipherInfo = root['cipher'] as Record<string, Object>;
    if (`${kdf['name'] ?? ''}` !== KDF_NAME ||
      Number.parseInt(`${kdf['iterations'] ?? 0}`, 10) !== KDF_ITERATIONS) {
      throw new Error('WebDAV 同步备份 KDF 参数不受支持。');
    }
    if (`${cipherInfo['name'] ?? ''}` !== CIPHER_NAME) {
      throw new Error('WebDAV 同步备份加密算法不受支持。');
    }

    const key = await deriveKey(password, base64Decode(`${kdf['salt'] ?? ''}`), reportStep);
    reportStep(`步骤4 提示：PBKDF2 派生密钥长度 ${key.length} 字节。`);
    const decrypted = await decryptPayloadWithFallback(
      base64Decode(`${root['payload'] ?? ''}`),
      base64Decode(`${cipherInfo['tag'] ?? ''}`),
      key,
      base64Decode(`${cipherInfo['nonce'] ?? ''}`),
      `${cipherInfo['transformation'] ?? ''}`,
      reportStep,
    );
    return utf8String(decrypted);
  }
}

function validatePassword(password: string): void {
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new Error('同步加密密码至少需要 8 个字符。');
  }
}

async function deriveKey(
  password: string,
  salt: Uint8Array,
  reportStep: CryptoStepReporter = (_message: string): void => {},
): Promise<Uint8Array> {
  reportStep(`步骤4.KDF 指令：创建 ${KDF_TRANSFORMATION} 上下文。`);
  const kdf = cryptoFramework.createKdf(KDF_TRANSFORMATION);
  reportStep(`步骤4.KDF 提示：上下文创建成功，salt 长度 ${salt.length} 字节，迭代 ${KDF_ITERATIONS} 次。`);
  const spec: cryptoFramework.PBKDF2Spec = {
    algName: KDF_SPEC_NAME,
    password,
    salt,
    iterations: KDF_ITERATIONS,
    keySize: 32,
  };
  reportStep('步骤4.KDF 指令：执行 PBKDF2-HMAC-SHA256 派生。');
  const key = await kdf.generateSecret(spec);
  reportStep(`步骤4.KDF 提示：派生成功，输出 ${key.data.length} 字节。`);
  return key.data;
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
  throw new Error(lastError.length > 0 ? `WebDAV 同步备份加密失败：${lastError}` : 'WebDAV 同步备份加密失败。');
}

async function decryptPayloadWithFallback(
  ciphertext: Uint8Array,
  tag: Uint8Array,
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  preferredTransformation: string,
  reportStep: CryptoStepReporter,
): Promise<Uint8Array> {
  const candidates = prioritizedCandidates(preferredTransformation);
  let lastError = '';
  for (let index = 0; index < candidates.length; index += 1) {
    const candidate = candidates[index];
    let symKey: cryptoFramework.SymKey | null = null;
    reportStep(`步骤4.${index + 1} 指令：尝试 ${candidate.keyAlg}/${candidate.transformation}。`);
    try {
      symKey = await cryptoFramework.createSymKeyGenerator(candidate.keyAlg).convertKey({ data: keyBytes });
      const decrypted = await decryptPayload(candidate.transformation, ciphertext, tag, symKey, nonce);
      reportStep(`步骤4.${index + 1} 提示：${candidate.keyAlg}/${candidate.transformation} 解密成功。`);
      return decrypted;
    } catch (error) {
      lastError = `${candidate.keyAlg}/${candidate.transformation}: ${formatThrownError(error)}`;
      reportStep(`步骤4.${index + 1} 提示：失败：${lastError}`);
    } finally {
      if (symKey !== null) {
        symKey.clearMem();
      }
    }
  }
  throw new Error(lastError.length > 0 ? `WebDAV 同步备份密码错误，或文件已损坏：${lastError}` : 'WebDAV 同步备份解密失败。');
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
    throw new Error('WebDAV 同步备份加密输出无效。');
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
