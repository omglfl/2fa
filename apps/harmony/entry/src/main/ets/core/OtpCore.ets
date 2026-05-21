import { OtpAlgorithm, OtpDisplayAccount, OtpType } from '../model/OtpModels';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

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
  const type = account.type === OtpType.HOTP ? 'hotp' : account.type === OtpType.STEAM ? 'steam' : 'totp';
  const label = encodeURIComponent(`${account.issuer}:${account.accountName}`);
  const params: string[] = [
    `secret=${encodeURIComponent(normalizeSecret(account.secretBase32))}`,
    `issuer=${encodeURIComponent(account.issuer)}`,
  ];
  if (account.algorithm !== OtpAlgorithm.SHA1) {
    params.push(`algorithm=${account.algorithm}`);
  }
  if (account.digits !== 6 || account.type === OtpType.STEAM) {
    params.push(`digits=${account.digits}`);
  }
  if (account.type === OtpType.HOTP) {
    params.push(`counter=${account.counter}`);
  } else if (account.periodSeconds !== 30) {
    params.push(`period=${account.periodSeconds}`);
  }
  return `otpauth://${type}/${label}?${params.join('&')}`;
}

export function parseOtpAuthUri(uriText: string): OtpDisplayAccount {
  const trimmed = uriText.trim();
  if (!trimmed.toLowerCase().startsWith('otpauth://')) {
    throw new Error('只支持 otpauth:// URI。');
  }

  const withoutScheme = trimmed.substring('otpauth://'.length);
  const pathStart = withoutScheme.indexOf('/');
  const queryStart = withoutScheme.indexOf('?');
  if (pathStart < 0 || queryStart < 0 || queryStart <= pathStart + 1) {
    throw new Error('URI 格式不合法。');
  }

  const typeText = withoutScheme.substring(0, pathStart).toLowerCase();
  let type = OtpType.TOTP;
  if (typeText === 'hotp') {
    type = OtpType.HOTP;
  } else if (typeText === 'steam') {
    type = OtpType.STEAM;
  } else if (typeText !== 'totp') {
    throw new Error('当前只支持 TOTP、HOTP 和 Steam。');
  }
  const label = decodeURIComponent(withoutScheme.substring(pathStart + 1, queryStart));
  const query = parseQuery(withoutScheme.substring(queryStart + 1));
  const secret = normalizeSecret(query.get('secret') ?? '');
  if (secret.length === 0) {
    throw new Error('URI 缺少 secret 参数。');
  }
  decodeBase32(secret);

  const separatorIndex = label.indexOf(':');
  const labelIssuer = separatorIndex >= 0 ? label.substring(0, separatorIndex).trim() : '';
  const labelAccount = separatorIndex >= 0 ? label.substring(separatorIndex + 1).trim() : label.trim();
  const queryIssuer = query.get('issuer');
  const issuer = ((queryIssuer ?? labelIssuer) || labelAccount).trim();
  const accountName = labelAccount.trim();
  if (issuer.length === 0) {
    throw new Error('缺少 issuer。');
  }
  if (accountName.length === 0) {
    throw new Error('缺少账号 label。');
  }
  if (type === OtpType.HOTP && !query.has('counter')) {
    throw new Error('HOTP URI 缺少 counter 参数。');
  }
  if (type === OtpType.HOTP) {
    const counterValue = Number.parseInt(query.get('counter') ?? '', 10);
    if (!Number.isFinite(counterValue) || counterValue < 0) {
      throw new Error('HOTP counter 必须是非负整数。');
    }
  }

  return createOtpAccount({
    issuer,
    accountName,
    secretBase32: secret,
    type,
    algorithm: parseAlgorithm(query.get('algorithm')),
    digits: type === OtpType.STEAM ? 5 : parseNumber(query.get('digits'), 6),
    periodSeconds: parseNumber(query.get('period'), 30),
    counter: type === OtpType.HOTP ? parseNumber(query.get('counter'), 0) : 0,
  });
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
  const secret = decodeBase32(account.secretBase32);
  if (account.type === OtpType.HOTP) {
    return hotp(secret, account.counter, account.digits, account.algorithm);
  }
  const counter = Math.floor(epochSeconds / account.periodSeconds);
  if (account.type === OtpType.STEAM) {
    return steamOtp(secret, counter);
  }
  return hotp(secret, counter, account.digits, account.algorithm);
}

export function secondsRemaining(account: OtpDisplayAccount, epochSeconds: number): number {
  if (account.type === OtpType.HOTP) {
    return account.periodSeconds;
  }
  const elapsed = epochSeconds % account.periodSeconds;
  return elapsed === 0 ? account.periodSeconds : account.periodSeconds - elapsed;
}

function parseQuery(rawQuery: string): Map<string, string> {
  const result = new Map<string, string>();
  rawQuery.split('&').forEach((part: string) => {
    const index = part.indexOf('=');
    if (index > 0) {
      result.set(
        decodeURIComponent(part.substring(0, index)).trim().toLowerCase(),
        decodeURIComponent(part.substring(index + 1)),
      );
    }
  });
  return result;
}

function parseAlgorithm(value: string | undefined): OtpAlgorithm {
  const normalized = (value ?? 'SHA1').trim().toUpperCase();
  if (normalized === OtpAlgorithm.SHA1) {
    return OtpAlgorithm.SHA1;
  }
  if (normalized === OtpAlgorithm.SHA256) {
    return OtpAlgorithm.SHA256;
  }
  if (normalized === OtpAlgorithm.SHA512) {
    return OtpAlgorithm.SHA512;
  }
  throw new Error('只支持 SHA1、SHA256、SHA512。');
}

function parseNumber(value: string | undefined, fallback: number): number {
  if (value === undefined || value.trim().length === 0) {
    return fallback;
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  return parsed;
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

function hotp(secret: number[], counter: number, digits: number, algorithm: OtpAlgorithm): string {
  let digest: number[] = [];
  if (algorithm === OtpAlgorithm.SHA1) {
    digest = hmacSha1(secret, counterToBytes(counter));
  } else if (algorithm === OtpAlgorithm.SHA256) {
    digest = hmacSha256(secret, counterToBytes(counter));
  } else {
    throw new Error('Harmony 当前批次暂不支持 SHA512，本地加密模块接入后补齐。');
  }
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  const modulo = Math.pow(10, digits);
  return (binary % modulo).toString().padStart(digits, '0');
}

function steamOtp(secret: number[], counter: number): string {
  const digest = hmacSha1(secret, counterToBytes(counter));
  const offset = digest[digest.length - 1] & 0x0f;
  let codePoint = ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  let output = '';
  for (let index = 0; index < 5; index += 1) {
    output += STEAM_ALPHABET.charAt(codePoint % STEAM_ALPHABET.length);
    codePoint = Math.floor(codePoint / STEAM_ALPHABET.length);
  }
  return output;
}

function counterToBytes(counter: number): number[] {
  const bytes = new Array<number>(8).fill(0);
  let value = Math.floor(counter);
  for (let index = 7; index >= 0; index -= 1) {
    bytes[index] = value & 0xff;
    value = Math.floor(value / 256);
  }
  return bytes;
}

function hmacSha1(key: number[], message: number[]): number[] {
  const blockSize = 64;
  let normalizedKey = key.slice();
  if (normalizedKey.length > blockSize) {
    normalizedKey = sha1(normalizedKey);
  }
  while (normalizedKey.length < blockSize) {
    normalizedKey.push(0);
  }
  const outerPad: number[] = [];
  const innerPad: number[] = [];
  for (let index = 0; index < blockSize; index += 1) {
    outerPad.push(normalizedKey[index] ^ 0x5c);
    innerPad.push(normalizedKey[index] ^ 0x36);
  }
  return sha1(outerPad.concat(sha1(innerPad.concat(message))));
}

function hmacSha256(key: number[], message: number[]): number[] {
  const blockSize = 64;
  let normalizedKey = key.slice();
  if (normalizedKey.length > blockSize) {
    normalizedKey = sha256(normalizedKey);
  }
  while (normalizedKey.length < blockSize) {
    normalizedKey.push(0);
  }
  const outerPad: number[] = [];
  const innerPad: number[] = [];
  for (let index = 0; index < blockSize; index += 1) {
    outerPad.push(normalizedKey[index] ^ 0x5c);
    innerPad.push(normalizedKey[index] ^ 0x36);
  }
  return sha256(outerPad.concat(sha256(innerPad.concat(message))));
}

function sha1(bytes: number[]): number[] {
  const message = bytes.slice();
  const bitLength = message.length * 8;
  message.push(0x80);
  while ((message.length % 64) !== 56) {
    message.push(0);
  }
  for (let index = 7; index >= 0; index -= 1) {
    message.push(Math.floor(bitLength / Math.pow(256, index)) & 0xff);
  }

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  for (let chunk = 0; chunk < message.length; chunk += 64) {
    const words: number[] = new Array<number>(80).fill(0);
    for (let index = 0; index < 16; index += 1) {
      const base = chunk + index * 4;
      words[index] = ((message[base] << 24) |
        (message[base + 1] << 16) |
        (message[base + 2] << 8) |
        message[base + 3]) >>> 0;
    }
    for (let index = 16; index < 80; index += 1) {
      words[index] = rotateLeft(words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16], 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let index = 0; index < 80; index += 1) {
      let f = 0;
      let k = 0;
      if (index < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5a827999;
      } else if (index < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (index < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotateLeft(a, 5) + f + e + k + words[index]) >>> 0;
      e = d;
      d = c;
      c = rotateLeft(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  return wordToBytes(h0)
    .concat(wordToBytes(h1))
    .concat(wordToBytes(h2))
    .concat(wordToBytes(h3))
    .concat(wordToBytes(h4));
}

function rotateLeft(value: number, shift: number): number {
  return ((value << shift) | (value >>> (32 - shift))) >>> 0;
}

function sha256(bytes: number[]): number[] {
  const constants = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const message = bytes.slice();
  const bitLength = message.length * 8;
  message.push(0x80);
  while ((message.length % 64) !== 56) {
    message.push(0);
  }
  for (let index = 7; index >= 0; index -= 1) {
    message.push(Math.floor(bitLength / Math.pow(256, index)) & 0xff);
  }

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  for (let chunk = 0; chunk < message.length; chunk += 64) {
    const words: number[] = new Array<number>(64).fill(0);
    for (let index = 0; index < 16; index += 1) {
      const base = chunk + index * 4;
      words[index] = ((message[base] << 24) |
        (message[base + 1] << 16) |
        (message[base + 2] << 8) |
        message[base + 3]) >>> 0;
    }
    for (let index = 16; index < 64; index += 1) {
      const s0 = rotateRight(words[index - 15], 7) ^ rotateRight(words[index - 15], 18) ^ (words[index - 15] >>> 3);
      const s1 = rotateRight(words[index - 2], 17) ^ rotateRight(words[index - 2], 19) ^ (words[index - 2] >>> 10);
      words[index] = (words[index - 16] + s0 + words[index - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let index = 0; index < 64; index += 1) {
      const s1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
      const ch = (e & f) ^ ((~e) & g);
      const temp1 = (h + s1 + ch + constants[index] + words[index]) >>> 0;
      const s0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return wordToBytes(h0)
    .concat(wordToBytes(h1))
    .concat(wordToBytes(h2))
    .concat(wordToBytes(h3))
    .concat(wordToBytes(h4))
    .concat(wordToBytes(h5))
    .concat(wordToBytes(h6))
    .concat(wordToBytes(h7));
}

function rotateRight(value: number, shift: number): number {
  return ((value >>> shift) | (value << (32 - shift))) >>> 0;
}

function wordToBytes(value: number): number[] {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}
