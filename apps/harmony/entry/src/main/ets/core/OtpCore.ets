import { OtpAlgorithm, OtpDisplayAccount, OtpType } from '../model/OtpModels';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

export function normalizeSecret(secret: string): string {
  return secret.trim().replace(/\s/g, '').replace(/-/g, '').replace(/=/g, '').toUpperCase();
}

export function decodeBase32(secret: string): number[] {
  const normalized = normalizeSecret(secret);
  if (normalized.length === 0) {
    throw new Error('密钥不能为空。');
  }

  const output: number[] = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (let index = 0; index < normalized.length; index += 1) {
    const alphabetIndex = BASE32_ALPHABET.indexOf(normalized.charAt(index));
    if (alphabetIndex < 0) {
      throw new Error(`密钥包含非法 Base32 字符：${normalized.charAt(index)}`);
    }
    buffer = (buffer << 5) | alphabetIndex;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      output.push((buffer >> (bitsLeft - 8)) & 0xff);
      bitsLeft -= 8;
    }
  }
  if (output.length === 0) {
    throw new Error('密钥无效。');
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
    throw new Error('只支持 otpauth:// 链接。');
  }

  const withoutScheme = trimmed.substring('otpauth://'.length);
  const pathStart = withoutScheme.indexOf('/');
  const queryStart = withoutScheme.indexOf('?');
  if (pathStart < 0 || queryStart < 0 || queryStart <= pathStart + 1) {
    throw new Error('otpauth 链接格式不完整。');
  }

  const typeText = withoutScheme.substring(0, pathStart).toLowerCase();
  const type = typeText === 'hotp' ? OtpType.HOTP : typeText === 'steam' ? OtpType.STEAM : OtpType.TOTP;
  const label = decodeURIComponent(withoutScheme.substring(pathStart + 1, queryStart));
  const query = parseQuery(withoutScheme.substring(queryStart + 1));
  const secret = normalizeSecret(query.get('secret') ?? '');
  decodeBase32(secret);

  const separatorIndex = label.indexOf(':');
  const labelIssuer = separatorIndex >= 0 ? label.substring(0, separatorIndex).trim() : '';
  const labelAccount = separatorIndex >= 0 ? label.substring(separatorIndex + 1).trim() : label.trim();
  const queryIssuer = query.get('issuer');
  const issuer = ((queryIssuer ?? labelIssuer) || labelAccount).trim();
  const accountName = labelAccount.trim();
  if (issuer.length === 0 || accountName.length === 0) {
    throw new Error('发行方和账号名称不能为空。');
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
  if (normalized === OtpAlgorithm.SHA256) {
    return OtpAlgorithm.SHA256;
  }
  if (normalized === OtpAlgorithm.SHA512) {
    return OtpAlgorithm.SHA512;
  }
  return OtpAlgorithm.SHA1;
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
    throw new Error('发行方不能为空。');
  }
  if (accountName.trim().length === 0) {
    throw new Error('账号不能为空。');
  }
  if (type === OtpType.STEAM) {
    if (digits !== 5) {
      throw new Error('Steam 验证码必须是 5 位。');
    }
  } else if (digits < 6 || digits > 8) {
    throw new Error('验证码位数必须是 6 到 8 位。');
  }
  if (periodSeconds < 10) {
    throw new Error('刷新周期不能小于 10 秒。');
  }
  if (counter < 0) {
    throw new Error('HOTP 计数器不能小于 0。');
  }
}

function hotp(secret: number[], counter: number, digits: number, algorithm: OtpAlgorithm): string {
  if (algorithm !== OtpAlgorithm.SHA1) {
    throw new Error('Harmony 当前批次暂只支持 SHA1，SHA256/SHA512 将在加密模块接入后补齐。');
  }
  const digest = hmacSha1(secret, counterToBytes(counter));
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

function wordToBytes(value: number): number[] {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}
