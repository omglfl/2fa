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
  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new Error('数字参数不合法。');
  }
  return Number.parseInt(trimmed, 10);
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
    digest = hmacSha512(secret, counterToBytes(counter));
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

function hmacSha512(key: number[], message: number[]): number[] {
  const blockSize = 128;
  let normalizedKey = key.slice();
  if (normalizedKey.length > blockSize) {
    normalizedKey = sha512(normalizedKey);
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
  return sha512(outerPad.concat(sha512(innerPad.concat(message))));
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

function sha512(bytes: number[]): number[] {
  const constants: bigint[] = [
    BigInt('0x428a2f98d728ae22'), BigInt('0x7137449123ef65cd'), BigInt('0xb5c0fbcfec4d3b2f'),
    BigInt('0xe9b5dba58189dbbc'), BigInt('0x3956c25bf348b538'), BigInt('0x59f111f1b605d019'),
    BigInt('0x923f82a4af194f9b'), BigInt('0xab1c5ed5da6d8118'), BigInt('0xd807aa98a3030242'),
    BigInt('0x12835b0145706fbe'), BigInt('0x243185be4ee4b28c'), BigInt('0x550c7dc3d5ffb4e2'),
    BigInt('0x72be5d74f27b896f'), BigInt('0x80deb1fe3b1696b1'), BigInt('0x9bdc06a725c71235'),
    BigInt('0xc19bf174cf692694'), BigInt('0xe49b69c19ef14ad2'), BigInt('0xefbe4786384f25e3'),
    BigInt('0x0fc19dc68b8cd5b5'), BigInt('0x240ca1cc77ac9c65'), BigInt('0x2de92c6f592b0275'),
    BigInt('0x4a7484aa6ea6e483'), BigInt('0x5cb0a9dcbd41fbd4'), BigInt('0x76f988da831153b5'),
    BigInt('0x983e5152ee66dfab'), BigInt('0xa831c66d2db43210'), BigInt('0xb00327c898fb213f'),
    BigInt('0xbf597fc7beef0ee4'), BigInt('0xc6e00bf33da88fc2'), BigInt('0xd5a79147930aa725'),
    BigInt('0x06ca6351e003826f'), BigInt('0x142929670a0e6e70'), BigInt('0x27b70a8546d22ffc'),
    BigInt('0x2e1b21385c26c926'), BigInt('0x4d2c6dfc5ac42aed'), BigInt('0x53380d139d95b3df'),
    BigInt('0x650a73548baf63de'), BigInt('0x766a0abb3c77b2a8'), BigInt('0x81c2c92e47edaee6'),
    BigInt('0x92722c851482353b'), BigInt('0xa2bfe8a14cf10364'), BigInt('0xa81a664bbc423001'),
    BigInt('0xc24b8b70d0f89791'), BigInt('0xc76c51a30654be30'), BigInt('0xd192e819d6ef5218'),
    BigInt('0xd69906245565a910'), BigInt('0xf40e35855771202a'), BigInt('0x106aa07032bbd1b8'),
    BigInt('0x19a4c116b8d2d0c8'), BigInt('0x1e376c085141ab53'), BigInt('0x2748774cdf8eeb99'),
    BigInt('0x34b0bcb5e19b48a8'), BigInt('0x391c0cb3c5c95a63'), BigInt('0x4ed8aa4ae3418acb'),
    BigInt('0x5b9cca4f7763e373'), BigInt('0x682e6ff3d6b2b8a3'), BigInt('0x748f82ee5defb2fc'),
    BigInt('0x78a5636f43172f60'), BigInt('0x84c87814a1f0ab72'), BigInt('0x8cc702081a6439ec'),
    BigInt('0x90befffa23631e28'), BigInt('0xa4506cebde82bde9'), BigInt('0xbef9a3f7b2c67915'),
    BigInt('0xc67178f2e372532b'), BigInt('0xca273eceea26619c'), BigInt('0xd186b8c721c0c207'),
    BigInt('0xeada7dd6cde0eb1e'), BigInt('0xf57d4f7fee6ed178'), BigInt('0x06f067aa72176fba'),
    BigInt('0x0a637dc5a2c898a6'), BigInt('0x113f9804bef90dae'), BigInt('0x1b710b35131c471b'),
    BigInt('0x28db77f523047d84'), BigInt('0x32caab7b40c72493'), BigInt('0x3c9ebe0a15c9bebc'),
    BigInt('0x431d67c49c100d4c'), BigInt('0x4cc5d4becb3e42b6'), BigInt('0x597f299cfc657e2a'),
    BigInt('0x5fcb6fab3ad6faec'), BigInt('0x6c44198c4a475817'),
  ];
  const message = bytes.slice();
  const bitLength = BigInt(message.length) * BigInt(8);
  message.push(0x80);
  while ((message.length % 128) !== 112) {
    message.push(0);
  }
  for (let index = 15; index >= 0; index -= 1) {
    message.push(Number((bitLength >> BigInt(index * 8)) & BigInt(0xff)));
  }

  let h0 = BigInt('0x6a09e667f3bcc908');
  let h1 = BigInt('0xbb67ae8584caa73b');
  let h2 = BigInt('0x3c6ef372fe94f82b');
  let h3 = BigInt('0xa54ff53a5f1d36f1');
  let h4 = BigInt('0x510e527fade682d1');
  let h5 = BigInt('0x9b05688c2b3e6c1f');
  let h6 = BigInt('0x1f83d9abfb41bd6b');
  let h7 = BigInt('0x5be0cd19137e2179');

  for (let chunk = 0; chunk < message.length; chunk += 128) {
    const words: bigint[] = new Array<bigint>(80).fill(BigInt(0));
    for (let index = 0; index < 16; index += 1) {
      const base = chunk + index * 8;
      let word = BigInt(0);
      for (let byteIndex = 0; byteIndex < 8; byteIndex += 1) {
        word = ((word << BigInt(8)) | BigInt(message[base + byteIndex] & 0xff)) & SHA512_MASK;
      }
      words[index] = word;
    }
    for (let index = 16; index < 80; index += 1) {
      const s0 = rotateRight64(words[index - 15], 1) ^ rotateRight64(words[index - 15], 8) ^ (words[index - 15] >> BigInt(7));
      const s1 = rotateRight64(words[index - 2], 19) ^ rotateRight64(words[index - 2], 61) ^ (words[index - 2] >> BigInt(6));
      words[index] = (words[index - 16] + s0 + words[index - 7] + s1) & SHA512_MASK;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let index = 0; index < 80; index += 1) {
      const s1 = rotateRight64(e, 14) ^ rotateRight64(e, 18) ^ rotateRight64(e, 41);
      const ch = (e & f) ^ ((~e) & g);
      const temp1 = (h + s1 + ch + constants[index] + words[index]) & SHA512_MASK;
      const s0 = rotateRight64(a, 28) ^ rotateRight64(a, 34) ^ rotateRight64(a, 39);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) & SHA512_MASK;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) & SHA512_MASK;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & SHA512_MASK;
    }

    h0 = (h0 + a) & SHA512_MASK;
    h1 = (h1 + b) & SHA512_MASK;
    h2 = (h2 + c) & SHA512_MASK;
    h3 = (h3 + d) & SHA512_MASK;
    h4 = (h4 + e) & SHA512_MASK;
    h5 = (h5 + f) & SHA512_MASK;
    h6 = (h6 + g) & SHA512_MASK;
    h7 = (h7 + h) & SHA512_MASK;
  }

  return word64ToBytes(h0)
    .concat(word64ToBytes(h1))
    .concat(word64ToBytes(h2))
    .concat(word64ToBytes(h3))
    .concat(word64ToBytes(h4))
    .concat(word64ToBytes(h5))
    .concat(word64ToBytes(h6))
    .concat(word64ToBytes(h7));
}

const SHA512_MASK = BigInt('0xffffffffffffffff');

function rotateRight64(value: bigint, shift: number): bigint {
  const right = value >> BigInt(shift);
  const left = (value << BigInt(64 - shift)) & SHA512_MASK;
  return (right | left) & SHA512_MASK;
}

function word64ToBytes(value: bigint): number[] {
  const bytes: number[] = [];
  for (let index = 7; index >= 0; index -= 1) {
    bytes.push(Number((value >> BigInt(index * 8)) & BigInt(0xff)));
  }
  return bytes;
}

function wordToBytes(value: number): number[] {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}
