import { createOtpAccount } from './OtpCore';
import { OtpAlgorithm, OtpDisplayAccount, OtpType } from '../model/OtpModels';

interface ProtoTag {
  fieldNumber: number;
  wireType: number;
}

interface LabelParts {
  issuer: string;
  accountName: string;
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const WIRE_VARINT = 0;
const WIRE_64_BIT = 1;
const WIRE_LENGTH_DELIMITED = 2;
const WIRE_32_BIT = 5;

export function parseGoogleAuthenticatorMigrationUri(value: string): OtpDisplayAccount[] {
  const trimmed = value.trim();
  if (!trimmed.toLowerCase().startsWith('otpauth-migration://')) {
    throw new Error('不是 Google Authenticator 迁移二维码。');
  }
  const withoutScheme = trimmed.substring('otpauth-migration://'.length);
  const queryStart = withoutScheme.indexOf('?');
  const host = queryStart >= 0 ? withoutScheme.substring(0, queryStart).toLowerCase() : withoutScheme.toLowerCase();
  if (host !== 'offline') {
    throw new Error('不支持的 Google Authenticator 迁移地址。');
  }
  const query = queryStart >= 0 ? parseQuery(withoutScheme.substring(queryStart + 1)) : new Map<string, string>();
  const data = query.get('data') ?? '';
  if (data.trim().length === 0) {
    throw new Error('Google Authenticator 迁移二维码缺少 data。');
  }
  const accounts = readMigrationPayload(base64Decode(decodeURIComponent(data).replace(/\s/g, '+').trim()));
  if (accounts.length === 0) {
    throw new Error('Google Authenticator 迁移二维码没有账号。');
  }
  return accounts;
}

function parseQuery(rawQuery: string): Map<string, string> {
  const result = new Map<string, string>();
  rawQuery.split('&').forEach((part: string) => {
    const separatorIndex = part.indexOf('=');
    if (separatorIndex > 0) {
      result.set(part.substring(0, separatorIndex).toLowerCase(), part.substring(separatorIndex + 1));
    }
  });
  return result;
}

function readMigrationPayload(payload: Uint8Array): OtpDisplayAccount[] {
  const reader = new ProtoReader(payload);
  const accounts: OtpDisplayAccount[] = [];
  while (reader.hasRemaining()) {
    const tag = reader.readTag();
    if (tag.fieldNumber === 1 && tag.wireType === WIRE_LENGTH_DELIMITED) {
      accounts.push(readOtpParameters(reader.readLengthDelimited()));
    } else {
      reader.skip(tag.wireType);
    }
  }
  return accounts;
}

function readOtpParameters(bytes: Uint8Array): OtpDisplayAccount {
  const reader = new ProtoReader(bytes);
  let secret = new Uint8Array();
  let name = '';
  let issuer = '';
  let algorithmNumber = 1;
  let digitsNumber = 1;
  let typeNumber = 2;
  let counter = 0;

  while (reader.hasRemaining()) {
    const tag = reader.readTag();
    if (tag.fieldNumber === 1) {
      secret = reader.readLengthDelimited();
    } else if (tag.fieldNumber === 2) {
      name = reader.readString();
    } else if (tag.fieldNumber === 3) {
      issuer = reader.readString();
    } else if (tag.fieldNumber === 4) {
      algorithmNumber = reader.readVarint();
    } else if (tag.fieldNumber === 5) {
      digitsNumber = reader.readVarint();
    } else if (tag.fieldNumber === 6) {
      typeNumber = reader.readVarint();
    } else if (tag.fieldNumber === 7) {
      counter = reader.readVarint();
    } else {
      reader.skip(tag.wireType);
    }
  }

  const label = splitLabel(name.trim());
  const canonicalIssuer = issuer.trim().length > 0 ? issuer.trim() : (label.issuer.length > 0 ? label.issuer : 'Unknown');
  if (label.accountName.length === 0) {
    throw new Error('Google Authenticator 迁移账号缺少名称。');
  }
  const type = parseOtpType(typeNumber);
  return createOtpAccount({
    issuer: canonicalIssuer,
    accountName: label.accountName,
    secretBase32: base32Encode(secret),
    type,
    algorithm: parseAlgorithm(algorithmNumber),
    digits: parseDigits(digitsNumber),
    periodSeconds: 30,
    counter: type === OtpType.HOTP ? counter : 0,
  });
}

function splitLabel(label: string): LabelParts {
  const separatorIndex = label.indexOf(':');
  if (separatorIndex < 0) {
    return {
      issuer: '',
      accountName: label.trim(),
    };
  }
  return {
    issuer: label.substring(0, separatorIndex).trim(),
    accountName: label.substring(separatorIndex + 1).trim(),
  };
}

function parseOtpType(value: number): OtpType {
  if (value === 1) {
    return OtpType.HOTP;
  }
  if (value === 0 || value === 2) {
    return OtpType.TOTP;
  }
  throw new Error('不支持的 Google Authenticator OTP 类型。');
}

function parseAlgorithm(value: number): OtpAlgorithm {
  if (value === 0 || value === 1) {
    return OtpAlgorithm.SHA1;
  }
  if (value === 2) {
    return OtpAlgorithm.SHA256;
  }
  if (value === 3) {
    return OtpAlgorithm.SHA512;
  }
  throw new Error('不支持的 Google Authenticator 算法。');
}

function parseDigits(value: number): number {
  if (value === 0 || value === 1) {
    return 6;
  }
  if (value === 2) {
    return 8;
  }
  throw new Error('不支持的 Google Authenticator 验证码位数。');
}

class ProtoReader {
  private bytes: Uint8Array;
  private offset: number = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  hasRemaining(): boolean {
    return this.offset < this.bytes.length;
  }

  readTag(): ProtoTag {
    const key = this.readVarint();
    return {
      fieldNumber: Math.floor(key / 8),
      wireType: key & 0x07,
    };
  }

  readVarint(): number {
    let result = 0;
    let multiplier = 1;
    for (let index = 0; index < 10; index += 1) {
      if (this.offset >= this.bytes.length) {
        throw new Error('protobuf varint 意外结束。');
      }
      const byte = this.bytes[this.offset] & 0xff;
      this.offset += 1;
      result += (byte & 0x7f) * multiplier;
      if ((byte & 0x80) === 0) {
        return result;
      }
      multiplier *= 128;
    }
    throw new Error('protobuf varint 过长。');
  }

  readLengthDelimited(): Uint8Array {
    const length = this.readVarint();
    if (length < 0 || this.offset + length > this.bytes.length) {
      throw new Error('protobuf 长度无效。');
    }
    const output = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return output;
  }

  readString(): string {
    return utf8String(this.readLengthDelimited());
  }

  skip(wireType: number): void {
    if (wireType === WIRE_VARINT) {
      this.readVarint();
    } else if (wireType === WIRE_64_BIT) {
      this.offset += 8;
    } else if (wireType === WIRE_LENGTH_DELIMITED) {
      this.offset += this.readVarint();
    } else if (wireType === WIRE_32_BIT) {
      this.offset += 4;
    } else {
      throw new Error(`不支持的 protobuf wire type：${wireType}`);
    }
    if (this.offset > this.bytes.length) {
      throw new Error('protobuf 字段意外结束。');
    }
  }
}

function base32Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    throw new Error('Google Authenticator 迁移账号缺少 secret。');
  }
  let output = '';
  let buffer = 0;
  let bitsLeft = 0;
  for (let index = 0; index < bytes.length; index += 1) {
    buffer = (buffer << 8) | (bytes[index] & 0xff);
    bitsLeft += 8;
    while (bitsLeft >= 5) {
      output += BASE32_ALPHABET.charAt((buffer >> (bitsLeft - 5)) & 0x1f);
      bitsLeft -= 5;
    }
  }
  if (bitsLeft > 0) {
    output += BASE32_ALPHABET.charAt((buffer << (5 - bitsLeft)) & 0x1f);
  }
  return output;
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
    if (first < 0 || second < 0 || third < 0 || fourth < 0) {
      throw new Error('Google Authenticator 迁移 data 不是合法 Base64。');
    }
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
