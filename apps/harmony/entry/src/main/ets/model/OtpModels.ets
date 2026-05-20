export enum OtpType {
  TOTP = 'TOTP',
  HOTP = 'HOTP',
  STEAM = 'STEAM'
}

export enum OtpAlgorithm {
  SHA1 = 'SHA1',
  SHA256 = 'SHA256',
  SHA512 = 'SHA512'
}

export interface OtpAccount {
  id: string;
  issuer: string;
  accountName: string;
  type: OtpType;
  algorithm: OtpAlgorithm;
  digits: number;
  periodSeconds: number;
  counter: number;
  favorite: boolean;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
}

export interface OtpDisplayAccount {
  id: string;
  issuer: string;
  accountName: string;
  secretBase32: string;
  algorithm: OtpAlgorithm;
  digits: number;
  counter: number;
  periodSeconds: number;
  type: OtpType;
  favorite: boolean;
  sortIndex: number;
  createdAtEpochSeconds: number;
  updatedAtEpochSeconds: number;
  deletedAtEpochSeconds: number;
}
