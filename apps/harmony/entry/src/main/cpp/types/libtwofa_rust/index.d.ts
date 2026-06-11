declare namespace twofaRust {
  function generateOtp(accountJson: string, epochSeconds: number): string;
  function secondsRemaining(accountJson: string, epochSeconds: number): string;
  function parseOtpAuthUri(uri: string): string;
  function formatOtpAuthUri(accountJson: string): string;
  function parseGoogleMigration(uri: string): string;
  function decodeEncryptedBackup(documentJson: string, password: string): string;
  function encodeEncryptedBackup(payloadJson: string, password: string): string;
}

export default twofaRust;
