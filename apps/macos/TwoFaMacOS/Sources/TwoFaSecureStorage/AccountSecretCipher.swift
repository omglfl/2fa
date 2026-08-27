import CryptoKit
import Foundation

struct EncryptedAccountSecret {
    let ciphertext: Data
    let nonce: Data
    let tag: Data
}

struct AccountSecretCipher {
    private let key: SymmetricKey

    init(keyData: Data) throws {
        guard keyData.count == 32 else { throw SecureStorageError.invalidMasterKey }
        key = SymmetricKey(data: keyData)
    }

    func encrypt(_ secret: String) throws -> EncryptedAccountSecret {
        guard let plaintext = secret.data(using: .utf8), !plaintext.isEmpty else {
            throw SecureStorageError.invalidSecretEncoding
        }
        do {
            let sealed = try AES.GCM.seal(plaintext, using: key)
            let nonce = sealed.nonce.withUnsafeBytes { Data($0) }
            return EncryptedAccountSecret(
                ciphertext: sealed.ciphertext,
                nonce: nonce,
                tag: sealed.tag
            )
        } catch {
            throw SecureStorageError.encryptionFailed
        }
    }

    func decrypt(_ encrypted: EncryptedAccountSecret) throws -> String {
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: encrypted.nonce),
                ciphertext: encrypted.ciphertext,
                tag: encrypted.tag
            )
            let plaintext = try AES.GCM.open(box, using: key)
            guard let secret = String(data: plaintext, encoding: .utf8), !secret.isEmpty else {
                throw SecureStorageError.invalidSecretEncoding
            }
            return secret
        } catch let error as SecureStorageError {
            throw error
        } catch {
            throw SecureStorageError.decryptionFailed
        }
    }
}
