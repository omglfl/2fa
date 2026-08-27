import Foundation
import TwoFaCoreBridge
import TwoFaSecureStorage

public struct SecureStorageValidationSummary: Sendable {
    public let assertionCount: Int
}

public enum SecureStorageValidator {
    public static func validate() async throws -> SecureStorageValidationSummary {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("twofa-storage-check-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let databaseURL = directory.appendingPathComponent("accounts.sqlite3")
        let masterKey = Data(repeating: 0x2A, count: 32)
        let wrongKey = Data(repeating: 0x7B, count: 32)
        let secretMarker = "JBSWY3DPEHPK3PXP"
        let account = CoreOtpAccount(
            id: "storage-check-account",
            issuer: "Example",
            accountName: "alice@example.com",
            secretBase32: secretMarker,
            algorithm: .sha256,
            digits: 8,
            periodSeconds: 60,
            favorite: true,
            sortIndex: 3,
            createdAt: "2026-08-14T00:00:00Z",
            updatedAt: "2026-08-14T00:00:00Z"
        )
        var assertionCount = 0

        var repository: EncryptedOtpAccountRepository? = try EncryptedOtpAccountRepository(
            databaseURL: databaseURL,
            masterKeyData: masterKey
        )
        try await repository?.save(account)
        let metadata = try await repository?.listMetadata() ?? []
        try expect(metadata.count == 1, "active metadata count")
        try expect(metadata.first?.id == account.id, "metadata id")
        try expect(metadata.first?.algorithm == .sha256, "metadata algorithm")
        assertionCount += 3

        let loaded = try await repository?.loadAccount(id: account.id)
        try expect(loaded == account, "encrypted account round trip")
        assertionCount += 1

        let databaseFiles = try FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey]
        )
        let secretData = Data(secretMarker.utf8)
        for file in databaseFiles {
            let values = try file.resourceValues(forKeys: [.isRegularFileKey])
            if values.isRegularFile == true {
                let contents = try Data(contentsOf: file)
                try expect(contents.range(of: secretData) == nil, "plaintext secret found in \(file.lastPathComponent)")
                assertionCount += 1
            }
        }

        var wrongKeyRepository: EncryptedOtpAccountRepository? = try EncryptedOtpAccountRepository(
            databaseURL: databaseURL,
            masterKeyData: wrongKey
        )
        var wrongKeyError: Error?
        do {
            _ = try await wrongKeyRepository?.loadAccount(id: account.id)
        } catch {
            wrongKeyError = error
        }
        try expect(wrongKeyError as? SecureStorageError == .decryptionFailed, "wrong key must fail")
        assertionCount += 1
        wrongKeyRepository = nil

        var invalidCounterError: Error?
        do {
            try await repository?.updateCounter(id: account.id, counter: 1)
        } catch {
            invalidCounterError = error
        }
        try expect(
            invalidCounterError as? SecureStorageError == .invalidStoredAccount,
            "TOTP counter update must fail"
        )
        assertionCount += 1

        let hotpAccount = CoreOtpAccount(
            id: "storage-check-hotp",
            issuer: "Counter",
            accountName: "bob@example.com",
            secretBase32: secretMarker,
            tokenType: .hotp,
            counter: 5,
            sortIndex: 9,
            createdAt: "2026-08-14T00:00:00Z",
            updatedAt: "2026-08-14T00:00:00Z"
        )
        try await repository?.save(hotpAccount)
        try await repository?.updateCounter(id: hotpAccount.id, counter: 6)
        try await repository?.updateFavorite(id: account.id, favorite: false)
        try await repository?.updateSortOrder(ids: [hotpAccount.id, account.id])
        let reordered = try await repository?.listMetadata() ?? []
        let updatedHOTP = try await repository?.loadAccount(id: hotpAccount.id)
        try expect(reordered.map(\.id) == [hotpAccount.id, account.id], "stable sort order")
        try expect(updatedHOTP?.counter == 6, "HOTP counter update")
        try expect(reordered.last?.favorite == false, "favorite update")
        assertionCount += 3
        try await repository?.permanentlyDelete(id: hotpAccount.id)

        try await repository?.moveToTrash(id: account.id, at: Date(timeIntervalSince1970: 1_700_000_000))
        let activeAfterTrash = try await repository?.listMetadata() ?? []
        let deletedAfterTrash = try await repository?.listDeletedMetadata() ?? []
        try expect(activeAfterTrash.isEmpty, "trash hides active account")
        try expect(deletedAfterTrash.count == 1, "trash contains account")
        let otpTombstones = try await repository?.listDeletedOtpTombstones() ?? []
        let otpOutboxAfterDelete = try await repository?.listSyncOutbox() ?? []
        try expect(otpTombstones.first?.accountID == account.id, "OTP deletion tombstone")
        try expect(otpTombstones.first?.secretHash.count == 64, "OTP tombstone secret hash")
        try expect(otpOutboxAfterDelete.first?.operation == "OTP_DELETE", "OTP delete outbox")
        assertionCount += 5

        try await repository?.restore(id: account.id, at: Date(timeIntervalSince1970: 1_700_000_100))
        let activeAfterRestore = try await repository?.listMetadata() ?? []
        let otpTombstonesAfterRestore = try await repository?.listDeletedOtpTombstones() ?? []
        try expect(activeAfterRestore.count == 1, "restore returns active account")
        try expect(otpTombstonesAfterRestore.isEmpty, "restore removes OTP tombstone")
        assertionCount += 2

        repository = nil
        repository = try EncryptedOtpAccountRepository(databaseURL: databaseURL, masterKeyData: masterKey)
        let reopenedAccount = try await repository?.loadAccount(id: account.id)
        try expect(reopenedAccount?.secretBase32 == secretMarker, "database reopen")
        assertionCount += 1

        try await repository?.permanentlyDelete(id: account.id)
        let activeAfterPermanentDelete = try await repository?.listMetadata() ?? []
        try expect(activeAfterPermanentDelete.isEmpty, "permanent delete")
        assertionCount += 1
        repository = nil

        let vaultRepository = try EncryptedVaultRepository(databaseURL: databaseURL, masterKeyData: masterKey)
        let normalizedLogin = try JSONDecoder().decode(VaultBackupLogin.self, from: Data("""
        {"id":"legacy-login","group_id":"legacy-group","title":"Legacy","username":"alice",
        "password":"secret","notes":"legacy note"}
        """.utf8))
        try expect(normalizedLogin.note == "legacy note", "vault login accepts notes alias")
        try expect(normalizedLogin.linkedOtpAccountIDs.isEmpty, "vault login defaults optional fields")
        assertionCount += 2
        let groupID = try await vaultRepository.saveGroup(name: "Example Vault", sortIndex: 0)
        try await vaultRepository.saveURL(id: "vault-url", groupID: groupID, label: "Example", url: "https://example.com", sortIndex: 0)
        let passwordMarker = "vault-password-must-not-be-plaintext"
        let now = "2026-08-17T00:00:00Z"
        let login = StoredVaultLogin(
            id: "vault-login", groupID: groupID, title: "Primary", username: "alice",
            password: passwordMarker, notes: "note", sortIndex: 0, linkedOtpAccountID: nil,
            createdAt: now, updatedAt: now
        )
        try await vaultRepository.saveLogin(login)
        let vaultGroups = try await vaultRepository.listGroups()
        let vaultURLs = try await vaultRepository.listURLs(groupID: groupID)
        let vaultMetadata = try await vaultRepository.listLoginMetadata(groupID: groupID)
        let loadedVaultLogin = try await vaultRepository.loadLogin(id: login.id)
        try expect(vaultGroups.first?.loginCount == 1, "vault login count")
        try expect(vaultURLs.first?.url == "https://example.com", "vault URL")
        try expect(vaultMetadata.first?.username == "alice", "vault metadata")
        try expect(loadedVaultLogin?.password == passwordMarker, "vault password round trip")
        assertionCount += 4

        try await vaultRepository.moveLoginToTrash(id: login.id)
        let activeLoginsAfterTrash = try await vaultRepository.listLoginMetadata(groupID: groupID)
        let deletedLogins = try await vaultRepository.listDeletedLoginMetadata(groupID: groupID)
        try expect(activeLoginsAfterTrash.isEmpty, "vault login moved to trash")
        try expect(deletedLogins.count == 1, "deleted vault login listed")
        try await vaultRepository.restoreLogin(id: login.id)
        let activeLoginsAfterRestore = try await vaultRepository.listLoginMetadata(groupID: groupID)
        try expect(activeLoginsAfterRestore.count == 1, "vault login restored")
        try await vaultRepository.saveURL(id: "vault-url", groupID: groupID, label: "Updated", url: "https://example.org", sortIndex: 0)
        let editedURLs = try await vaultRepository.listURLs(groupID: groupID)
        try expect(editedURLs.first?.url == "https://example.org", "vault URL edited")
        assertionCount += 4

        let vaultSnapshot = try await vaultRepository.exportSnapshot()
        try expect(vaultSnapshot.groups.count == 1, "vault snapshot group count")
        try expect(vaultSnapshot.urls.count == 1, "vault snapshot URL count")
        try expect(vaultSnapshot.logins.first?.password == passwordMarker, "vault snapshot password")
        let importedDatabaseURL = directory.appendingPathComponent("imported.sqlite3")
        let importedVaultRepository = try EncryptedVaultRepository(
            databaseURL: importedDatabaseURL, masterKeyData: masterKey
        )
        try await importedVaultRepository.importSnapshot(vaultSnapshot)
        let importedSnapshot = try await importedVaultRepository.exportSnapshot()
        try expect(importedSnapshot.urls.first?.url == "https://example.org", "imported vault URL")
        try expect(importedSnapshot.logins.first?.password == passwordMarker, "imported vault password")
        try await importedVaultRepository.deleteURL(id: "vault-url")
        let urlsAfterDelete = try await importedVaultRepository.listURLs(groupID: groupID)
        try expect(urlsAfterDelete.isEmpty, "vault URL deleted")
        try await importedVaultRepository.moveLoginToTrash(id: login.id)
        let importedDeletedLogins = try await importedVaultRepository.listDeletedLoginMetadata(groupID: groupID)
        try expect(importedDeletedLogins.count == 1, "imported login moved to trash")
        try await importedVaultRepository.permanentlyDeleteLogin(id: login.id)
        let importedLoginsAfterDelete = try await importedVaultRepository.listDeletedLoginMetadata(groupID: groupID)
        try expect(importedLoginsAfterDelete.isEmpty, "vault login permanently deleted")
        assertionCount += 8

        let atomicDatabaseURL = directory.appendingPathComponent("atomic.sqlite3")
        let atomicRepository = try AtomicRestoreRepository(
            databaseURL: atomicDatabaseURL, masterKeyData: masterKey
        )
        let invalidVault = VaultBackupSnapshot(
            groups: [],
            urls: [],
            logins: [VaultBackupLogin(
                id: "orphan-login", groupID: "missing-group", title: "Orphan",
                username: "alice", password: "secret", note: "",
                linkedOtpAccountIDs: [], sortIndex: 0, createdAt: now, updatedAt: now
            )]
        )
        var atomicFailure: Error?
        do {
            try await atomicRepository.importAtomically(accounts: [account], vault: invalidVault)
        } catch {
            atomicFailure = error
        }
        let atomicOtpRepository = try EncryptedOtpAccountRepository(
            databaseURL: atomicDatabaseURL, masterKeyData: masterKey
        )
        let rolledBackAccounts = try await atomicOtpRepository.listMetadata()
        try expect(atomicFailure != nil, "atomic import reports child failure")
        try expect(rolledBackAccounts.isEmpty, "atomic import rolls back OTP")
        try await atomicRepository.importAtomically(accounts: [account], vault: vaultSnapshot)
        let committedAccounts = try await atomicOtpRepository.listMetadata()
        try expect(committedAccounts.count == 1, "atomic import commits OTP")
        let atomicVaultRepository = try EncryptedVaultRepository(
            databaseURL: atomicDatabaseURL, masterKeyData: masterKey
        )
        let committedVault = try await atomicVaultRepository.exportSnapshot()
        try expect(committedVault.logins.count == 1, "atomic import commits vault")
        assertionCount += 4

        for file in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) {
            let contents = try Data(contentsOf: file)
            try expect(contents.range(of: Data(passwordMarker.utf8)) == nil, "plaintext vault password in \(file.lastPathComponent)")
            assertionCount += 1
        }

        try await vaultRepository.moveGroupToTrash(id: groupID)
        let activeVaultGroupsAfterTrash = try await vaultRepository.listGroups()
        let deletedVaultGroups = try await vaultRepository.listDeletedGroups()
        let hiddenVaultLogins = try await vaultRepository.listLoginMetadata(groupID: groupID)
        try expect(activeVaultGroupsAfterTrash.isEmpty, "deleted vault group hidden")
        try expect(deletedVaultGroups.count == 1, "deleted vault group listed")
        try expect(hiddenVaultLogins.isEmpty, "deleted group logins hidden")
        let vaultTombstonesAfterTrash = try await repositoryForSync(
            databaseURL: databaseURL, masterKey: masterKey
        ).listDeletedVaultTombstones()
        try expect(vaultTombstonesAfterTrash.first?.entityType == "GROUP", "vault group tombstone")
        assertionCount += 4
        try await vaultRepository.restoreGroup(id: groupID)
        let restoredVaultLogins = try await vaultRepository.listLoginMetadata(groupID: groupID)
        try expect(restoredVaultLogins.count == 1, "restored group login visible")
        let tombstonesAfterVaultRestore = try await repositoryForSync(
            databaseURL: databaseURL, masterKey: masterKey
        ).listDeletedVaultTombstones()
        try expect(tombstonesAfterVaultRestore.isEmpty, "restore removes vault group tombstone")
        assertionCount += 2
        try await vaultRepository.moveGroupToTrash(id: groupID)
        try await vaultRepository.permanentlyDeleteGroup(id: groupID)
        let deletedGroupsAfterPurge = try await vaultRepository.listDeletedGroups()
        let loginAfterPurge = try await vaultRepository.loadLogin(id: login.id)
        try expect(deletedGroupsAfterPurge.isEmpty, "vault group permanently deleted")
        try expect(loginAfterPurge == nil, "vault login cascade deleted")
        let syncRepository = try repositoryForSync(databaseURL: databaseURL, masterKey: masterKey)
        let finalVaultTombstones = try await syncRepository.listDeletedVaultTombstones()
        try expect(Set(finalVaultTombstones.map(\.entityType)) == Set(["GROUP", "URL", "LOGIN"]), "vault cascade tombstones")
        let pendingOutbox = try await syncRepository.listSyncOutbox()
        try expect(pendingOutbox.count >= 6, "sync outbox records delete and restore operations")
        try await syncRepository.markSyncFailed("offline", at: Date(timeIntervalSince1970: 2_000_000_000))
        let expiredOutbox = try await syncRepository.listSyncOutbox()
        try expect(expiredOutbox.allSatisfy { $0.status == "EXPIRED" && $0.attemptCount == 1 }, "outbox seven day expiry")
        try await syncRepository.clearExpiredSyncOutbox()
        let clearedOutbox = try await syncRepository.listSyncOutbox()
        try expect(clearedOutbox.isEmpty, "expired outbox cleared")
        try await syncRepository.pruneExpiredTombstones(at: Date(timeIntervalSince1970: 2_100_000_000))
        let prunedTombstones = try await syncRepository.listDeletedVaultTombstones()
        try expect(prunedTombstones.isEmpty, "90-day tombstones pruned")
        assertionCount += 7

        return SecureStorageValidationSummary(assertionCount: assertionCount)
    }

    private static func expect(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
        guard try condition() else { throw SecureStorageValidationError(message) }
    }

    private static func repositoryForSync(
        databaseURL: URL,
        masterKey: Data
    ) throws -> EncryptedOtpAccountRepository {
        try EncryptedOtpAccountRepository(databaseURL: databaseURL, masterKeyData: masterKey)
    }
}

private struct SecureStorageValidationError: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}
