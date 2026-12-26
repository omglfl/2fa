import Foundation
import LocalAuthentication
import Security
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

        // 用内存凭据模拟未授权、手动重试和写入失败，不访问开发机钥匙串。
        let probe = LAContext()
        probe.interactionNotAllowed = true
        do {
            let query = try KeychainAccess.automatic.readQuery(service: "test", account: "test")
            let context = query[kSecUseAuthenticationContext as String] as? LAContext
            try expect(context?.interactionNotAllowed == true, "automatic keychain read must be silent")
        } catch SecureStorageError.keychain(errSecInteractionNotAllowed) {
            // 在无法初始化系统认证服务的沙箱里，查询必须在调用钥匙串之前失败。
            try expect(!probe.interactionNotAllowed, "silent keychain access unexpectedly disabled")
        }
        let manualQuery = try KeychainAccess.userInitiated.readQuery(service: "test", account: "test")
        try expect(manualQuery[kSecUseAuthenticationContext as String] == nil, "explicit authorization remains available")
        assertionCount += 1
        let saved = WebDAVSecrets(username: "fixture", loginPassword: "test", encryptionPassword: "other")
        var reads: [KeychainAccess] = []
        var writes = 0
        var cancelAuthorization = true
        let credentials = WebDAVCredentialStore(read: { access in
            reads.append(access)
            if access == .automatic { throw SecureStorageError.keychain(errSecInteractionNotAllowed) }
            if cancelAuthorization { throw SecureStorageError.keychain(errSecUserCanceled) }
            return try JSONEncoder().encode(saved)
        }, write: { _ in
            writes += 1
            throw SecureStorageError.keychain(errSecUserCanceled)
        })
        // 连点下载、定时重试和取消授权都不能造成新一轮钥匙串弹窗。
        for _ in 0..<3 {
            do {
                _ = try credentials.load()
                throw SecureStorageValidationError("silent access unexpectedly succeeded")
            } catch SecureStorageError.keychain(errSecInteractionNotAllowed) {}
        }
        try expect(reads == [.automatic], "repeated downloads must not request access")
        do {
            _ = try credentials.load(allowInteraction: true)
            throw SecureStorageValidationError("denied authorization unexpectedly succeeded")
        } catch SecureStorageError.keychain(errSecUserCanceled) {}
        do {
            _ = try credentials.load()
            throw SecureStorageValidationError("sync retried after cancellation")
        } catch SecureStorageError.keychain(errSecInteractionNotAllowed) {}
        try expect(reads == [.automatic, .userInitiated], "cancellation must suppress further queries")
        cancelAuthorization = false
        try expect(try credentials.load(allowInteraction: true) == saved, "manual authorization after cancellation")
        try expect(try credentials.load() == saved, "authorized automatic reuse")
        try expect(reads == [.automatic, .userInitiated, .userInitiated], "only explicit authorization may prompt")
        assertionCount += 6
        try credentials.save(saved)
        try expect(writes == 0, "unchanged settings must not update keychain")
        let updated = WebDAVSecrets(username: "fixture", loginPassword: "new", encryptionPassword: "other")
        do {
            try credentials.save(updated)
            throw SecureStorageValidationError("cancelled credential write unexpectedly succeeded")
        } catch SecureStorageError.keychain(errSecUserCanceled) {}
        try expect(try credentials.load() == saved, "failed write must keep authorized credentials")
        var silentReads = 0
        let unlocked = WebDAVCredentialStore(read: { access in
            guard access == .automatic else { throw SecureStorageValidationError("download may not prompt") }
            silentReads += 1
            return try JSONEncoder().encode(saved)
        }, write: { _ in throw SecureStorageValidationError("download may not write") })
        for _ in 0..<5 { try expect(try unlocked.load() == saved, "cached manual download") }
        try expect(silentReads == 1, "manual downloads share one silent read")
        assertionCount += 6
        var written: Data?
        var verificationReads = 0
        let fresh = WebDAVCredentialStore(read: { access in
            guard written != nil, access == .automatic else {
                throw SecureStorageValidationError("save must only read back the new item silently")
            }
            verificationReads += 1
            return written
        }, write: { written = $0 })
        try fresh.save(updated)
        try expect(try fresh.load() == updated, "new credentials cached after successful write")
        try expect(verificationReads == 1, "save must verify the persisted item before caching it")
        let reopened = WebDAVCredentialStore(read: { _ in written }, write: { _ in
            throw SecureStorageValidationError("reopening credentials must not write")
        })
        try expect(try reopened.load() == updated, "new store must read both passwords without re-entry")
        assertionCount += 11

        // 用新的存储实例模拟进程退出，确保内存缓存不会掩盖写入失败或旧 ACL 限制。
        let suite = "twofa-storage-check.\(UUID().uuidString)"
        let preferences = UserDefaults(suiteName: suite)!
        defer { preferences.removePersistentDomain(forName: suite) }
        preferences.set(true, forKey: "webdav.credentialsSaved")
        var migrated: Data?
        var legacyReads: [KeychainAccess] = []
        let upgrade = WebDAVCredentialStore(read: { _ in migrated }, write: { migrated = $0 }, readLegacy: { access in
            legacyReads.append(access)
            if access == .automatic { throw SecureStorageError.keychain(errSecInteractionNotAllowed) }
            return try JSONEncoder().encode(saved)
        }, defaults: preferences)
        do {
            _ = try upgrade.load()
            throw SecureStorageValidationError("legacy credentials require authorization")
        } catch SecureStorageError.keychain(errSecInteractionNotAllowed) {}
        try expect(try upgrade.load(allowInteraction: true) == saved, "authorize legacy entry without retyping")
        try expect(legacyReads == [.automatic, .userInitiated], "only one interactive legacy read")
        try expect(migrated != nil, "legacy credentials copied after authorization")
        let afterUpgrade = WebDAVCredentialStore(read: { _ in migrated }, write: { migrated = $0 },
            readLegacy: { _ in throw SecureStorageValidationError("old entry queried after upgrade") },
            defaults: preferences)
        try expect(try afterUpgrade.load() == saved, "first restart after legacy migration")
        try afterUpgrade.save(updated)
        let afterEdit = WebDAVCredentialStore(read: { _ in migrated }, write: { _ in },
            readLegacy: { _ in throw SecureStorageValidationError("old password reused after change") },
            defaults: preferences)
        try expect(try afterEdit.load() == updated, "restart after changing passwords")
        migrated = nil
        let temporarilyMissing = WebDAVCredentialStore(read: { _ in migrated }, write: { _ in },
            readLegacy: { _ in throw SecureStorageValidationError("stale password resurrected after deletion") },
            defaults: preferences)
        do {
            _ = try temporarilyMissing.load()
            throw SecureStorageValidationError("silent miss after a successful save must not erase credentials")
        } catch SecureStorageError.keychain(errSecInteractionNotAllowed) {}
        migrated = try JSONEncoder().encode(updated)
        try expect(try temporarilyMissing.load(retryAfterUnlock: true) == updated, "silent retry after unlock")
        assertionCount += 8

        for damaged in [nil, Data("invalid".utf8), try JSONEncoder().encode(saved)] as [Data?] {
            let badWrite = WebDAVCredentialStore(read: { _ in damaged }, write: { _ in })
            do {
                try badWrite.save(updated)
                throw SecureStorageValidationError("save reported success without matching persisted data")
            } catch SecureStorageError.credentialVerificationFailed {}
            do {
                _ = try badWrite.load()
                throw SecureStorageValidationError("unverified data should not populate memory cache")
            } catch SecureStorageError.keychain(errSecInteractionNotAllowed) {}
            assertionCount += 2
        }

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
        // 过期选择同时含有活动账号时，不得删掉活动账号或只处理其中一部分。
        try await repository?.moveToTrash(id: account.id, at: Date(timeIntervalSince1970: 1_700_000_000))
        let selection: Set<String> = [account.id, hotpAccount.id]
        do {
            try await repository?.permanentlyDelete(ids: selection)
            throw SecureStorageValidationError("purge accepted an active account")
        } catch SecureStorageError.staleTrash {}
        do {
            try await repository?.restore(ids: selection)
            throw SecureStorageValidationError("restore accepted an active account")
        } catch SecureStorageError.staleTrash {}
        assertionCount += 2
        let activeAfterTrash = try await repository?.listMetadata() ?? []
        let deletedAfterTrash = try await repository?.listDeletedMetadata() ?? []
        try expect(activeAfterTrash.map(\.id) == [hotpAccount.id], "stale purge leaves active account intact")
        try expect(deletedAfterTrash.count == 1, "trash contains account")
        let otpTombstones = try await repository?.listDeletedOtpTombstones() ?? []
        let otpOutboxAfterDelete = try await repository?.listSyncOutbox() ?? []
        try expect(otpTombstones.first?.accountID == account.id, "OTP deletion tombstone")
        try expect(otpTombstones.first?.secretHash.count == 64, "OTP tombstone secret hash")
        try expect(otpOutboxAfterDelete.map(\.operation) == ["OTP_DELETE"], "stale restore leaves delete outbox intact")
        assertionCount += 5

        try await repository?.moveToTrash(id: hotpAccount.id, at: Date(timeIntervalSince1970: 1_700_000_050))
        try await repository?.restore(ids: selection, at: Date(timeIntervalSince1970: 1_700_000_100))
        let activeAfterRestore = try await repository?.listMetadata() ?? []
        let otpTombstonesAfterRestore = try await repository?.listDeletedOtpTombstones() ?? []
        try expect(activeAfterRestore.count == 2, "batch restore returns all active accounts")
        try expect(otpTombstonesAfterRestore.isEmpty, "restore removes OTP tombstone")
        assertionCount += 2

        repository = nil
        repository = try EncryptedOtpAccountRepository(databaseURL: databaseURL, masterKeyData: masterKey)
        let reopenedAccount = try await repository?.loadAccount(id: account.id)
        try expect(reopenedAccount?.secretBase32 == secretMarker, "database reopen")
        assertionCount += 1

        try await repository?.moveToTrash(id: account.id)
        try await repository?.moveToTrash(id: hotpAccount.id)
        try await repository?.permanentlyDelete(ids: selection)
        let activeAfterPermanentDelete = try await repository?.listMetadata() ?? []
        let trashAfterPurge = try await repository?.listDeletedMetadata() ?? []
        try expect(activeAfterPermanentDelete.isEmpty && trashAfterPurge.isEmpty, "batch permanent delete")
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
        let groupsWithDeletedLogins = try await vaultRepository.listGroups()
        try expect(groupsWithDeletedLogins.first?.loginCount == 1, "trashed passwords still require group authentication")
        assertionCount += 1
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

        // 同名换密钥仍应允许导入，大小写、空白和批内重复不能造成重复写入。
        let importURL = directory.appendingPathComponent("otp-import.sqlite3")
        let imports = try EncryptedOtpAccountRepository(databaseURL: importURL, masterKeyData: masterKey)
        try await imports.save(account)
        let sameAccount = CoreOtpAccount(
            issuer: " example ", accountName: "ALICE@example.com", secretBase32: secretMarker.lowercased()
        )
        let rotated = CoreOtpAccount(
            issuer: account.issuer, accountName: account.accountName, secretBase32: "GEZDGNBVGY3TQOJQ"
        )
        let other = CoreOtpAccount(issuer: "Other", accountName: account.accountName, secretBase32: secretMarker)
        let duplicates = try await imports.duplicateImportIndices(in: [sameAccount, rotated, rotated, other])
        try expect(duplicates == [0, 2], "OTP preview matches names and decoded secret, including batch duplicates")
        let overflowing = CoreOtpAccount(
            issuer: "HOTP", accountName: "overflow", secretBase32: secretMarker, tokenType: .hotp, counter: .max
        )
        var batchFailed = false
        do {
            try await imports.importAccounts([rotated, overflowing])
        } catch {
            batchFailed = true
        }
        let afterFailure = try await imports.listMetadata()
        try expect(batchFailed && afterFailure.map(\.id) == [account.id], "OTP import rolls back the entire batch")
        try await imports.importAccounts([rotated, other])
        let reopenedImports = try EncryptedOtpAccountRepository(databaseURL: importURL, masterKeyData: masterKey)
        let afterRetry = try await reopenedImports.duplicateImportIndices(in: [account, rotated, other])
        try expect(afterRetry == [0, 1, 2], "OTP import retries and survives reopening")
        assertionCount += 3

        // 第二个登录项不能借用唯一约束覆盖第一个关联，即使原分组在回收站里。
        let linkedVault = try EncryptedVaultRepository(databaseURL: importURL, masterKeyData: masterKey)
        let ownerGroup = try await linkedVault.saveGroup(name: "Original", sortIndex: 0)
        let newGroup = try await linkedVault.saveGroup(name: "New", sortIndex: 1, firstURL: " https://example.com/start ")
        let firstSite = try await linkedVault.listURLs(groupID: newGroup)
        try expect(firstSite.count == 1 && firstSite.first?.label == "New" && firstSite.first?.url == "https://example.com/start",
                   "group and normalized initial site saved together")
        assertionCount += 1
        let owner = StoredVaultLogin(
            id: "owner", groupID: ownerGroup, title: "First", username: "first", password: passwordMarker,
            notes: "", sortIndex: 0, linkedOtpAccountID: account.id, createdAt: now, updatedAt: now
        )
        try await linkedVault.saveLogin(owner)
        try await linkedVault.moveGroupToTrash(id: ownerGroup)
        do {
            try await linkedVault.saveLogin(StoredVaultLogin(
                id: "other", groupID: newGroup, title: "Second", username: "second", password: passwordMarker,
                notes: "", sortIndex: 0, linkedOtpAccountID: account.id, createdAt: now, updatedAt: now
            ))
            throw SecureStorageValidationError("OTP link displaced")
        } catch SecureStorageError.otpAlreadyLinked {}
        let rejectedLogin = try await linkedVault.loadLogin(id: "other")
        try expect(rejectedLogin == nil, "login rolled back on OTP link conflict")
        try await linkedVault.restoreGroup(id: ownerGroup)
        let restoredOwner = try await linkedVault.loadLogin(id: owner.id)
        try expect(restoredOwner == owner, "original OTP owner remains after restore")
        assertionCount += 3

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
        try await atomicRepository.importAtomically(accounts: [], vault: VaultBackupSnapshot(groups: [], urls: [], logins: []))
        let importQueue = try await atomicOtpRepository.listSyncOutbox()
        try expect(importQueue.map(\.operation) == ["BACKUP_IMPORT"], "only committed nonempty backup queues a change")
        assertionCount += 1
        let atomicVaultRepository = try EncryptedVaultRepository(
            databaseURL: atomicDatabaseURL, masterKeyData: masterKey
        )
        let committedVault = try await atomicVaultRepository.exportSnapshot()
        try expect(committedVault.logins.count == 1, "atomic import commits vault")
        assertionCount += 4

        // 本地已有回收站数据时，合并另一个设备的新增账号不得物理删除任何旧记录。
        try await atomicOtpRepository.moveToTrash(id: account.id)
        try await atomicVaultRepository.moveGroupToTrash(id: groupID)
        let merged = SyncSnapshot(
            deviceID: "other", accounts: [hotpAccount],
            deletedOtpTombstones: try await atomicOtpRepository.listDeletedOtpTombstones(),
            vault: SyncVaultSnapshot(groups: [], urls: [], logins: [],
                deletedVaultTombstones: try await atomicOtpRepository.listDeletedVaultTombstones())
        )
        try await atomicRepository.replaceAtomically(with: merged)
        let trashOTP = try await atomicOtpRepository.listDeletedMetadata()
        let trashGroups = try await atomicVaultRepository.listDeletedGroups()
        try expect(trashOTP.map(\.id) == [account.id], "merge preserves OTP trash")
        try expect(trashGroups.map(\.id) == [groupID], "merge preserves group trash")
        try await atomicVaultRepository.restoreGroup(id: groupID)
        try await atomicOtpRepository.restore(id: account.id)
        let restoredVault = try await atomicVaultRepository.exportSnapshot()
        let restoredOTP = try await atomicOtpRepository.loadAccount(id: account.id)
        let activeOTP = try await atomicOtpRepository.listMetadata()
        try expect(restoredVault.logins == committedVault.logins && restoredVault.urls == committedVault.urls,
                   "merge preserves recoverable login and URL")
        try expect(restoredOTP?.secretBase32 == account.secretBase32 && activeOTP.count == 2,
                   "merge preserves recoverable secret and remote addition")
        let later = "2099-01-01T00:00:00Z"
        let remoteDelete = SyncSnapshot(
            deviceID: "other", accounts: [hotpAccount],
            deletedOtpTombstones: [DeletedOtpTombstone(accountID: account.id, secretHash: "test", deletedAt: later)],
            vault: SyncVaultSnapshot(groups: [], urls: [], logins: [], deletedVaultTombstones: [
                DeletedVaultTombstone(entityType: "GROUP", entityID: groupID, deletedAt: later)
            ])
        )
        try await atomicRepository.replaceAtomically(with: remoteDelete)
        let hiddenGroups = try await atomicVaultRepository.listDeletedGroups()
        let hiddenOTP = try await atomicOtpRepository.listDeletedMetadata()
        try expect(hiddenGroups.count == 1 && hiddenOTP.count == 1, "remote deletions remain recoverable")
        assertionCount += 5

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
        let hiddenByID = try await vaultRepository.loadLogin(id: login.id)
        let hiddenURLs = try await vaultRepository.listURLs(groupID: groupID)
        try expect(hiddenByID == nil && hiddenURLs.isEmpty, "deleted group hides passwords and URLs by ID")
        assertionCount += 1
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
        let acknowledged = pendingOutbox.prefix(2).map(\.id)
        try await syncRepository.markSyncSucceeded(uploadedIDs: acknowledged)
        let unacknowledged = try await syncRepository.listSyncOutbox()
        try expect(Set(unacknowledged.map(\.id)) == Set(pendingOutbox.dropFirst(2).map(\.id)), "preserve changes queued during upload")
        assertionCount += 1
        // 第一次上传只包含较早的任务。新增任务不能显示来自上一次请求的失败原因。
        let attempted = Set(unacknowledged.prefix(1).map(\.id))
        let future = Date(timeIntervalSince1970: 2_000_000_000)
        try await syncRepository.markSyncFailed("offline", attemptedIDs: Array(attempted), at: future)
        let afterFailureQueue = try await syncRepository.listSyncOutbox()
        let untouched = afterFailureQueue.filter { !attempted.contains($0.id) }
        try expect(!untouched.isEmpty && untouched.allSatisfy {
            $0.attemptCount == 0 && $0.lastError == nil && $0.status == "PENDING"
        }, "failed upload leaves later queue entries untouched")
        assertionCount += 1
        try await syncRepository.markSyncFailed("offline", attemptedIDs: untouched.map(\.id), at: future)
        let expiredOutbox = try await syncRepository.listSyncOutbox()
        try expect(expiredOutbox.allSatisfy { $0.status == "EXPIRED" && $0.attemptCount == 1 }, "outbox seven day expiry")
        try await syncRepository.clearExpiredSyncOutbox()
        let clearedOutbox = try await syncRepository.listSyncOutbox()
        try expect(clearedOutbox.isEmpty, "expired outbox cleared")
        try await syncRepository.pruneExpiredTombstones(at: Date(timeIntervalSince1970: 2_100_000_000))
        let prunedTombstones = try await syncRepository.listDeletedVaultTombstones()
        try expect(prunedTombstones.isEmpty, "90-day tombstones pruned")
        assertionCount += 7

        assertionCount += try await validateRestoreLinks(directory: directory, masterKey: masterKey)
        return SecureStorageValidationSummary(assertionCount: assertionCount)
    }

    // 同一组关联同时覆盖本地导入、远端恢复和密码库导入，检查拒绝时没有半份数据和同步任务。
    private static func validateRestoreLinks(directory: URL, masterKey: Data) async throws -> Int {
        struct LinkCase: Decodable {
            let linkedOtpAccountIds: [String]
            let fitsSingleLinkStore: Bool
        }
        struct Vectors: Decodable { let vaultLinkRestoreCases: [LinkCase] }
        let vectorsURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../../test-vectors/backup-format-cases.json").standardizedFileURL
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let cases = try decoder.decode(Vectors.self, from: Data(contentsOf: vectorsURL)).vaultLinkRestoreCases
        let date = "2026-08-17T00:00:00Z"
        var checks = 0
        for (index, item) in cases.enumerated() {
            let url = directory.appendingPathComponent("restore-links-\(index).sqlite3")
            let restore = try AtomicRestoreRepository(databaseURL: url, masterKeyData: masterKey)
            let vault = try EncryptedVaultRepository(databaseURL: url, masterKeyData: masterKey)
            let otp = try EncryptedOtpAccountRepository(databaseURL: url, masterKeyData: masterKey)
            let accounts = item.linkedOtpAccountIds.map {
                CoreOtpAccount(id: $0, issuer: "Example", accountName: $0, secretBase32: "JBSWY3DPEHPK3PXP")
            }
            let snapshot = VaultBackupSnapshot(
                groups: [VaultBackupGroup(id: "group", name: "Example", sortIndex: 0, createdAt: date, updatedAt: date)],
                urls: [], logins: [VaultBackupLogin(
                    id: "login", groupID: "group", title: "Example", username: "user", password: "fixture",
                    note: "", linkedOtpAccountIDs: item.linkedOtpAccountIds, sortIndex: 0, createdAt: date, updatedAt: date
                )]
            )
            if item.fitsSingleLinkStore {
                try await restore.importAtomically(accounts: accounts, vault: snapshot)
                let retained = try await vault.exportSnapshot()
                try expect(retained == snapshot, "restore retains all supported OTP links")
                checks += 1
                continue
            }
            do {
                try await restore.importAtomically(accounts: accounts, vault: snapshot)
                throw SecureStorageValidationError("backup truncated OTP links")
            } catch SecureStorageError.multipleOtpLinks {}
            do {
                try await restore.replaceAtomically(with: SyncSnapshot(
                    deviceID: "remote", accounts: accounts, deletedOtpTombstones: [],
                    vault: SyncVaultSnapshot(groups: snapshot.groups, urls: [], logins: snapshot.logins, deletedVaultTombstones: [])
                ))
                throw SecureStorageValidationError("remote restore truncated OTP links")
            } catch SecureStorageError.multipleOtpLinks {}
            do {
                try await vault.importSnapshot(snapshot)
                throw SecureStorageValidationError("vault import truncated OTP links")
            } catch SecureStorageError.multipleOtpLinks {}
            let groups = try await vault.listGroups()
            let codes = try await otp.listMetadata()
            let queue = try await otp.listSyncOutbox()
            try expect(groups.isEmpty && codes.isEmpty && queue.isEmpty, "incompatible links leave storage untouched")
            checks += 4
        }
        return checks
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
