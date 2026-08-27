import CoreVectorValidation
import Foundation
import SecureStorageValidation
import XCTest

final class TwoFaCoreBridgeTests: XCTestCase {
    func testSharedCoreVectors() throws {
        let packageDirectory = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let vectorDirectory = packageDirectory
            .appendingPathComponent("../../../test-vectors")
            .standardizedFileURL

        let summary = try CoreVectorValidator.validate(in: vectorDirectory)
        XCTAssertGreaterThan(summary.assertionCount, 0)
    }

    func testEncryptedStorage() async throws {
        let summary = try await SecureStorageValidator.validate()
        XCTAssertGreaterThan(summary.assertionCount, 0)
    }
}
