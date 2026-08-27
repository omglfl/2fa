import Foundation
import SecureStorageValidation

@main
struct TwoFaStorageCheck {
    static func main() async {
        do {
            let summary = try await SecureStorageValidator.validate()
            print("Secure storage check passed: \(summary.assertionCount) assertions")
        } catch {
            fputs("Secure storage check failed: \(error)\n", stderr)
            exit(1)
        }
    }
}
