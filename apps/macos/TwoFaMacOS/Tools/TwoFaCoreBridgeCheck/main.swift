import CoreVectorValidation
import Foundation

guard CommandLine.arguments.count == 2 else {
    fputs("Usage: TwoFaCoreBridgeCheck <test-vectors-directory>\n", stderr)
    exit(2)
}

do {
    let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
    let summary = try CoreVectorValidator.validate(in: directory)
    print("Rust core bridge check passed: \(summary.assertionCount) assertions")
} catch {
    fputs("Rust core bridge check failed: \(error)\n", stderr)
    exit(1)
}
