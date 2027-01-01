// Only the opaque Enclave reference and encrypted vault material leave this process on seal.
import CryptoKit
import Foundation

struct Envelope: Codable {
    let suite: String
    let reference: Data
    let encapsulation: Data
    let ciphertext: Data
}

func transform(_ input: Data) throws -> Data {
    let suite = "ndn-vault-v2/ML-KEM-1024/AES-256-GCM"
    let context = Data(suite.utf8)
    if input.first == 1 {
        let key = try SecureEnclave.MLKEM1024.PrivateKey.generate()
        let wrapped = try key.publicKey.encapsulate()
        let box = try AES.GCM.seal(input.dropFirst(), using: wrapped.sharedSecret, authenticating: context)
        guard let combined = box.combined else { throw CocoaError(.fileWriteUnknown) }
        return try JSONEncoder().encode(Envelope(suite: suite, reference: key.dataRepresentation,
            encapsulation: wrapped.encapsulated, ciphertext: combined))
    }
    guard input.first == 2 else { throw CocoaError(.fileReadCorruptFile) }
    let box = try JSONDecoder().decode(Envelope.self, from: input.dropFirst())
    guard box.suite == suite else { throw CocoaError(.fileReadCorruptFile) }
    let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: box.reference)
    let secret = try key.decapsulate(box.encapsulation)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: box.ciphertext), using: secret, authenticating: context)
}

do {
    FileHandle.standardOutput.write(try transform(FileHandle.standardInput.readDataToEndOfFile()))
} catch {
    exit(1)
}
