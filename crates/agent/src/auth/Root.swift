// Only the certificate body and an opaque device reference cross the pipe.
import CryptoKit
import Foundation

struct Request: Decodable {
    let reference: Data
    let message: Data
}

struct Response: Encodable {
    let reference: Data
    let pin: Data
    let signature: Data
}

do {
    let request = try JSONDecoder().decode(Request.self, from: FileHandle.standardInput.readDataToEndOfFile())
    let key = try request.reference.isEmpty
        ? SecureEnclave.MLDSA87.PrivateKey()
        : SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: request.reference)
    let response = try Response(reference: key.dataRepresentation, pin: key.publicKey.rawRepresentation,
                                signature: key.signature(for: request.message))
    FileHandle.standardOutput.write(try JSONEncoder().encode(response))
} catch {
    exit(1)
}
