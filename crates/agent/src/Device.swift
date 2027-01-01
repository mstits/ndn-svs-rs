// Device-bound key reference and signing only. Policy and verification live in Rust.
import CryptoKit
import Foundation

enum DeviceError: Error { case unavailable, input }

func perform() throws {
    guard SecureEnclave.isAvailable else { throw DeviceError.unavailable }
    let raw = FileHandle.standardInput.readDataToEndOfFile()
    guard let input = try JSONSerialization.jsonObject(with: raw) as? [String: String],
          let message = Data(base64Encoded: input["message"] ?? ""), !message.isEmpty,
          let reference = input["reference"] else { throw DeviceError.input }
    let key: SecureEnclave.P256.Signing.PrivateKey
    if reference.isEmpty {
        key = try SecureEnclave.P256.Signing.PrivateKey()
    } else {
        guard let data = Data(base64Encoded: reference) else { throw DeviceError.input }
        key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
    }
    let signature = try key.signature(for: message)
    let output = ["pin": key.publicKey.x963Representation.map { String(format: "%02x", $0) }.joined(),
                  "reference": key.dataRepresentation.base64EncodedString(),
                  "signature": signature.derRepresentation.base64EncodedString()]
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: output))
}

do { try perform() } catch { exit(1) }
