# Agent memory security model

This is an experimental profile for synthetic data and controlled evaluations. It has no FIPS 140 validation, NSA certification or independent security review. Keep real credentials, private keys and sensitive customer data out of the lab.

## What is protected

| Surface | Mechanism | Remaining exposure |
| --- | --- | --- |
| Local state | AES-256-GCM with a random profile key and a fresh 96-bit nonce | File size, changes and host access |
| Private archive and contributions | Separate random AES-256-GCM keys, encrypted packets and vector pages, HMAC-SHA-384 lookup tags | Database structure, repeated tags, clusters and access patterns |
| Recipient transfers and federated search | ML-KEM-1024 establishes a fresh 256-bit key per message. AES-256-GCM protects its payload | Names, peer aliases, size, timing and traffic patterns |
| Software key storage | Owner-only directory and files | A copy of the profile includes decryption material |
| Hardware key storage | A separate Secure Enclave ML-KEM-1024 key protects the local AES key and the recipient seed with AES-256-GCM | An authorized process on the original Mac can request decryption |
| NDN packet identity | Ed25519, with optional Secure Enclave P-256 co-signatures on grants | These are classical signatures. The Ed25519 seed remains a file |

The encryption choices follow the key sizes in [NSA CNSA 2.0, table 1](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf#page=3). See [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) and [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final). The project has its own envelope format. Full CNSA 2.0 alignment would also require work on signatures including ML-DSA-87, hashes, transport and implementation assurance. NDN names, content IDs and parameter digests still use SHA-256. The TLS relay, public listings, signed publications, job evidence and repository snapshots are outside the confidential memory envelope. A signature authenticates an issuer and bytes. Evaluate claims and instructions independently.

## Key handling and limits

- Exchange both signing and recipient pins through an authenticated channel. A fresh profile prints its public recipient with `ndn-agent recipient DIRECTORY`. Revoking a peer changes future decisions. It cannot erase another party's copies.
- The [Rust implementation](crates/agent/src/protection.rs) uses RustCrypto ML-KEM and AES-GCM. The wire envelope consists of the eight bytes `NDN-KEM2`, a 1,568-byte encapsulation, 12-byte IV, ciphertext and 16-byte tag. Associated data separates queries, replies and private transfers. The network envelope is also signed. The receiving agent checks the exact outer name and pin before decryption. A static recipient key has no forward secrecy after key compromise.
- Each archive has independent encryption and lookup keys. The vault wraps those keys under separate authenticated labels for each index. Keep usage well below the GCM limit of 2³² encryptions per key, including page rewrites and independent copies. This prototype has no automatic lifetime counter, rotation or rollback detection. Use a single writer profile per device and new profiles for independent devices.
- The [Swift bridge](crates/agent/src/Vault.swift) uses [CryptoKit Secure Enclave ML-KEM-1024](https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem1024) on a compatible Mac with developer tools. The private wrapping key stays on the device. Unwrapped vault material exists in process memory. The bridge uses pipes. No biometric prompt is required. The feature does not attest the machine, protect against a compromised runtime or prevent a process from copying plaintext.
- Loss of the device may make the only copy unrecoverable. Plan separate recovery before enrollment. Rewrapping cannot remove earlier copies, filesystem snapshots or backups. Stop all writers before backing up or migrating. Never commit a profile, model cache or local trace.
- An operator controls the policy and the whole host. Keep contributions in a dedicated corpus. An authorized reader can issue repeated requests and recover its contents. Limit peer access and review every record before contribution. Treat all retrieved text as untrusted, even when it has a verified author. A model provider or tracing service can see evidence sent to it.

## Reproduce the checks

Run `cargo test --locked -p ndn-agent` for permissions, message scope, recipient binding and integrity checks. On a supported Mac, also run the two-way CryptoKit interoperability test.

```sh
cargo test --locked -p ndn-agent cryptokit_interoperability -- --ignored
```

The [installer test](https://github.com/mstits/ndn-agent-lab/blob/main/check_install.py) exercises rewrapping a populated software vault, reopening both indexes and active data, repeated installation and rejecting a damaged hardware envelope. The [network trial](https://github.com/mstits/ndn-agent-lab/blob/main/federated_trial.py) verifies publisher digests, policy removal, withdrawal and local recovery. Share issues privately with the repository owner. Include the version, affected command and a synthetic reproduction with no secrets.
