//! Version 2 envelope. Single-use ML-KEM shared secrets key one AES-256-GCM
//! message. Local state uses an independent random key never exposed as a recipient.
use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ml_kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, MlKem1024};
use std::str::FromStr;
use zeroize::Zeroize;

const KEY_FILE: &str = "vault.key";
const SOFTWARE: &[u8] = b"NDN-V2-SOFTWARE\0";
const HARDWARE: &[u8] = b"NDN-V2-ENCLAVE\0";
const PUBLIC: &str = "mlkem1024:";
const WIRE: &[u8] = b"NDN-KEM2";
const KEM_BYTES: usize = 1568;
pub const STATE: &[u8] = b"ndn/state/v2";
pub const TRANSFER: &[u8] = b"ndn/transfer/v2";
pub const QUERY: &[u8] = b"ndn/search/query/v2";
pub const REPLY: &[u8] = b"ndn/search/reply/v2";

pub(super) fn seal(key: &[u8], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| "no local entropy")?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid encryption key")?;
    let body = cipher
        .encrypt(&nonce.into(), Payload { msg: plain, aad })
        .map_err(|_| "encryption failed")?;
    Ok([nonce.as_slice(), &body].concat())
}
pub(super) fn open(key: &[u8], aad: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (iv, body) = data.split_at_checked(12).ok_or("truncated ciphertext")?;
    let nonce: [u8; 12] = iv.try_into().map_err(|_| "invalid nonce")?;
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| "invalid encryption key")?
        .decrypt(&nonce.into(), Payload { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| "authentication failed")
}
pub(super) struct Recipient(EncapsulationKey<MlKem1024>);
impl FromStr for Recipient {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self> {
        let raw = STANDARD
            .decode(
                s.strip_prefix(PUBLIC)
                    .ok_or("ML-KEM-1024 recipient required")?,
            )
            .map_err(|_| "invalid recipient")?;
        let key = raw
            .as_slice()
            .try_into()
            .map_err(|_| "invalid recipient size")?;
        Ok(Self(
            EncapsulationKey::new(&key).map_err(|_| "invalid encapsulation key")?,
        ))
    }
}
impl Recipient {
    pub(super) fn encrypt(&self, purpose: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let (ct, mut secret) = self.0.encapsulate();
        let body = seal(&secret, purpose, plain);
        secret.as_mut_slice().zeroize();
        Ok([WIRE, ct.as_slice(), &body?].concat())
    }
}
pub(super) struct Identity(Zeroizing<Vec<u8>>);
impl Identity {
    fn kem(&self) -> DecapsulationKey<MlKem1024> {
        DecapsulationKey::from_seed(self.0[32..].try_into().expect("validated ML-KEM seed"))
    }
    pub(super) fn public(&self) -> String {
        format!(
            "{PUBLIC}{}",
            STANDARD.encode(self.kem().encapsulation_key().to_bytes())
        )
    }
    pub(super) fn decrypt(&self, purpose: &[u8], wire: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (ct, body) = wire
            .strip_prefix(WIRE)
            .and_then(|b| b.split_at_checked(KEM_BYTES))
            .ok_or("expected a v2 envelope")?;
        let mut secret = self
            .kem()
            .decapsulate(&ct.try_into().map_err(|_| "invalid encapsulation")?);
        let result = open(&secret, purpose, body);
        secret.as_mut_slice().zeroize();
        result
    }
    pub(super) fn wrap(&self, purpose: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        seal(&self.0[..32], purpose, data)
    }
    pub(super) fn unwrap(&self, purpose: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        open(&self.0[..32], purpose, data)
    }
}
fn read(dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let path = dir.join(KEY_FILE);
    let meta = path
        .symlink_metadata()
        .map_err(|_| "missing v2 vault key")?;
    if !meta.is_file() || meta.len() > 8192 || meta.permissions().mode() & 0o077 != 0 {
        return Err("invalid private key file");
    }
    Ok(Zeroizing::new(
        fs::read(path).map_err(|_| "unreadable vault key")?,
    ))
}
fn decode_key(bytes: &[u8]) -> Result<Identity> {
    let key = if let Some(raw) = bytes.strip_prefix(SOFTWARE) {
        Zeroizing::new(raw.to_vec())
    } else {
        device::vault(
            false,
            bytes
                .strip_prefix(HARDWARE)
                .ok_or("unsupported vault key")?,
        )?
    };
    if key.len() != 96 {
        return Err("bad vault key length");
    }
    Ok(Identity(key))
}
fn hardware_key(key: &[u8]) -> Result<Vec<u8>> {
    let wrapped = device::vault(true, key)?;
    let bytes = [HARDWARE, &wrapped].concat();
    if decode_key(&bytes)?.0.as_slice() != key {
        return Err("hardware round trip failed");
    }
    Ok(bytes)
}
pub(super) fn hardware(dir: &Path) -> Result<bool> {
    Ok(read(dir)?.starts_with(HARDWARE))
}
pub(super) fn identity(dir: &Path) -> Result<Identity> {
    decode_key(&read(dir)?)
}
pub(super) struct NewKey {
    key: Identity,
    encoded: Zeroizing<Vec<u8>>,
}
impl NewKey {
    pub(super) fn prepare(hardware: bool) -> Result<Self> {
        let mut material = Zeroizing::new(vec![0u8; 96]);
        getrandom::fill(&mut material).map_err(|_| "no local entropy")?;
        let bytes = Zeroizing::new(if hardware {
            hardware_key(&material)?
        } else {
            [SOFTWARE, &material].concat()
        });
        Ok(Self {
            key: Identity(material),
            encoded: bytes,
        })
    }
    pub(super) fn store(self, dir: &Path) -> Result<Identity> {
        private_file(&dir.join(KEY_FILE), &self.encoded)?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| "cannot persist vault key")?;
        Ok(self.key)
    }
}

impl Agent {
    pub fn vault_status(&self) -> Result<&'static str> {
        let raw = read(&self.dir)?;
        decode_key(&raw)?;
        Ok(if raw.starts_with(HARDWARE) {
            "SecureEnclave.MLKEM1024"
        } else {
            "software"
        })
    }
    /// Rewrap only after decrypting the state and all available index headers.
    pub fn lock_vault(&self) -> Result<&'static str> {
        let folder = File::open(&self.dir).map_err(|_| "missing profile")?;
        folder.lock().map_err(|_| "profile busy")?;
        let raw = read(&self.dir)?;
        let key = decode_key(&raw)?;
        if raw.starts_with(HARDWARE) {
            return Ok("SecureEnclave.MLKEM1024");
        }
        self.state()?;
        if self.has_index()? {
            self.index_stats()?;
        }
        if self
            .dir
            .join("contributions.sqlite3")
            .try_exists()
            .map_err(|_| "index inaccessible")?
        {
            self.contribution_stats()?;
        }
        let bytes = hardware_key(&key.0)?;
        let temp = self.dir.join("vault.key.next");
        if temp.try_exists().map_err(|_| "cannot check staging file")? {
            fs::remove_file(&temp).map_err(|_| "cannot retire unfinished envelope")?;
        }
        private_file(&temp, &bytes)?;
        if fs::read(&temp).map_err(|_| "cannot read staging file")? != bytes {
            return Err("staged envelope differs");
        }
        fs::rename(temp, self.dir.join(KEY_FILE))
            .and_then(|_| folder.sync_all())
            .map_err(|_| "could not commit hardware key")?;
        self.vault_status()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_and_recipient_are_bound() -> Result<()> {
        let a = Identity(Zeroizing::new(vec![7; 96]));
        let other = Identity(Zeroizing::new(vec![8; 96]));
        let pk = a.public().parse::<Recipient>()?;
        let mut wire = pk.encrypt(QUERY, b"local test")?;
        assert_eq!(a.decrypt(QUERY, &wire)?.as_slice(), b"local test");
        assert!(a.decrypt(REPLY, &wire).is_err());
        assert!(other.decrypt(QUERY, &wire).is_err());
        *wire.last_mut().unwrap() ^= 1;
        assert!(a.decrypt(QUERY, &wire).is_err());
        assert!("age1legacy".parse::<Recipient>().is_err());
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
#[test]
#[ignore = "requires CryptoKit ML-KEM-1024 and the macOS 26 SDK"]
fn cryptokit_interoperability() -> Result<()> {
    use std::process::{Command, Stdio};
    // Synthetic seed used only for this cross-implementation test.
    let identity = Identity(Zeroizing::new(vec![17; 96]));
    let outbound = identity
        .public()
        .parse::<Recipient>()?
        .encrypt(QUERY, b"from Rust")?;
    let script = r#"
        import Foundation
        import CryptoKit
        let key = try MLKEM1024.PrivateKey(seedRepresentation: Data(repeating: 17, count: 64), publicKey: nil)
        let wire = FileHandle.standardInput.readDataToEndOfFile()
        let secret = try key.decapsulate(wire.dropFirst(8).prefix(1568))
        let box = try AES.GCM.SealedBox(combined: wire.dropFirst(1576))
        let plain = try AES.GCM.open(box, using: secret, authenticating: Data("ndn/search/query/v2".utf8))
        guard plain == Data("from Rust".utf8) else { exit(1) }
        let pair = try key.publicKey.encapsulate()
        let encrypted = try AES.GCM.seal(Data("from CryptoKit".utf8), using: pair.sharedSecret,
                                       authenticating: Data("ndn/search/reply/v2".utf8))
        FileHandle.standardOutput.write(Data("NDN-KEM2".utf8) + pair.encapsulated + encrypted.combined!)
    "#;
    let mut child = Command::new("/usr/bin/swift")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&outbound).unwrap();
    let reply = child.wait_with_output().unwrap();
    assert!(reply.status.success());
    assert_eq!(
        identity.decrypt(REPLY, &reply.stdout)?.as_slice(),
        b"from CryptoKit"
    );
    Ok(())
}
