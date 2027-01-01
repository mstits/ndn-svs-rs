//! Pinned ML-DSA-87 roots certify rotating online keys. Keys are wrapped by
//! the local vault. Only public certificates are cached by the other endpoint.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use ml_dsa::{Keypair, MlDsa87, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::Sha384;

mod root;
mod transport;
pub(super) use transport::Proofs;
type Secret = SigningKey<MlDsa87>;
type Public = VerifyingKey<MlDsa87>;
const FILE: &str = "auth.key";
const TAG: &[u8] = b"ndn-agent/ml-dsa-87/keys/v1";
const PIN: &str = "ml-dsa-87:";
const PUBLIC_BYTES: usize = 2592;
const SIG_BYTES: usize = 4627;
const BODY: usize = 24 + PUBLIC_BYTES;
const CERT: usize = BODY + SIG_BYTES;
const MAX_TTL: u64 = 30 * 86400;
const DEFAULT_TTL: u64 = 86400;
const INVALID: &str = "invalid ML-DSA-87 certificate";

#[derive(Serialize)]
pub struct AuthStatus {
    pub root_pin: String,
    pub root_protection: String,
    pub generation: u64,
    pub issued: u64,
    pub expires: u64,
    pub interval_seconds: u64,
    pub key_id: String,
}

struct Online {
    secret: Secret,
    certificate: Vec<u8>,
    status: AuthStatus,
}

fn public(bytes: &[u8]) -> Result<Public> {
    let encoded = bytes.try_into().map_err(|_| INVALID)?;
    Ok(Public::decode(&encoded))
}
pub(super) fn parse_pin(pin: &str) -> Result<Public> {
    if pin.len() != PIN.len() + 3456 {
        return Err("expected ML-DSA-87 root pin");
    }
    public(
        &STANDARD
            .decode(pin.strip_prefix(PIN).ok_or(INVALID)?)
            .map_err(|_| INVALID)?,
    )
}
fn secret(seed: &[u8]) -> Result<Secret> {
    let seed = Zeroizing::new(ml_dsa::Seed::try_from(seed).map_err(|_| "bad signing seed")?);
    Ok(Secret::from_seed(&seed))
}
fn sign(key: &Secret, msg: &[u8]) -> Result<Vec<u8>> {
    let sig: Signature<MlDsa87> = key.try_sign(msg).map_err(|_| "ML-DSA-87 signing failed")?;
    Ok(sig.encode().to_vec())
}
fn verify(key: &Public, msg: &[u8], sig: &[u8]) -> Result<()> {
    let signature = Signature::<MlDsa87>::try_from(sig).map_err(|_| "bad ML-DSA-87 signature")?;
    key.verify(msg, &signature)
        .map_err(|_| "ML-DSA-87 authentication failed")
}
fn number(data: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(data.try_into().map_err(|_| INVALID)?))
}
fn private_read(path: &Path) -> Result<Vec<u8>> {
    let m = path
        .symlink_metadata()
        .map_err(|_| "ML-DSA-87 key or certificate unavailable")?;
    if !m.is_file() || m.len() > 16384 || m.permissions().mode() & 0o077 != 0 {
        return Err(INVALID);
    }
    fs::read(path).map_err(|_| "cannot read authentication file")
}
fn replace(dir: &Path, folder: &File, name: &str, data: &[u8]) -> Result<()> {
    // The profile lock covers this temporary name and all generation checks.
    let tmp = dir.join("auth.next");
    if tmp.try_exists().map_err(|_| INVALID)? {
        fs::remove_file(&tmp).map_err(|_| INVALID)?;
    }
    private_file(&tmp, data)?;
    fs::rename(tmp, dir.join(name))
        .and_then(|_| folder.sync_all())
        .map_err(|_| "cannot persist authentication state")
}
fn info(cert: &[u8]) -> Result<(u64, u64, u64)> {
    if cert.len() != CERT {
        return Err(INVALID);
    }
    let (g, start, end) = (
        number(&cert[..8])?,
        number(&cert[8..16])?,
        number(&cert[16..24])?,
    );
    if g == 0 || end <= start || end - start > MAX_TTL {
        return Err(INVALID);
    }
    Ok((g, start, end))
}
impl Agent {
    fn certificate_message(&self, owner: &str, body: &[u8]) -> Result<Vec<u8>> {
        let scope = encode(&(
            "ndn-agent/ml-dsa-87/cert/v1",
            self.prefix(owner),
            hex::encode(self.pin(owner)?),
        ))?;
        Ok([scope.as_slice(), body].concat())
    }
    fn online(&self, init: Option<u64>, force: bool, t: u64) -> Result<Online> {
        let folder = File::open(&self.dir).map_err(|_| INVALID)?;
        folder
            .lock()
            .map_err(|_| "cannot lock authentication state")?;
        let vault = protection::identity(&self.dir)?;
        let path = self.dir.join(FILE);
        let marker = self.dir.join("auth.pin");
        let expected = if marker.try_exists().map_err(|_| INVALID)? {
            Some(private_read(&marker)?)
        } else {
            None
        };
        let mut root;
        let mut leaf_seed;
        let mut cert;
        let (g, start, end);
        if path.try_exists().map_err(|_| INVALID)? {
            let wrapped = private_read(&path)?;
            let secrets = vault.unwrap(TAG, &wrapped)?;
            let (raw, rest) = secrets.split_at_checked(32).ok_or(INVALID)?;
            leaf_seed = Zeroizing::new(<[u8; 32]>::try_from(raw).map_err(|_| INVALID)?);
            let (document, key) = rest.split_at_checked(CERT).ok_or(INVALID)?;
            cert = document.to_vec();
            root = root::Root::load(key)?;
            (g, start, end) = info(&cert)?;
            if t < start {
                return Err("clock precedes signing key issuance");
            }
            if let Some(ttl) = init
                && ttl != end - start
            {
                return Err("different rotation interval already enrolled");
            }
        } else {
            if expected.is_some() {
                return Err("enrolled signing key is missing");
            }
            let ttl = init.ok_or("run auth-init before enabling ML-DSA-87")?;
            if !(5..=MAX_TTL).contains(&ttl) {
                return Err("expected a rotation interval from 5 to 2592000 seconds");
            }
            root = root::Root::new(protection::hardware(&self.dir)?)?;
            leaf_seed = Zeroizing::new([0; 32]);
            cert = vec![];
            (g, start, end) = (0, 0, ttl);
        }
        if g != 0 {
            if let Some(pin) = &expected
                && pin.as_slice() != root.key()?.encode().as_slice()
            {
                return Err("unexpected signing root");
            }
            verify(
                &root.key()?,
                &self.certificate_message(&self.config.name, &cert[..BODY])?,
                &cert[BODY..],
            )?;
        }
        let renew = g == 0 || force || t >= end;
        if renew {
            leaf_seed = random()?;
        }
        let leaf = secret(leaf_seed.as_ref())?;
        let key = leaf.verifying_key().encode();
        if renew {
            let next = g.checked_add(1).ok_or(INVALID)?;
            let expiry = t.checked_add(end - start).ok_or(INVALID)?;
            cert = [
                next.to_be_bytes().as_slice(),
                &t.to_be_bytes(),
                &expiry.to_be_bytes(),
                key.as_slice(),
            ]
            .concat();
            let msg = self.certificate_message(&self.config.name, &cert)?;
            let signature = root.certify(&msg)?;
            verify(&root.key()?, &msg, &signature)?;
            cert.extend(signature);
            let mut secrets = Zeroizing::new(Vec::with_capacity(16384));
            secrets.extend_from_slice(leaf_seed.as_ref());
            secrets.extend_from_slice(&cert);
            root.store(&mut secrets);
            let wrapped = vault.wrap(TAG, &secrets)?;
            replace(&self.dir, &folder, FILE, &wrapped)?;
        } else if &cert[24..BODY] != key.as_slice() {
            return Err(INVALID);
        }
        if expected.is_none() {
            private_file(&marker, &root.key()?.encode())?;
            folder
                .sync_all()
                .map_err(|_| "cannot persist signing root")?;
        }
        let (generation, issued, expires) = info(&cert)?;
        let status = AuthStatus {
            generation,
            issued,
            expires,
            interval_seconds: expires - issued,
            root_pin: format!("{PIN}{}", STANDARD.encode(root.key()?.encode())),
            root_protection: root.kind().to_owned(),
            key_id: hex::encode(Sha384::digest(key)),
        };
        Ok(Online {
            secret: leaf,
            certificate: cert,
            status,
        })
    }
    pub fn auth_init(&self, seconds: Option<u64>) -> Result<AuthStatus> {
        let init = if seconds.is_none() && self.dir.join(FILE).try_exists().map_err(|_| INVALID)? {
            None
        } else {
            Some(seconds.unwrap_or(DEFAULT_TTL))
        };
        Ok(self.online(init, false, now())?.status)
    }
    pub fn auth_status(&self) -> Result<Option<AuthStatus>> {
        if !self.dir.join(FILE).try_exists().map_err(|_| INVALID)? {
            if self
                .dir
                .join("auth.pin")
                .try_exists()
                .map_err(|_| INVALID)?
            {
                return Err("enrolled signing key is missing");
            }
            return Ok(None);
        }
        Ok(Some(self.online(None, false, now())?.status))
    }
    pub fn rotate_auth(&self) -> Result<AuthStatus> {
        Ok(self.online(None, true, now())?.status)
    }
    fn root_pin(&self, owner: &str) -> Result<&str> {
        self.config
            .peers
            .get(owner)
            .and_then(|p| p.ml_dsa_root.as_deref())
            .ok_or("missing ML-DSA-87 pin")
    }
    fn cert_file(&self, owner: &str) -> Result<String> {
        Ok(format!(
            "auth-{}-{}.cert",
            owner,
            hex::encode(Sha384::digest(self.root_pin(owner)?.as_bytes()))
        ))
    }
    fn validate_cert(&self, owner: &str, cert: &[u8], t: u64) -> Result<u64> {
        let (generation, start, end) = info(cert)?;
        if t < start || t >= end {
            return Err("ML-DSA-87 certificate outside validity");
        }
        verify(
            &parse_pin(self.root_pin(owner)?)?,
            &self.certificate_message(owner, &cert[..BODY])?,
            &cert[BODY..],
        )?;
        Ok(generation)
    }
    fn accept_cert(&self, owner: &str, cert: &[u8], t: u64) -> Result<()> {
        let next = self.validate_cert(owner, cert, t)?;
        let name = self.cert_file(owner)?;
        let path = self.dir.join(&name);
        let folder = File::open(&self.dir).map_err(|_| INVALID)?;
        folder
            .lock()
            .map_err(|_| "cannot lock authentication state")?;
        if path.try_exists().map_err(|_| INVALID)? {
            let previous = private_read(&path)?;
            if previous == cert {
                return Ok(());
            }
            if info(&previous)?.0 >= next {
                return Err("older or conflicting signing key");
            }
        }
        replace(&self.dir, &folder, &name, cert)
    }
    fn active_key(&self, owner: &str, generation: u64, t: u64) -> Result<Public> {
        let cert = private_read(&self.dir.join(self.cert_file(owner)?))?;
        if self.validate_cert(owner, &cert, t)? != generation {
            return Err("unexpected signing key generation");
        }
        public(&cert[24..BODY])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Sandbox(PathBuf);
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn expiry_restart_rotation_and_pinned_high_water() -> Result<()> {
        let dir = Sandbox(
            std::env::temp_dir().join(format!("ndn-rotation-{}", hash(random()?.as_ref()))),
        );
        fs::create_dir(&dir.0).unwrap();
        let a = dir.0.join("a");
        let b = dir.0.join("b");
        let me = Agent::init(&a, "a", "/lab")?;
        let mut cfg = Agent::init(&b, "b", "/lab")?;
        let issue = |time| Agent::open(&a)?.online(None, false, time);
        let first = Agent::open(&a)?.online(Some(120), false, 1000)?;
        let pin = first.status.root_pin.clone();
        cfg.peers.insert(
            "a".into(),
            Peer {
                public_key: me.public_key,
                ml_dsa_root: Some(pin.clone()),
                ..Default::default()
            },
        );
        fs::write(b.join("agent.json"), encode(&cfg)?).unwrap();
        let peer = Agent::open(&b)?;
        assert!(issue(999).is_err());
        peer.accept_cert("a", &first.certificate, 1001)?;
        assert_eq!(issue(1119)?.status.key_id, first.status.key_id);
        assert!(peer.active_key("a", 1, 1120).is_err());
        let second = issue(1120)?;
        assert_eq!(second.status.generation, 2);
        assert_eq!(second.status.root_pin, pin);
        assert_ne!(second.status.key_id, first.status.key_id);
        peer.accept_cert("a", &second.certificate, 1120)?;
        let forced = Agent::open(&a)?.online(None, true, 1121)?;
        peer.accept_cert("a", &forced.certificate, 1121)?;
        let restarted = Agent::open(&b)?;
        assert!(
            restarted
                .accept_cert("a", &second.certificate, 1122)
                .is_err()
        );
        assert!(restarted.active_key("a", 2, 1123).is_err());
        let key = restarted.active_key("a", 3, 1123)?;
        let sig = sign(&forced.secret, b"verified")?;
        verify(&key, b"verified", &sig)?;
        assert!(verify(&key, b"different", &sig).is_err());
        let mut cert = forced.certificate;
        *cert.last_mut().unwrap() ^= 1;
        assert!(restarted.accept_cert("a", &cert, 1123).is_err());
        fs::write(a.join(FILE), b"damaged").unwrap();
        assert!(Agent::open(&a)?.auth_init(None).is_err());
        assert_eq!(fs::read(a.join(FILE)).unwrap(), b"damaged");
        fs::remove_file(a.join(FILE)).unwrap();
        assert!(Agent::open(&a)?.auth_init(None).is_err());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a Mac with CryptoKit ML-DSA-87"]
    fn cryptokit_mldsa87_interoperability() -> Result<()> {
        use std::process::{Command, Stdio};
        let script = r#"
            import Foundation
            import CryptoKit
            let bytes=FileHandle.standardInput.readDataToEndOfFile()
            let publicKey=try MLDSA87.PublicKey(rawRepresentation:bytes.prefix(2592))
            let msg=Data("NDN cross-check".utf8)
            guard publicKey.isValidSignature(bytes.dropFirst(2592),for:msg) else {exit(1)}
            let key=try SecureEnclave.MLDSA87.PrivateKey()
            let signature=try key.signature(for:msg)
            FileHandle.standardOutput.write(key.publicKey.rawRepresentation+signature)
        "#;
        let key = secret(random()?.as_ref())?;
        let msg = b"NDN cross-check";
        let signature = sign(&key, msg)?;
        let mut child = Command::new("/usr/bin/swift")
            .args(["-e", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(&key.verifying_key().encode()).unwrap();
        pipe.write_all(&signature).unwrap();
        drop(pipe);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), PUBLIC_BYTES + SIG_BYTES);
        verify(
            &public(&out.stdout[..PUBLIC_BYTES])?,
            msg,
            &out.stdout[PUBLIC_BYTES..],
        )
    }
}
