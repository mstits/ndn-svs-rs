//! The root signs a certificate only on enrollment or renewal. The profile
//! holds an opaque reference for hardware roots. Changing storage later does
//! not silently replace the root pinned by other agents.
use super::*;

#[cfg(target_os = "macos")]
fn issue(reference: &[u8], message: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    use std::process::{Command, Stdio};
    #[derive(Deserialize)]
    struct Response {
        reference: String,
        pin: String,
        signature: String,
    }
    let input = Zeroizing::new(encode(&serde_json::json!({
        "reference":STANDARD.encode(reference),"message":STANDARD.encode(message)
    }))?);
    let mut child = Command::new("/usr/bin/swift")
        .args(["-e", include_str!("Root.swift")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Apple developer tools required")?;
    let sent = child.stdin.take().ok_or(INVALID)?.write_all(&input);
    let output = child.wait_with_output().map_err(|_| INVALID)?;
    if sent.is_err() || !output.status.success() {
        return Err("Secure Enclave ML-DSA-87 unavailable");
    }
    let answer: Response = decode(&Zeroizing::new(output.stdout))?;
    let raw = |s: String| STANDARD.decode(s).map_err(|_| INVALID);
    Ok((
        raw(answer.reference)?,
        raw(answer.pin)?,
        raw(answer.signature)?,
    ))
}
#[cfg(not(target_os = "macos"))]
fn issue(_reference: &[u8], _message: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    Err("this root requires Secure Enclave ML-DSA-87")
}

pub(super) enum Root {
    Vault(Zeroizing<[u8; 32]>),
    Device {
        reference: Zeroizing<Vec<u8>>,
        pin: Vec<u8>,
    },
}
impl Root {
    pub(super) fn new(device: bool) -> Result<Self> {
        if device {
            Ok(Self::Device {
                reference: Zeroizing::new(vec![]),
                pin: vec![],
            })
        } else {
            Ok(Self::Vault(random()?))
        }
    }
    pub(super) fn load(bytes: &[u8]) -> Result<Self> {
        match bytes.split_first() {
            Some((0, s)) => Ok(Self::Vault(Zeroizing::new(
                s.try_into().map_err(|_| INVALID)?,
            ))),
            Some((1, s)) if s.len() > PUBLIC_BYTES && s.len() <= PUBLIC_BYTES + 4096 => {
                Ok(Self::Device {
                    pin: s[..PUBLIC_BYTES].to_vec(),
                    reference: Zeroizing::new(s[PUBLIC_BYTES..].to_vec()),
                })
            }
            _ => Err(INVALID),
        }
    }
    pub(super) fn store(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Vault(seed) => {
                bytes.push(0);
                bytes.extend_from_slice(seed.as_ref());
            }
            Self::Device { reference, pin } => {
                bytes.push(1);
                bytes.extend_from_slice(pin);
                bytes.extend_from_slice(reference);
            }
        }
    }
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Self::Vault(_) => "vault",
            Self::Device { .. } => "SecureEnclave.MLDSA87",
        }
    }
    pub(super) fn key(&self) -> Result<Public> {
        match self {
            Self::Vault(seed) => Ok(secret(seed.as_ref())?.verifying_key()),
            Self::Device { pin, .. } => public(pin),
        }
    }
    pub(super) fn certify(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Vault(seed) => sign(&secret(seed.as_ref())?, message),
            Self::Device { reference, pin } => {
                let (opaque, key, sig) = issue(reference, message)?;
                if opaque.is_empty() || opaque.len() > 4096 || (!pin.is_empty() && *pin != key) {
                    return Err(INVALID);
                }
                verify(&public(&key)?, message, &sig)?;
                *reference = Zeroizing::new(opaque);
                *pin = key;
                Ok(sig)
            }
        }
    }
}
