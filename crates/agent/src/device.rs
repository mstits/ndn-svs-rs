//! Optional device co-signing. Existing signing seeds remain the wire identities.
//! Relying parties pin the P-256 public key independently before requiring it.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    pin: String,
    reference: String,
}

#[derive(Deserialize)]
struct Response {
    pin: String,
    reference: String,
    signature: String,
}

#[cfg(target_os = "macos")]
fn sign(reference: &str, message: &[u8]) -> Result<Response> {
    use std::process::{Command, Stdio};
    let mut swift = Command::new("/usr/bin/swift")
        .arg("-e")
        .arg(include_str!("Device.swift"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Swift and Apple developer tools required")?;
    let input = Zeroizing::new(encode(
        &serde_json::json!({"reference":reference,"message":STANDARD.encode(message)}),
    )?);
    swift
        .stdin
        .take()
        .ok_or("missing signer pipe")?
        .write_all(&input)
        .map_err(|_| "device signer input failed")?;
    let output = swift
        .wait_with_output()
        .map_err(|_| "cannot contact Secure Enclave")?;
    if !output.status.success() {
        return Err("Secure Enclave signing unavailable");
    }
    decode(&Zeroizing::new(output.stdout))
}
#[cfg(not(target_os = "macos"))]
fn sign(_reference: &str, _message: &[u8]) -> Result<Response> {
    Err("Secure Enclave signing requires an eligible Mac")
}

pub(crate) fn key(pin: &str) -> Result<VerifyingKey> {
    if pin.len() != 130 || !pin.starts_with("04") {
        return Err("invalid device pin");
    }
    VerifyingKey::from_sec1_bytes(&hex::decode(pin).map_err(|_| "invalid device pin")?)
        .map_err(|_| "invalid device key")
}

pub(crate) fn verify(pin: &str, msg: &[u8], sig: &str) -> Result<()> {
    let der = STANDARD
        .decode(sig)
        .map_err(|_| "invalid device signature")?;
    let signature = Signature::from_der(&der).map_err(|_| "invalid device signature")?;
    key(pin)?
        .verify(msg, &signature)
        .map_err(|_| "device signature rejected")
}

impl Agent {
    fn device(&self) -> Result<Option<Device>> {
        let path = self.dir.join("device.json");
        if !path.try_exists().map_err(|_| "cannot inspect device")? {
            return Ok(None);
        }
        let meta = path
            .symlink_metadata()
            .map_err(|_| "device reference unavailable")?;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > 8192 {
            return Err("invalid device reference");
        }
        let d: Device = load(&path)?;
        if d.reference.is_empty() {
            return Err("missing device reference");
        }
        key(&d.pin)?;
        Ok(Some(d))
    }
    pub fn device_pin(&self) -> Result<Option<String>> {
        Ok(self.device()?.map(|d| d.pin))
    }
    /// Idempotent enrollment and possession check. No software fallback.
    pub fn enroll_device(&self) -> Result<String> {
        let folder = File::open(&self.dir).map_err(|_| "missing profile")?;
        folder.lock().map_err(|_| "profile busy")?;
        let existing = self.device()?;
        let challenge = encode(&(
            "ndn-agent/device-check/v1",
            &self.config.root,
            &self.config.public_key,
            hex::encode(random()?.as_ref()),
        ))?;
        let response = sign(
            existing.as_ref().map_or("", |d| d.reference.as_str()),
            &challenge,
        )?;
        verify(&response.pin, &challenge, &response.signature)?;
        if let Some(previous) = existing {
            if previous.pin != response.pin {
                return Err("different device key");
            }
        } else {
            let key = Device {
                pin: response.pin.clone(),
                reference: response.reference,
            };
            private_file(
                &self.dir.join("device.json"),
                &Zeroizing::new(encode(&key)?),
            )?;
            folder
                .sync_all()
                .map_err(|_| "cannot persist device reference")?;
        }
        Ok(response.pin)
    }
    pub(crate) fn device_sign(&self, message: &[u8]) -> Result<Option<String>> {
        let Some(device) = self.device()? else {
            return Ok(None);
        };
        let result = sign(&device.reference, message)?;
        verify(&device.pin, message, &result.signature)?;
        Ok(Some(result.signature))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn vault(seal: bool, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("/usr/bin/swift")
        .args(["-e", include_str!("Vault.swift")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Apple developer tools required")?;
    let mut pipe = child.stdin.take().ok_or("missing key pipe")?;
    let sent = pipe
        .write_all(&[if seal { 1 } else { 2 }])
        .and_then(|_| pipe.write_all(data));
    drop(pipe);
    let output = child
        .wait_with_output()
        .map_err(|_| "Secure Enclave unavailable")?;
    let bytes = Zeroizing::new(output.stdout);
    if sent.is_err() || !output.status.success() || bytes.is_empty() || bytes.len() > 8192 {
        return Err("Secure Enclave ML-KEM-1024 unavailable or key damaged");
    }
    Ok(bytes)
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn vault(_: bool, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Err("hardware vault requires a Mac with Secure Enclave ML-KEM-1024")
}
