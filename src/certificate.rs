//! An issuer-pinned profile of NDN v0.3 certificates. Each generation is
//! unique within a fresh group namespace. The issuer never sees agent secrets.
use crate::{
    NAME, Result, number,
    packet::{finish, generic_name, name_value, unwrap_tlv},
    take, write_number,
};
use bytes::Bytes;
use chrono::{DateTime, NaiveDateTime};
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey,
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use ndn_tlv::{TlvReader, TlvWriter};

const FORMAT: &str = "%Y%m%dT%H%M%S";
const LIFETIME: u64 = 3600;

fn date(t: u64) -> Result<String> {
    let dt = DateTime::from_timestamp(t.try_into().map_err(|_| "invalid time")?, 0)
        .ok_or("invalid time")?;
    let text = dt.format(FORMAT).to_string();
    if text.len() != 15 {
        return Err("time out of range");
    }
    Ok(text)
}
fn timestamp(bytes: &[u8]) -> Result<u64> {
    if bytes.len() != 15 {
        return Err("invalid timestamp length");
    }
    NaiveDateTime::parse_from_str(std::str::from_utf8(bytes).map_err(|_| "bad time")?, FORMAT)
        .map_err(|_| "invalid calendar time")?
        .and_utc()
        .timestamp()
        .try_into()
        .map_err(|_| "time before epoch")
}
pub fn key(root: &str, role: &str, generation: u64) -> Result<Bytes> {
    if role.contains('/') || generation == 0 {
        return Err("invalid key identity");
    }
    generic_name(&format!("{root}/{role}/KEY/{generation}"))
}
pub fn name(root: &str, role: &str, generation: u64) -> Result<Bytes> {
    let prefix = name_value(&key(root, role, generation)?)?;
    let mut cert = TlvWriter::new();
    cert.write_nested(NAME, |n| {
        n.write_raw(&prefix);
        n.write_tlv(8, b"issuer");
        write_number(n, 54, generation);
    });
    finish(cert)
}
/// Only a hint for locating a certificate. Verify the resulting certificate
/// against the pinned authority before acting on the named key.
pub fn generation(locator: &[u8], identity: &[u8]) -> Result<u64> {
    let name = name_value(locator)?;
    let base = name_value(identity)?;
    if !name.starts_with(&base) {
        return Err("wrong identity");
    }
    let mut r = TlvReader::new(name.slice(base.len()..));
    if take(&mut r, 8)?.as_ref() != b"KEY" {
        return Err("wrong key prefix");
    }
    let raw = take(&mut r, 8)?;
    let id = std::str::from_utf8(&raw)
        .map_err(|_| "bad key id")?
        .parse::<u64>()
        .map_err(|_| "bad key id")?;
    if !r.is_empty() || id == 0 || raw.as_ref() != id.to_string().as_bytes() {
        return Err("invalid generation");
    }
    Ok(id)
}
fn public(bytes: &[u8]) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes.try_into().map_err(|_| "bad pin length")?)
        .map_err(|_| "invalid pin")?;
    if key.is_weak() {
        return Err("invalid key");
    }
    Ok(key)
}
pub fn issue(root: &str, role: &str, id: u64, pin: &[u8], seed: &[u8], now: u64) -> Result<Bytes> {
    let cert = name(root, role, id)?;
    let issuer = generic_name(&format!("{root}/KEY/authority"))?;
    let contents = public(pin)?
        .to_public_key_der()
        .map_err(|_| "SPKI encoding failed")?;
    let from = date(now.saturating_sub(5))?;
    let until = date(now.checked_add(LIFETIME).ok_or("time overflow")?)?;
    let authority = SigningKey::from_bytes(seed.try_into().map_err(|_| "invalid authority seed")?);
    let mut body = TlvWriter::new();
    body.write_raw(&cert);
    body.write_nested(20, |meta| {
        write_number(meta, 24, 2);
        write_number(meta, 25, 60000);
    });
    body.write_tlv(21, contents.as_bytes());
    body.write_nested(22, |info| {
        write_number(info, 27, 5);
        info.write_tlv(28, &issuer);
        info.write_nested(253, |period| {
            period.write_tlv(254, from.as_bytes());
            period.write_tlv(255, until.as_bytes());
        });
    });
    let sig = authority.sign(body.slice_from(0));
    body.write_tlv(23, &sig.to_bytes());
    let mut out = TlvWriter::new();
    out.write_tlv(6, &body.finish());
    finish(out)
}
#[derive(Debug, Clone)]
pub struct Certificate {
    pin: [u8; 32],
    start: u64,
    end: u64,
}
impl Certificate {
    pub fn pin(&self, now: u64) -> Result<&[u8; 32]> {
        if now < self.start || now > self.end {
            return Err("certificate not currently valid");
        }
        Ok(&self.pin)
    }
}
pub fn verify(
    wire: &[u8],
    root: &str,
    role: &str,
    id: u64,
    anchor: &[u8],
    now: u64,
) -> Result<Certificate> {
    let raw = unwrap_tlv(wire, 6)?;
    let mut body = TlvReader::new(raw.clone());
    if take(&mut body, NAME)? != name_value(&name(root, role, id)?)? {
        return Err("wrong certificate name");
    }
    let mut meta = TlvReader::new(take(&mut body, 20)?);
    if number(take(&mut meta, 24)?)? != 2 || number(take(&mut meta, 25)?)? == 0 || !meta.is_empty()
    {
        return Err("invalid certificate metadata");
    }
    let spki = take(&mut body, 21)?;
    let mut info = TlvReader::new(take(&mut body, 22)?);
    if number(take(&mut info, 27)?)? != 5
        || take(&mut info, 28)? != generic_name(&format!("{root}/KEY/authority"))?
    {
        return Err("unexpected issuer");
    }
    let mut period = TlvReader::new(take(&mut info, 253)?);
    let start = timestamp(&take(&mut period, 254)?)?;
    let end = timestamp(&take(&mut period, 255)?)?;
    let signed_end = body.position();
    let sig =
        Signature::from_slice(&take(&mut body, 23)?).map_err(|_| "invalid issuer signature")?;
    if !period.is_empty()
        || !info.is_empty()
        || !body.is_empty()
        || end <= start
        || end - start > LIFETIME + 5
    {
        return Err("invalid certificate fields");
    }
    public(anchor)?
        .verify_strict(&raw[..signed_end], &sig)
        .map_err(|_| "wrong authority signature")?;
    let pin = VerifyingKey::from_public_key_der(&spki)
        .map_err(|_| "invalid certificate public key")?
        .to_bytes();
    public(&pin)?;
    let cert = Certificate { pin, start, end };
    cert.pin(now)?;
    Ok(cert)
}

/// Decode a certificate lookup hint relative to an enrolled identity.
/// The caller must still verify the full issuer signature and expected name.
pub fn certificate_id(wire_name: &[u8], identity: &[u8]) -> Result<u64> {
    let name = name_value(wire_name)?;
    let base = name_value(identity)?;
    if !name.starts_with(&base) {
        return Err("different identity");
    }
    let mut r = TlvReader::new(name.slice(base.len()..));
    if take(&mut r, 8)?.as_ref() != b"KEY" {
        return Err("not a certificate");
    }
    let raw = take(&mut r, 8)?;
    std::str::from_utf8(&raw)
        .map_err(|_| "bad key id")?
        .parse()
        .map_err(|_| "bad key id")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::public_key;
    #[test]
    fn rotation_binds_run_name_generation_time_and_issuer() {
        let seed = [1; 32];
        let anchor = public_key(&seed).unwrap();
        let pin = public_key(&[2; 32]).unwrap();
        let mut wire = issue("/run", "alpha", 2, &pin, &seed, 1000)
            .unwrap()
            .to_vec();
        let check =
            |w: &[u8], role, id, issuer: &[u8], now| verify(w, "/run", role, id, issuer, now);
        let cert = check(&wire, "alpha", 2, &anchor, 1000).unwrap();
        assert_eq!(cert.pin(1100).unwrap(), &pin);
        assert!(cert.pin(4601).is_err());
        assert!(check(&wire, "alpha", 1, &anchor, 1000).is_err());
        assert!(check(&wire, "beta", 2, &anchor, 1000).is_err());
        assert!(check(&wire, "alpha", 2, &pin, 1000).is_err());
        assert!(check(&wire, "alpha", 2, &anchor, 994).is_err());
        assert!(check(&wire, "alpha", 2, &anchor, 4601).is_err());
        assert!(verify(&wire, "/other", "alpha", 2, &anchor, 1000).is_err());
        *wire.last_mut().unwrap() ^= 1;
        assert!(check(&wire, "alpha", 2, &anchor, 1000).is_err());
    }
}
