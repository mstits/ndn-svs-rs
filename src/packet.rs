//! A strict NDN v0.3 profile for exact-name, single-packet objects.
//! All names are complete Name TLVs, including arbitrary typed components.
//! The application chooses the trusted name, KeyLocator and public key.
use super::{MAX_BYTES, NAME, Result, check_name, number, take, write_number};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ndn_tlv::{TlvReader, TlvWriter};

const INTEREST: u64 = 5;
const DATA: u64 = 6;
const NONCE: u64 = 10;
const LIFETIME: u64 = 12;
const MUST_BE_FRESH: u64 = 18;
const META: u64 = 20;
const CONTENT: u64 = 21;
const SIG_INFO: u64 = 22;
const SIG_VALUE: u64 = 23;
const CONTENT_TYPE: u64 = 24;
const FRESHNESS: u64 = 25;
const SIG_TYPE: u64 = 27;
const LOCATOR: u64 = 28;
const ED25519: u64 = 5;

fn bounded(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_BYTES {
        Err("packet exceeds local limit")
    } else {
        Ok(())
    }
}

fn complete(reader: &TlvReader) -> Result<()> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err("extra TLV fields")
    }
}

pub(crate) fn unwrap_tlv(wire: &[u8], tag: u64) -> Result<Bytes> {
    bounded(wire)?;
    let mut reader = TlvReader::new(Bytes::copy_from_slice(wire));
    let body = take(&mut reader, tag)?;
    complete(&reader)?;
    Ok(body)
}

pub(crate) fn name_value(wire: &[u8]) -> Result<Bytes> {
    let value = unwrap_tlv(wire, NAME)?;
    if value.is_empty() {
        return Err("empty name");
    }
    check_name(&value)?;
    Ok(value)
}

pub(crate) fn finish(out: TlvWriter) -> Result<Bytes> {
    let bytes = out.finish();
    bounded(&bytes)?;
    Ok(bytes)
}

/// An exact, MustBeFresh Interest. Generate a new nonce on every retry.
pub fn interest(name: &[u8], lifetime_ms: u32) -> Result<Bytes> {
    name_value(name)?;
    if lifetime_ms == 0 {
        return Err("zero Interest lifetime");
    }
    let mut nonce = [0u8; 4];
    getrandom::fill(&mut nonce).map_err(|_| "no system entropy")?;
    let mut out = TlvWriter::new();
    out.write_nested(INTEREST, |body| {
        body.write_raw(name);
        body.write_tlv(MUST_BE_FRESH, &[]);
        body.write_tlv(NONCE, &nonce);
        write_number(body, LIFETIME, lifetime_ms.into());
    });
    finish(out)
}

/// Default SVS v3 publication name with Timestamp and SequenceNum components.
pub fn publication_name(node: &[u8], group: &[u8], boot: u64, seq: u64) -> Result<Bytes> {
    if seq == 0 {
        return Err("sequence must be positive");
    }
    let node = name_value(node)?;
    let group = name_value(group)?;
    let mut out = TlvWriter::new();
    out.write_nested(NAME, |body| {
        body.write_raw(&node);
        body.write_raw(&group);
        write_number(body, 56, boot);
        write_number(body, 58, seq);
    });
    finish(out)
}

fn signing_key(seed: &[u8]) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(
        seed.try_into()
            .map_err(|_| "expected 32-byte Ed25519 seed")?,
    ))
}

pub fn public_key(seed: &[u8]) -> Result<[u8; 32]> {
    Ok(signing_key(seed)?.verifying_key().to_bytes())
}

/// Sign Name through the end of SignatureInfo, excluding the outer Data header.
pub fn sign_data(
    name: &[u8],
    key_name: &[u8],
    content: &[u8],
    seed: &[u8],
    freshness_ms: u32,
) -> Result<Bytes> {
    sign_blob(name, key_name, content, seed, freshness_ms, None)
}

fn sign_blob(
    name: &[u8],
    key_name: &[u8],
    content: &[u8],
    seed: &[u8],
    freshness_ms: u32,
    last: Option<u32>,
) -> Result<Bytes> {
    name_value(name)?;
    name_value(key_name)?;
    bounded(content)?;
    let key = signing_key(seed)?;
    let mut body = TlvWriter::new();
    body.write_raw(name);
    body.write_nested(META, |meta| {
        write_number(meta, FRESHNESS, freshness_ms.into());
        if let Some(last) = last {
            meta.write_nested(26, |component| write_number(component, 50, last.into()));
        }
    });
    body.write_tlv(CONTENT, content);
    body.write_nested(SIG_INFO, |info| {
        write_number(info, SIG_TYPE, ED25519);
        info.write_tlv(LOCATOR, key_name);
    });
    bounded(body.slice_from(0))?;
    let signature = key.sign(body.slice_from(0));
    body.write_tlv(SIG_VALUE, &signature.to_bytes());
    let mut out = TlvWriter::new();
    out.write_tlv(DATA, &body.finish());
    finish(out)
}

/// Return the content only after matching both expected names and verifying
/// the original signed bytes. No network key lookup or trust in packet metadata.
pub fn verify_data(wire: &[u8], name: &[u8], key_name: &[u8], pin: &[u8]) -> Result<Bytes> {
    verify_blob(wire, name, key_name, pin, None)
}

fn verify_blob(
    wire: &[u8],
    name: &[u8],
    key_name: &[u8],
    pin: &[u8],
    last: Option<u32>,
) -> Result<Bytes> {
    let expected = name_value(name)?;
    name_value(key_name)?;
    let body = unwrap_tlv(wire, DATA)?;
    let mut fields = TlvReader::new(body.clone());
    if take(&mut fields, NAME)? != expected {
        return Err("unexpected Data name");
    }
    if fields.peek_type() == Ok(META) {
        let mut meta = TlvReader::new(take(&mut fields, META)?);
        if meta.peek_type() == Ok(CONTENT_TYPE) && number(take(&mut meta, CONTENT_TYPE)?)? != 0 {
            return Err("expected Blob content");
        }
        if meta.peek_type() == Ok(FRESHNESS) {
            number(take(&mut meta, FRESHNESS)?)?;
        }
        if let Some(last) = last {
            let mut final_id = TlvWriter::new();
            write_number(&mut final_id, 50, last.into());
            if take(&mut meta, 26)? != final_id.finish() {
                return Err("wrong FinalBlockId");
            }
        }
        complete(&meta)?;
    } else if last.is_some() {
        return Err("missing FinalBlockId");
    }
    let content = take(&mut fields, CONTENT)?;
    let mut info = TlvReader::new(take(&mut fields, SIG_INFO)?);
    if number(take(&mut info, SIG_TYPE)?)? != ED25519 || take(&mut info, LOCATOR)? != key_name {
        return Err("unexpected signer or algorithm");
    }
    complete(&info)?;
    let signed_end = fields.position();
    let signature = Signature::from_slice(&take(&mut fields, SIG_VALUE)?)
        .map_err(|_| "invalid signature length")?;
    complete(&fields)?;
    let key = VerifyingKey::from_bytes(pin.try_into().map_err(|_| "expected 32-byte public key")?)
        .map_err(|_| "bad public key")?;
    key.verify_strict(&body[..signed_end], &signature)
        .map_err(|_| "invalid Data signature")?;
    Ok(content)
}

/// Encode a restricted absolute URI with unescaped, generic components.
/// For arbitrary names, pass a binary Name TLV to the packet APIs directly.
pub fn generic_name(uri: &str) -> Result<Bytes> {
    bounded(uri.as_bytes())?;
    let parts = uri.strip_prefix('/').ok_or("expected absolute name")?;
    let mut components = TlvWriter::new();
    for part in parts.split('/') {
        if part.is_empty()
            || part.bytes().all(|b| b == b'.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err("expected unescaped generic components");
        }
        components.write_tlv(8, part.as_bytes());
    }
    let mut name = TlvWriter::new();
    name.write_tlv(NAME, &components.finish());
    finish(name)
}

/// Inverse of generic_name. Reject typed, escaped or ambiguous names.
pub fn generic_uri(name: &[u8]) -> Result<String> {
    let mut parts = TlvReader::new(name_value(name)?);
    let mut uri = String::new();
    while !parts.is_empty() {
        uri.push('/');
        uri.push_str(std::str::from_utf8(&take(&mut parts, 8)?).map_err(|_| "non-UTF8 component")?);
    }
    if generic_name(&uri)?.as_ref() != name {
        return Err("ambiguous name");
    }
    Ok(uri)
}

/// Extract a routing hint only. Callers must validate parameters and policy.
pub fn interest_name(wire: &[u8]) -> Result<Bytes> {
    let body = unwrap_tlv(wire, INTEREST)?;
    let mut reader = TlvReader::new(body.clone());
    check_name(&take(&mut reader, NAME)?)?;
    Ok(body.slice(..reader.position()))
}

/// Match the unsigned Interest subset supported by the repository.
pub fn exact_interest_name(wire: &[u8]) -> Option<Bytes> {
    let fields = unwrap_tlv(wire, INTEREST).ok()?;
    let mut reader = TlvReader::new(fields.clone());
    let value = take(&mut reader, NAME).ok()?;
    check_name(&value).ok()?;
    let name = fields.slice(..reader.position());
    if reader.peek_type() == Ok(MUST_BE_FRESH) && !take(&mut reader, MUST_BE_FRESH).ok()?.is_empty()
    {
        return None;
    }
    if reader.peek_type() == Ok(NONCE) && take(&mut reader, NONCE).ok()?.len() != 4 {
        return None;
    }
    if reader.peek_type() == Ok(LIFETIME) {
        number(take(&mut reader, LIFETIME).ok()?).ok()?;
    }
    if reader.peek_type() == Ok(34) && take(&mut reader, 34).ok()?.len() != 1 {
        return None;
    }
    (reader.is_empty() && !value.is_empty()).then_some(name)
}

/// Typed SegmentNameComponent. Resource policy is applied by the application.
pub fn segment_name(base: &[u8], index: u32) -> Result<Bytes> {
    let prefix = name_value(base)?;
    let mut out = TlvWriter::new();
    out.write_nested(NAME, |body| {
        body.write_raw(&prefix);
        write_number(body, 50, index.into());
    });
    finish(out)
}

/// Produce one immutable segment. The caller must use the same last index throughout.
pub fn sign_segment(
    base: &[u8],
    key_name: &[u8],
    content: &[u8],
    seed: &[u8],
    index: u32,
    last: u32,
) -> Result<Bytes> {
    if index > last {
        return Err("index past final segment");
    }
    sign_blob(
        &segment_name(base, index)?,
        key_name,
        content,
        seed,
        60000,
        Some(last),
    )
}

/// Check the exact segment and the final index against a trusted manifest.
pub fn verify_segment(
    wire: &[u8],
    base: &[u8],
    key_name: &[u8],
    pin: &[u8],
    index: u32,
    last: u32,
) -> Result<Bytes> {
    if index > last {
        return Err("index past final segment");
    }
    verify_blob(wire, &segment_name(base, index)?, key_name, pin, Some(last))
}
