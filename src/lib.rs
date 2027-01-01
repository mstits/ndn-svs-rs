//! NDN packet and SVS v3 primitives. Authenticate announcements before
//! reconciling vectors. Advertised sequence numbers are not receipts.
pub mod access;
pub mod certificate;
pub mod discovery;
pub mod packet;
pub mod stream;
pub mod sync;
use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter};
use serde_json::json;
use std::collections::BTreeMap;

const VECTOR: u64 = 201;
const ENTRY: u64 = 202;
const NAME: u64 = 7;
const PAIR: u64 = 210;
const BOOT: u64 = 212;
const SEQ: u64 = 214;
/// Local resource limit for this experiment, applied per encoded state vector.
pub const MAX_BYTES: usize = 8800;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Vector {
    // Compare the encoded Name VALUE: its type/length prefix would distort ordering.
    nodes: BTreeMap<Bytes, BTreeMap<u64, u64>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Gap {
    /// Complete Name TLV, preserving binary and typed components.
    pub name: Bytes,
    pub boot: u64,
    pub first: u64,
    pub last: u64,
}

type Result<T> = std::result::Result<T, &'static str>;

fn take(reader: &mut TlvReader, expected: u64) -> Result<Bytes> {
    let (tag, value) = reader.read_tlv().map_err(|_| "invalid or incomplete TLV")?;
    if tag != expected {
        return Err("unexpected TLV type or field order");
    }
    Ok(value)
}

fn number(bytes: Bytes) -> Result<u64> {
    if !matches!(bytes.len(), 1 | 2 | 4 | 8) {
        return Err("invalid integer width");
    }
    let mut value = [0; 8];
    value[8 - bytes.len()..].copy_from_slice(&bytes);
    Ok(u64::from_be_bytes(value))
}

fn write_number(out: &mut TlvWriter, tag: u64, n: u64) {
    let width = match n {
        0..=255 => 1,
        256..=65535 => 2,
        65536..=0xffff_ffff => 4,
        _ => 8,
    };
    out.write_tlv(tag, &n.to_be_bytes()[8 - width..]);
}

fn check_name(value: &Bytes) -> Result<()> {
    let mut name = TlvReader::new(value.clone());
    while !name.is_empty() {
        let (typ, component) = name.read_tlv().map_err(|_| "invalid name component")?;
        if !(1..=65535).contains(&typ) || (matches!(typ, 1 | 2) && component.len() != 32) {
            return Err("invalid name component type or digest length");
        }
    }
    Ok(())
}

impl Vector {
    /// Parse exactly one SVS v3 StateVector. Use Unix seconds for now.
    /// Accept any input order and normalize duplicate producer/boot pairs by max.
    pub fn decode(wire: &[u8], now: u64) -> Result<Self> {
        if wire.len() > MAX_BYTES {
            return Err("input exceeds local bound");
        }
        let mut input = TlvReader::new(Bytes::copy_from_slice(wire));
        let mut entries = TlvReader::new(take(&mut input, VECTOR)?);
        if !input.is_empty() {
            return Err("trailing bytes after vector");
        }
        let mut result = Self::default();
        while !entries.is_empty() {
            let mut node = TlvReader::new(take(&mut entries, ENTRY)?);
            let name = take(&mut node, NAME)?;
            check_name(&name)?;
            let epochs = result.nodes.entry(name).or_default();
            while !node.is_empty() {
                let mut pair = TlvReader::new(take(&mut node, PAIR)?);
                let boot = number(take(&mut pair, BOOT)?)?;
                let seq = number(take(&mut pair, SEQ)?)?;
                if !pair.is_empty() {
                    return Err("extra fields in sequence entry");
                }
                if boot > now.saturating_add(86400) {
                    return Err("bootstrap more than 24 hours ahead");
                }
                if seq == 0 {
                    return Err("sequence must be positive");
                }
                let known = epochs.entry(boot).or_default();
                *known = (*known).max(seq);
            }
        }
        Ok(result)
    }

    /// Canonical order by node, then increasing bootstrap time.
    pub fn encode(&self) -> Result<Bytes> {
        let mut out = TlvWriter::new();
        out.write_nested(VECTOR, |body| {
            for (name, epochs) in &self.nodes {
                body.write_nested(ENTRY, |entry| {
                    entry.write_tlv(NAME, name);
                    for (&boot, &seq) in epochs {
                        entry.write_nested(PAIR, |pair| {
                            write_number(pair, BOOT, boot);
                            write_number(pair, SEQ, seq);
                        });
                    }
                });
            }
        });
        if out.len() > MAX_BYTES {
            return Err("merged vector exceeds local bound");
        }
        Ok(out.finish())
    }

    /// Join advertised progress. Each gap is inclusive and is never expanded.
    /// A new epoch starts another sequence space even if the name is unchanged.
    pub fn reconcile(&self, peer: &Self) -> Result<(Self, Vec<Gap>)> {
        let mut merged = self.clone();
        let mut gaps = Vec::new();
        for (name, epochs) in &peer.nodes {
            let local = merged.nodes.entry(name.clone()).or_default();
            let mut encoded_name = TlvWriter::new();
            encoded_name.write_tlv(NAME, name);
            let full = encoded_name.finish();
            for (&boot, &seq) in epochs {
                let known = local.entry(boot).or_default();
                if *known < seq {
                    gaps.push(Gap {
                        name: full.clone(),
                        boot,
                        first: *known + 1,
                        last: seq,
                    });
                    *known = seq;
                }
            }
        }
        // Reject oversized state atomically. Neither input is mutated on error.
        merged.encode()?;
        Ok((merged, gaps))
    }

    /// Stable language-neutral wire format. Preserve all 64 bits in JS.
    pub fn plan_json(&self, peer: &Self) -> Result<String> {
        let (merged, gaps) = self.reconcile(peer)?;
        let gaps: Vec<_> = gaps
            .into_iter()
            .map(|g| {
                json!({
                    "nameTlv": hex::encode(g.name), "boot":g.boot.to_string(),
                    "first":g.first.to_string(), "last":g.last.to_string()
                })
            })
            .collect();

        Ok(json!({"merged":hex::encode(merged.encode()?), "missing":gaps}).to_string())
    }
}

pub fn reconcile_json(local: &[u8], peer: &[u8], now: u64) -> Result<String> {
    Vector::decode(local, now)?.plan_json(&Vector::decode(peer, now)?)
}

#[cfg(all(feature = "unix-client", unix))]
pub mod unix;
