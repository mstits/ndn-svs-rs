//! SVS v3 group wire profile and delivery cursors. A signed advertisement
//! schedules work. Only verified, contiguous publications count as delivered.
use crate::{
    NAME, Result, Vector, number,
    packet::{finish, name_value, unwrap_tlv},
    take, write_number,
};
use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub fn sync_name(group: &[u8]) -> Result<Bytes> {
    let mut name = TlvWriter::new();
    let prefix = name_value(group)?;
    name.write_nested(NAME, |n| {
        n.write_raw(&prefix);
        write_number(n, 54, 3);
    });
    finish(name)
}

/// The caller supplies signed Data named exactly group/v=3.
pub fn announcement(prefix: &[u8], data: &[u8]) -> Result<Bytes> {
    announcement_with_lifetime(prefix, data, 1000)
}

/// Parameterized Interest with a caller-selected lifetime for slower operations.
pub fn announcement_with_lifetime(prefix: &[u8], data: &[u8], millis: u32) -> Result<Bytes> {
    if millis == 0 {
        return Err("zero Interest lifetime");
    }
    let prefix = name_value(prefix)?;
    let mut nonce = [0; 4];
    getrandom::fill(&mut nonce).map_err(|_| "no nonce entropy")?;
    let mut tail = TlvWriter::new();
    tail.write_tlv(36, data);
    let tail = finish(tail)?;
    let mut out = TlvWriter::new();
    out.write_nested(5, |body| {
        body.write_nested(NAME, |n| {
            n.write_raw(&prefix);
            n.write_tlv(2, &Sha256::digest(&tail));
        });
        body.write_tlv(18, &[]);
        body.write_tlv(10, &nonce);
        write_number(body, 12, millis.into());
        body.write_raw(&tail);
    });
    finish(out)
}

/// Validate the outer Interest separately from authentication of inner Data.
pub fn parameters(wire: &[u8], prefix: &[u8]) -> Result<Bytes> {
    let bytes = unwrap_tlv(wire, 5)?;
    let mut fields = TlvReader::new(bytes.clone());
    let name = take(&mut fields, NAME)?;
    let base = name_value(prefix)?;
    if !name.starts_with(&base) {
        return Err("different group");
    }
    let digest = unwrap_tlv(&name[base.len()..], 2)?;
    if fields.peek_type() == Ok(18) && !take(&mut fields, 18)?.is_empty() {
        return Err("invalid MustBeFresh");
    }
    if take(&mut fields, 10)?.len() != 4 || number(take(&mut fields, 12)?)? == 0 {
        return Err("invalid Sync Interest");
    }
    if fields.peek_type() == Ok(34) && take(&mut fields, 34)?.len() != 1 {
        return Err("bad HopLimit");
    }
    let hash = Sha256::digest(&bytes[fields.position()..]);
    let data = take(&mut fields, 36)?;
    if !fields.is_empty() || hash[..] != digest[..] {
        return Err("bad parameter digest");
    }
    Ok(data)
}

/// Unauthenticated lookup hints. Never trust content or a key from this step.
pub fn hints(wire: &[u8]) -> Result<(Bytes, Bytes)> {
    let bytes = unwrap_tlv(wire, 6)?;
    let mut fields = TlvReader::new(bytes.clone());
    take(&mut fields, NAME)?;
    let name = bytes.slice(..fields.position());
    take(&mut fields, 20)?;
    take(&mut fields, 21)?;
    let mut info = TlvReader::new(take(&mut fields, 22)?);
    take(&mut info, 27)?;
    let locator = take(&mut info, 28)?;
    Ok((name, locator))
}

#[derive(Default, Clone)]
struct Progress {
    advertised: u64,
    delivered: u64,
    digest: Sha256,
}

pub struct Group {
    boot: u64,
    members: BTreeMap<Bytes, Progress>,
}
impl Group {
    pub fn new(boot: u64, members: &[Bytes]) -> Result<Self> {
        if members.len() < 2 || members.len() > 32 {
            return Err("invalid group size");
        }
        let mut state = BTreeMap::new();
        for member in members {
            if state
                .insert(name_value(member)?, Progress::default())
                .is_some()
            {
                return Err("duplicate publisher");
            }
        }
        Ok(Self {
            boot,
            members: state,
        })
    }

    /// Retain verified per-publisher cursors when an authorized member joins
    /// or leaves. Removed identities no longer appear in outgoing vectors.
    pub fn reconfigure(&mut self, names: &[Bytes]) -> Result<()> {
        if names.len() > 32 {
            return Err("too many publishers");
        }
        let keep = names
            .iter()
            .map(|n| name_value(n))
            .collect::<Result<Vec<_>>>()?;
        self.members.retain(|name, _| keep.contains(name));
        for name in keep {
            self.members.entry(name).or_default();
        }
        Ok(())
    }

    pub fn vector(&self) -> Result<Bytes> {
        let mut v = Vector::default();
        for (member, p) in &self.members {
            if p.advertised > 0 {
                v.nodes
                    .entry(member.clone())
                    .or_default()
                    .insert(self.boot, p.advertised);
            }
        }
        v.encode()
    }

    /// Admit progress only for the authenticated signer. Trim third-party
    /// echoes to the highest independently authenticated sequence.
    pub fn observe(
        &mut self,
        sender: &[u8],
        state: &[u8],
        now: u64,
        generation: u64,
        span: u64,
    ) -> Result<Bytes> {
        let sender = name_value(sender)?;
        let mut v = Vector::decode(state, now)?;
        let mut next = None;
        for (member, epochs) in &mut v.nodes {
            let p = self.members.get(member).ok_or("unknown publisher")?;
            if epochs.len() != 1 {
                return Err("unexpected number of epochs");
            }
            let seq = epochs.get_mut(&self.boot).ok_or("wrong group epoch")?;
            if *member == sender {
                if slot(*seq, span)? != generation || *seq < p.advertised {
                    return Err("rollback or out-of-window signer");
                }
                next = Some(*seq);
            } else {
                *seq = (*seq).min(p.advertised);
            }
        }
        let next = next.ok_or("missing sender")?;
        v.nodes.retain(|_, epochs| epochs[&self.boot] > 0);
        let admitted = v.encode()?;
        self.members
            .get_mut(&sender)
            .ok_or("unknown publisher")?
            .advertised = next;
        Ok(admitted)
    }

    pub fn pending(&self, member: &[u8]) -> Result<Option<u64>> {
        let p = self.get(member)?;
        Ok((p.delivered < p.advertised).then(|| p.delivered + 1))
    }
    fn get(&self, member: &[u8]) -> Result<&Progress> {
        self.members
            .get(&name_value(member)?)
            .ok_or("unknown publisher")
    }
    pub fn status(&self, member: &[u8]) -> Result<(u64, u64, String)> {
        let p = self.get(member)?;
        Ok((
            p.advertised,
            p.delivered,
            hex::encode(p.digest.clone().finalize()),
        ))
    }
    /// Call only after signature and exact-name checks and a successful write.
    pub fn commit(&mut self, member: &[u8], sequence: u64, wire: &[u8], local: bool) -> Result<()> {
        let p = self
            .members
            .get_mut(&name_value(member)?)
            .ok_or("unknown publisher")?;
        if p.delivered.checked_add(1) != Some(sequence) || (!local && sequence > p.advertised) {
            return Err("non-contiguous delivery");
        }
        p.digest.update(Sha256::digest(wire));
        p.delivered = sequence;
        p.advertised = p.advertised.max(sequence);
        Ok(())
    }
}

/// The pinned run policy binds one signing generation to a disjoint interval.
pub fn slot(seq: u64, span: u64) -> Result<u64> {
    if seq == 0 || span == 0 {
        return Err("invalid sequence or key span");
    }
    Ok((seq - 1) / span + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet;
    fn members() -> Vec<Bytes> {
        ["/a", "/b", "/c"]
            .iter()
            .map(|s| packet::generic_name(s).unwrap())
            .collect()
    }
    #[test]
    fn independent_contiguous_recovery_and_replay() {
        let m = members();
        let mut a = Group::new(100, &m).unwrap();
        let mut b = Group::new(100, &m).unwrap();
        for seq in 1..=8 {
            a.commit(&m[0], seq, &[seq as u8], true).unwrap();
        }
        let state = a.vector().unwrap();
        assert!(b.observe(&m[0], &state, 100, 1, 4).is_err());
        b.observe(&m[0], &state, 100, 2, 4).unwrap();
        assert_eq!(b.pending(&m[0]).unwrap(), Some(1));
        assert!(b.commit(&m[0], 2, b"gap", false).is_err());
        for seq in 1..=8 {
            b.observe(&m[0], &state, 100, 2, 4).unwrap();
            b.commit(&m[0], seq, &[seq as u8], false).unwrap();
            assert!(b.commit(&m[0], seq, b"repeat", false).is_err());
        }
        assert!(b.pending(&m[0]).unwrap().is_none());
        assert_eq!(a.status(&m[0]).unwrap(), b.status(&m[0]).unwrap());
        b.commit(&m[1], 1, b"b", true).unwrap();
        let mut c = Group::new(100, &m).unwrap();
        c.observe(&m[1], &b.vector().unwrap(), 100, 1, 4).unwrap();
        assert_eq!(c.pending(&m[0]).unwrap(), None);
        assert_eq!(c.pending(&m[1]).unwrap(), Some(1));
        assert!(c.observe(&m[2], &state, 100, 2, 4).is_err());
    }
    #[test]
    fn sync_interest_binds_group_and_every_parameter_byte() {
        let g = sync_name(&packet::generic_name("/group").unwrap()).unwrap();
        let payload = packet::sign_data(&g, &g, &[201, 0], &[1; 32], 1000).unwrap();
        let i = announcement(&g, &payload).unwrap();
        assert_eq!(parameters(&i, &g).unwrap(), payload);
        assert!(parameters(&i, &packet::generic_name("/other").unwrap()).is_err());
        let mut changed = i.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert!(parameters(&changed, &g).is_err());
    }
}
