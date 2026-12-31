//! Operator-managed catalog shared by the read-only MCP server and disk repository.
#![forbid(unsafe_code)]
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, path::PathBuf};
use svs_v3_lab::packet::generic_name;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub socket: PathBuf,
    pub objects: Vec<Object>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub id: String,
    pub name: String,
    pub key_name: String,
    pub public_key: String,
    pub packet_sha256: Option<String>,
}

impl Policy {
    pub fn check(&self) -> Result<(), &'static str> {
        if !self.socket.is_absolute() || !(1..=64).contains(&self.objects.len()) {
            return Err("expected absolute socket path and one to 64 objects");
        }
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for obj in &self.objects {
            if !(1..=64).contains(&obj.id.len())
                || !obj
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            {
                return Err("invalid object id");
            }
            if !ids.insert(&obj.id) || !names.insert(&obj.name) {
                return Err("ambiguous catalog entry");
            }
            generic_name(&obj.name)?;
            generic_name(&obj.key_name)?;
            obj.pin()?;
            if let Some(hash) = &obj.packet_sha256
                && (hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                return Err("invalid packet hash");
            }
        }
        Ok(())
    }
}

impl Object {
    pub fn uri(&self) -> String {
        format!("ndn:{}", self.name)
    }
    pub fn pin(&self) -> Result<[u8; 32], &'static str> {
        let mut pin = [0; 32];
        hex::decode_to_slice(&self.public_key, &mut pin).map_err(|_| "invalid public key")?;
        Ok(pin)
    }
}

impl Object {
    pub fn check_revision(&self, wire: &[u8]) -> Result<String, &'static str> {
        let digest = hex::encode(Sha256::digest(wire));
        if self
            .packet_sha256
            .as_ref()
            .is_some_and(|s| !s.eq_ignore_ascii_case(&digest))
        {
            return Err("packet does not match the configured revision");
        }
        Ok(digest)
    }
}
