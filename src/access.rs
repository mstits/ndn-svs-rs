//! Ordered administrative events, signed as exact-name NDN Data by the pinned
//! run authority. An identity that leaves cannot be reused in this run.
use crate::{
    Result,
    packet::{generic_name, verify_data},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Clone)]
pub struct Access {
    pub revision: u64,
    pub active: BTreeSet<String>,
    left: BTreeSet<String>,
    pub revoked: BTreeSet<(String, u64)>,
}

impl Access {
    pub fn new(roles: &[&str]) -> Self {
        Self {
            revision: 0,
            active: roles.iter().map(|s| s.to_string()).collect(),
            left: BTreeSet::new(),
            revoked: BTreeSet::new(),
        }
    }
    pub fn allows(&self, role: &str, generation: u64) -> bool {
        self.active.contains(role) && !self.revoked.contains(&(role.to_owned(), generation))
    }
    pub fn advance(&self, root: &str, boot: u64, anchor: &[u8], wire: &[u8]) -> Result<Self> {
        let next = self
            .revision
            .checked_add(1)
            .ok_or("control sequence exhausted")?;
        let content = verify_data(
            wire,
            &generic_name(&format!("{root}/control/{next}"))?,
            &generic_name(&format!("{root}/KEY/authority"))?,
            anchor,
        )?;
        let body: Value = serde_json::from_slice(&content).map_err(|_| "malformed change")?;
        let role = body["role"].as_str().ok_or("missing role")?;
        let action = body["action"].as_str().ok_or("missing action")?;
        let id = body["generation"].as_u64().ok_or("missing generation")?;
        if role.len() > 48 || role.contains('/') || ["KEY", "control", "samples"].contains(&role) {
            return Err("reserved role");
        }
        generic_name(&format!("/{role}"))?;
        if body != json!({"boot":boot,"revision":next,"role":role,"action":action,"generation":id})
        {
            return Err("wrong control scope");
        }
        let mut out = self.clone();
        match action {
            "join" if id == 0 && !out.left.contains(role) && !out.active.contains(role) => {
                out.active.insert(role.into());
                if out.active.len() + out.left.len() > 32 {
                    return Err("member limit");
                }
            }
            "leave" if id == 0 && out.active.remove(role) => {
                out.left.insert(role.into());
            }
            "revoke"
                if id > 0 && out.active.contains(role) && out.revoked.insert((role.into(), id)) => {
            }
            _ => return Err("invalid membership or revocation change"),
        }
        out.revision = next;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{public_key, sign_data};
    #[test]
    fn authority_scope_order_tombstones_and_key_granularity() {
        let seed = [42; 32];
        let pin = public_key(&seed).unwrap();
        let change = |n: u64, action: &str, id: u64| {
            sign_data(
                &generic_name(&format!("/app/control/{n}")).unwrap(),
                &generic_name("/app/KEY/authority").unwrap(),
                json!({"boot":1,"revision":n,"role":"sensor","action":action,"generation":id})
                    .to_string()
                    .as_bytes(),
                &seed,
                1000,
            )
            .unwrap()
        };
        let a = Access::new(&["viewer", "sensor"]);
        let wire = change(1, "revoke", 3);
        assert!(a.advance("/app", 2, &pin, &wire).is_err());
        assert!(
            a.advance("/app", 1, &public_key(&[43; 32]).unwrap(), &wire)
                .is_err()
        );
        assert!(a.advance("/app", 1, &pin, &change(2, "leave", 0)).is_err());
        let b = a.advance("/app", 1, &pin, &wire).unwrap();
        assert!(!b.allows("sensor", 3));
        assert!(b.allows("sensor", 4));
        assert!(b.advance("/app", 1, &pin, &wire).is_err());
        let c = b.advance("/app", 1, &pin, &change(2, "leave", 0)).unwrap();
        assert!(!c.allows("sensor", 4));
        assert!(c.advance("/app", 1, &pin, &change(3, "join", 0)).is_err());
    }
}
