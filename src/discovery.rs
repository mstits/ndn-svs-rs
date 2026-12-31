//! Small application trust schema for the lab. A trusted run authority grants
//! a role to an ephemeral public key. Agents serve the grants over NDN.
use crate::{
    Result,
    packet::{generic_name, sign_data, verify_data},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TTL: u64 = 120;

fn capabilities(role: &str) -> Result<&'static [&'static str]> {
    match role {
        "reviewer" => Ok(&["samples", "decision", "sync"]),
        "analyst" => Ok(&["report", "receipt", "sync"]),
        _ => Err("unknown role"),
    }
}

fn grant(root: &str, role: &str, pin: &[u8], issued: u64) -> Result<Value> {
    let allowed = capabilities(role)?;
    if pin.len() != 32 {
        return Err("invalid agent key");
    }
    let prefix = format!("{root}/{role}/{}", hex::encode(Sha256::digest(pin)));
    generic_name(&prefix)?;
    Ok(json!({
        "schema": 1, "root": root, "role": role, "prefix": prefix, "pin": hex::encode(pin),
        "issued": issued, "expires": issued.checked_add(TTL).ok_or("expiry overflow")?,
        "capabilities": allowed
    }))
}

pub fn issue(
    root: &str,
    role: &str,
    pin: &[u8],
    authority_seed: &[u8],
    now: u64,
) -> Result<Vec<u8>> {
    let claim = grant(root, role, pin, now)?;
    Ok(sign_data(
        &generic_name(&format!("{root}/{role}/discover"))?,
        &generic_name(&format!("{root}/KEY/authority"))?,
        claim.to_string().as_bytes(),
        authority_seed,
        30000,
    )?
    .to_vec())
}

/// Verify the *whole* grant against a local schema before accepting its routing
/// prefix. A matching self-asserted role, without the authority pin, is useless.
pub fn authorize(
    wire: &[u8],
    root: &str,
    role: &str,
    action: &str,
    authority: &[u8],
    now: u64,
) -> Result<String> {
    if !capabilities(role)?.contains(&action) {
        return Err("unauthorized capability");
    }
    let payload = verify_data(
        wire,
        &generic_name(&format!("{root}/{role}/discover"))?,
        &generic_name(&format!("{root}/KEY/authority"))?,
        authority,
    )?;
    let claim: Value = serde_json::from_slice(&payload).map_err(|_| "malformed grant")?;
    let pin =
        hex::decode(claim["pin"].as_str().ok_or("missing pin")?).map_err(|_| "invalid pin")?;
    let issued = claim["issued"].as_u64().ok_or("missing timestamp")?;
    let expected = grant(root, role, &pin, issued)?;
    if expected != claim || now.saturating_add(5) < issued || now >= issued + TTL {
        return Err("invalid or expired grant");
    }
    Ok(expected.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::public_key;

    #[test]
    fn grants_are_scoped_to_one_role_run_and_time_window() {
        let seed = [7; 32];
        let authority = public_key(&seed).unwrap();
        let key = public_key(&[11; 32]).unwrap();
        let wire = issue("/run", "analyst", &key, &seed, 100).unwrap();
        let check = |r, role, cap, pin: &[u8], now| authorize(&wire, r, role, cap, pin, now);
        assert!(
            check("/run", "analyst", "report", &authority, 105)
                .unwrap()
                .contains(&hex::encode(key))
        );
        assert!(check("/run", "analyst", "decision", &authority, 105).is_err());
        assert!(check("/run", "reviewer", "decision", &authority, 105).is_err());
        assert!(check("/other", "analyst", "report", &authority, 105).is_err());
        assert!(check("/run", "analyst", "report", &key, 105).is_err());
        assert!(check("/run", "analyst", "report", &authority, 220).is_err());
        assert!(check("/run", "analyst", "report", &authority, 90).is_err());
    }
}
