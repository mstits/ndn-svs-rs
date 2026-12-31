use napi::bindgen_prelude::{BigInt, Buffer, Error, Result};
use napi_derive::napi;
use svs_v3_lab::packet;

fn integer(n: BigInt) -> Result<u64> {
    match n.get_u64() {
        (false, value, true) => Ok(value),
        _ => Err(Error::from_reason("expected unsigned 64-bit integer")),
    }
}

fn millis(n: f64) -> Result<u32> {
    if n >= 0.0 && n <= u32::MAX as f64 && n.fract() == 0.0 {
        Ok(n as u32)
    } else {
        Err(Error::from_reason("expected unsigned 32-bit milliseconds"))
    }
}

#[napi]
pub fn public_key(seed: Buffer) -> Result<Buffer> {
    Ok(packet::public_key(&seed)
        .map_err(Error::from_reason)?
        .to_vec()
        .into())
}

#[napi]
pub fn sign_data(
    name: Buffer,
    key_name: Buffer,
    content: Buffer,
    seed: Buffer,
    freshness_ms: f64,
) -> Result<Buffer> {
    Ok(
        packet::sign_data(&name, &key_name, &content, &seed, millis(freshness_ms)?)
            .map_err(Error::from_reason)?
            .to_vec()
            .into(),
    )
}

#[napi]
pub fn verify_data(wire: Buffer, name: Buffer, key_name: Buffer, pin: Buffer) -> Result<Buffer> {
    Ok(packet::verify_data(&wire, &name, &key_name, &pin)
        .map_err(Error::from_reason)?
        .to_vec()
        .into())
}

#[napi]
pub fn interest(name: Buffer, lifetime_ms: f64) -> Result<Buffer> {
    Ok(packet::interest(&name, millis(lifetime_ms)?)
        .map_err(Error::from_reason)?
        .to_vec()
        .into())
}

#[napi]
pub fn publication_name(
    node: Buffer,
    group: Buffer,
    boot: BigInt,
    sequence: BigInt,
) -> Result<Buffer> {
    Ok(
        packet::publication_name(&node, &group, integer(boot)?, integer(sequence)?)
            .map_err(Error::from_reason)?
            .to_vec()
            .into(),
    )
}

#[napi]
pub fn reconcile_json(local: Buffer, peer: Buffer, now: BigInt) -> Result<String> {
    svs_v3_lab::reconcile_json(&local, &peer, integer(now)?).map_err(Error::from_reason)
}
