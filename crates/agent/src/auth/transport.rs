//! A certificate, a signed call and a detached reply proof each fit one
//! unsegmented NDN packet. The opaque reply is unusable without its proof.
use super::*;
use std::time::Duration;
use svs_v3_lab::{stream, unix};

#[derive(Default)]
pub(crate) struct Proofs(BTreeMap<String, (u64, Vec<u8>)>);
const WAIT: u32 = 8000;
const WINDOW: u64 = 30;
fn challenge() -> Result<String> {
    Ok(hex::encode(random()?.as_ref()))
}
fn proof_id(call: &[u8]) -> String {
    hex::encode(Sha384::digest(call))
}
fn response_message(call: &[u8], g: u64, reply: &[u8]) -> Vec<u8> {
    [
        b"ndn-agent/ml-dsa-87/reply/v1".as_slice(),
        &Sha384::digest(call),
        &g.to_be_bytes(),
        reply,
    ]
    .concat()
}
fn request_message(prefix: &str, body: &[u8]) -> Result<Vec<u8>> {
    Ok([
        encode(&("ndn-agent/ml-dsa-87/call/v1", prefix))?.as_slice(),
        body,
    ]
    .concat())
}
impl Agent {
    fn key_name(&self, owner: &str) -> Result<Vec<u8>> {
        Ok(generic_name(&format!("{}/KEY/agent", self.prefix(owner)))?.to_vec())
    }
    fn outer(&self, interest: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        Ok(packet::sign_data(
            &packet::interest_name(interest)?,
            &self.key_name(&self.config.name)?,
            payload,
            self.seed.as_ref(),
            1,
        )?
        .to_vec())
    }
    async fn pq_step(&self, owner: &str, tail: &str, data: &[u8]) -> Result<Vec<u8>> {
        let prefix = generic_name(&format!("{}/{tail}", self.prefix(owner)))?;
        let request = stream::announcement_with_lifetime(&prefix, data, WAIT)?;
        let bytes = unix::exchange_wire_with_timeout(
            self.config.socket.as_deref().ok_or("offline")?,
            &request,
            Duration::from_millis(u64::from(WAIT) + 250),
        )
        .await?;
        Ok(packet::verify_data(
            &bytes,
            &packet::interest_name(&request)?,
            &self.key_name(owner)?,
            &self.pin(owner)?,
        )?
        .to_vec())
    }
    pub(crate) async fn fetch_peer(&self, owner: &str, name: &[u8]) -> Result<Vec<u8>> {
        self.call_peer(owner, &packet::interest(name, 1500)?).await
    }
    pub(crate) async fn call_peer(&self, owner: &str, wire: &[u8]) -> Result<Vec<u8>> {
        let socket = self.config.socket.as_deref().ok_or("offline")?;
        if self
            .config
            .peers
            .get(owner)
            .ok_or("unknown peer")?
            .ml_dsa_root
            .is_none()
        {
            return Ok(
                unix::exchange_wire_with_timeout(socket, wire, Duration::from_millis(4250))
                    .await?
                    .to_vec(),
            );
        }
        let online = self.online(None, false, now())?;
        let name = generic_name(&format!(
            "{}/auth/{}",
            self.prefix(&self.config.name),
            challenge()?
        ))?;
        let hello = packet::sign_data(
            &name,
            &self.key_name(&self.config.name)?,
            &online.certificate,
            self.seed.as_ref(),
            1,
        )?;
        let cert = self.pq_step(owner, "pq-cert", &hello).await?;
        self.accept_cert(owner, &cert, now())?;
        let from = self.config.name.as_bytes();
        let body = [
            &[from.len() as u8][..],
            from,
            &online.status.generation.to_be_bytes(),
            &now().to_be_bytes(),
            random()?.as_ref(),
            wire,
        ]
        .concat();
        let signature = sign(
            &online.secret,
            &request_message(&self.prefix(owner), &body)?,
        )?;
        let call = [signature, body].concat();
        let reply = self.pq_step(owner, "pq-call", &call).await?;
        let proof_name = generic_name(&format!(
            "{}/pq-proof/{}",
            self.prefix(owner),
            proof_id(&call)
        ))?;
        let proof = unix::fetch_verified(
            socket,
            &proof_name,
            &self.key_name(owner)?,
            &self.pin(owner)?,
        )
        .await?
        .content;
        let (generation, sig) = proof.split_at_checked(8).ok_or(INVALID)?;
        let g = number(generation)?;
        let current = Self::open(&self.dir)?;
        if self.root_pin(owner)? != current.root_pin(owner)?
            || self.pin(owner)? != current.pin(owner)?
            || self.prefix(&self.config.name) != current.prefix(&current.config.name)
        {
            return Err("authentication policy changed");
        }
        verify(
            &current.active_key(owner, g, now())?,
            &response_message(&call, g, &reply),
            sig,
        )?;
        Ok(reply)
    }
    fn register(&self, wire: &[u8], raw: &[u8]) -> Result<Vec<u8>> {
        let (name, _) = stream::hints(raw)?;
        let uri = packet::generic_uri(&name)?;
        let (from, nonce) = uri
            .strip_prefix(&format!("{}/", self.config.root))
            .and_then(|s| s.split_once("/auth/"))
            .ok_or(INVALID)?;
        if !id(nonce) {
            return Err(INVALID);
        }
        self.root_pin(from)?;
        let cert = packet::verify_data(raw, &name, &self.key_name(from)?, &self.pin(from)?)?;
        self.accept_cert(from, &cert, now())?;
        self.outer(wire, &self.online(None, false, now())?.certificate)
    }
    fn verified_call<'a>(&self, call: &'a [u8], t: u64) -> Result<(&'a str, &'a [u8])> {
        let (sig, body) = call.split_at_checked(SIG_BYTES).ok_or(INVALID)?;
        let (&n, rest) = body.split_first().ok_or(INVALID)?;
        let (alias, rest) = rest.split_at_checked(n as usize).ok_or(INVALID)?;
        let from = std::str::from_utf8(alias).map_err(|_| INVALID)?;
        let (header, inner) = rest.split_at_checked(48).ok_or(INVALID)?;
        if number(&header[8..16])?.abs_diff(t) > WINDOW {
            return Err("stale authenticated call");
        }
        let key = self.active_key(from, number(&header[..8])?, t)?;
        verify(
            &key,
            &request_message(&self.prefix(&self.config.name), body)?,
            sig,
        )?;
        Ok((from, inner))
    }
    pub(crate) fn respond(&self, wire: &[u8], proofs: &mut Proofs) -> Result<Vec<u8>> {
        let prefix = self.prefix(&self.config.name);
        let t = now();
        proofs.0.retain(|_, (end, _)| *end > t);
        if let Some(name) = packet::exact_interest_name(wire) {
            let uri = packet::generic_uri(&name)?;
            if let Some(key) = uri.strip_prefix(&format!("{prefix}/pq-proof/")) {
                let (_, proof) = proofs.0.get(key).ok_or("proof expired")?;
                return self.outer(wire, proof);
            }
        } else if let Ok(raw) =
            stream::parameters(wire, &generic_name(&format!("{prefix}/pq-cert"))?)
        {
            return self.register(wire, &raw);
        } else if let Ok(call) =
            stream::parameters(wire, &generic_name(&format!("{prefix}/pq-call"))?)
        {
            let (from, inner) = self.verified_call(&call, t)?;
            let online = self.online(None, false, now())?;
            let reply = self.application(inner, Some(from))?;
            let g = online.status.generation;
            let sig = sign(&online.secret, &response_message(&call, g, &reply))?;
            let result = self.outer(wire, &reply)?;
            if proofs.0.len() >= 128
                && let Some(old) = proofs
                    .0
                    .iter()
                    .min_by_key(|(_, v)| v.0)
                    .map(|(k, _)| k.clone())
            {
                proofs.0.remove(&old);
            }
            proofs.0.insert(
                proof_id(&call),
                (now() + WINDOW, [g.to_be_bytes().as_slice(), &sig].concat()),
            );
            return Ok(result);
        }
        self.application(wire, None)
    }
}
