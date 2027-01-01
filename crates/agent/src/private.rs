//! Encrypted storage and single-recipient delivery. The outer packet is
//! authenticated before decryption. The enclosed memory remains signed.
use super::*;
use age::{
    pq::{Identity, Recipient},
    secrecy::ExposeSecret,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use svs_v3_lab::unix;

#[derive(Serialize, Deserialize)]
pub(crate) struct Outgoing {
    pub key: String,
    to: String,
    pin: String,
    recipient_hash: String,
    expires: u64,
    wire: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Received {
    pub handle: String,
    received_at: u64,
    pub wire: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    recipient: String,
    issuer: String,
    handle: String,
    issued: u64,
    expires: u64,
    id: String,
    packet: String,
}

pub(crate) fn identity(dir: &Path) -> Result<Identity> {
    let path = dir.join("vault.agekey");
    let meta = fs::symlink_metadata(&path).map_err(|_| "vault identity missing")?;
    if !meta.is_file() || meta.len() > 512 || meta.permissions().mode() & 0o077 != 0 {
        return Err("invalid private vault identity");
    }
    let secret = Zeroizing::new(fs::read_to_string(&path).map_err(|_| "cannot read vault key")?);
    secret.parse().map_err(|_| "bad vault identity")
}
fn create_key(dir: &Path) -> Result<Identity> {
    let key = Identity::generate();
    private_file(
        &dir.join("vault.agekey"),
        key.to_string().expose_secret().as_bytes(),
    )?;
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| "cannot sync vault identity")?;
    Ok(key)
}
pub(crate) fn create(dir: &Path) -> Result<()> {
    let key = create_key(dir)?;
    let bytes = age::encrypt(&key.to_public(), &encode(&State::default())?)
        .map_err(|_| "cannot protect new profile")?;
    private_file(&dir.join("state.age"), &bytes)
}
impl Agent {
    pub fn recipient(&self) -> Result<String> {
        Ok(identity(&self.dir)?.to_public().to_string())
    }

    /// Explicit migration of a legacy plaintext state. An interrupted migration
    /// can be retried. Never generate a replacement key for existing ciphertext.
    pub fn protect(&self) -> Result<()> {
        let folder = File::open(&self.dir).map_err(|_| "missing directory")?;
        folder.lock().map_err(|_| "profile busy")?;
        let old = self.dir.join("state.json");
        if !self
            .dir
            .join("state.age")
            .try_exists()
            .map_err(|_| "cannot check vault")?
        {
            let state: State = load(&old)?;
            if !self
                .dir
                .join("vault.agekey")
                .try_exists()
                .map_err(|_| "cannot check vault key")?
            {
                create_key(&self.dir)?;
            }
            self.write_state(&folder, &state)?;
        }
        let confirmed = self.state()?;
        if old.try_exists().map_err(|_| "cannot check legacy state")? {
            let legacy: State = load(&old)?;
            if Zeroizing::new(encode(&confirmed)?) != Zeroizing::new(encode(&legacy)?) {
                return Err("legacy and encrypted states differ, retained both");
            }
            fs::remove_file(old)
                .and_then(|_| folder.sync_all())
                .map_err(|_| "could not retire old state")?;
        }
        Ok(())
    }
    pub(crate) fn state(&self) -> Result<State> {
        let path = self.dir.join("state.age");
        if !path.try_exists().map_err(|_| "cannot inspect vault")? {
            if self.dir.join("vault.agekey").exists() {
                return Err("encrypted state missing, check migration");
            }
            return load(&self.dir.join("state.json"));
        }
        let mut ciphertext = Vec::new();
        File::open(path)
            .map_err(|_| "cannot open vault")?
            .take(MAX_FILE + 65537)
            .read_to_end(&mut ciphertext)
            .map_err(|_| "cannot read vault")?;
        if ciphertext.len() as u64 > MAX_FILE + 65536 {
            return Err("oversize vault");
        }
        let raw = Zeroizing::new(
            age::decrypt(&identity(&self.dir)?, &ciphertext)
                .map_err(|_| "vault authentication failed")?,
        );
        decode(&raw)
    }
    pub(crate) fn write_state(&self, folder: &File, s: &State) -> Result<()> {
        let clear = Zeroizing::new(encode(s)?);
        if clear.len() as u64 > MAX_FILE {
            return Err("profile size limit");
        }
        let key =
            identity(&self.dir).map_err(|_| "protected profile required, run ndn-agent protect")?;
        let cipher =
            age::encrypt(&key.to_public(), &clear).map_err(|_| "vault encryption failed")?;
        let tmp = self.dir.join("state.next");
        if tmp
            .try_exists()
            .map_err(|_| "cannot inspect previous write")?
        {
            fs::remove_file(&tmp).map_err(|_| "cannot clear temporary state")?;
        }
        private_file(&tmp, &cipher)?;
        fs::rename(tmp, self.dir.join("state.age"))
            .and_then(|_| folder.sync_all())
            .map_err(|_| "cannot commit encrypted state")
    }
    /// Operator operation. Only originally private, locally authored memories.
    pub fn share(&self, id: &str, to: &str, ttl: u64) -> Result<String> {
        let peer = self.config.peers.get(to).ok_or("untrusted recipient")?;
        let public = peer.recipient.as_deref().ok_or("sharing disabled")?;
        let recipient: Recipient = public.parse().map_err(|_| "invalid recipient")?;
        if !(1..=86400).contains(&ttl) {
            return Err("invalid lifetime");
        }
        let handle = hex::encode(random()?.as_ref());
        self.update(|s| {
            let item = s.items.get(id).ok_or("missing local memory")?;
            let hit = self.hit(id, item)?;
            if hit.author != self.config.name || s.offers.contains_key(id) {
                return Err("expected local unlisted memory");
            }
            let issued = now();
            let expires = issued + ttl;
            let envelope = Envelope {
                recipient: to.to_owned(),
                issuer: self.config.name.clone(),
                handle: handle.clone(),
                issued,
                expires,
                id: id.into(),
                packet: STANDARD.encode(hex::decode(&item.wire).map_err(|_| "corrupt memory")?),
            };
            let clear = Zeroizing::new(encode(&envelope)?);
            let cipher =
                age::encrypt(&recipient, &clear).map_err(|_| "recipient encryption failed")?;
            let prefix = self.prefix(&self.config.name);
            let wire = packet::sign_data(
                &generic_name(&format!("{prefix}/sealed/{handle}"))?,
                &generic_name(&format!("{prefix}/KEY/agent"))?,
                &cipher,
                self.seed.as_ref(),
                1000,
            )?;
            s.outbox.retain(|_, o| o.expires > issued);
            if s.outbox.len() >= 64 {
                return Err("encrypted outbox full");
            }
            s.outbox.insert(
                handle.clone(),
                Outgoing {
                    key: id.to_owned(),
                    to: to.to_owned(),
                    pin: peer.public_key.clone(),
                    recipient_hash: hash(public.as_bytes()),
                    expires,
                    wire: hex::encode(wire),
                },
            );
            Ok(handle)
        })
    }
    pub fn unshare(&self, handle: &str) -> Result<()> {
        self.update(|s| {
            s.outbox.remove(handle).ok_or("unknown transfer")?;
            Ok(())
        })
    }
    pub(crate) fn outgoing(&self, s: &State, handle: &str, t: u64) -> Result<Vec<u8>> {
        let o = s.outbox.get(handle).ok_or("no transfer")?;
        let p = self.config.peers.get(&o.to).ok_or("removed recipient")?;
        if p.public_key != o.pin
            || o.expires <= t
            || hash(
                p.recipient
                    .as_deref()
                    .ok_or("recipient disabled")?
                    .as_bytes(),
            ) != o.recipient_hash
        {
            return Err("expired or disabled transfer");
        }
        hex::decode(&o.wire).map_err(|_| "corrupt transfer")
    }
    pub(super) fn incoming(
        &self,
        from: &str,
        handle: &str,
        wire: &[u8],
        t: u64,
    ) -> Result<Envelope> {
        if !id(handle) || !self.config.peers.get(from).is_some_and(|p| p.receive) {
            return Err("encrypted import denied");
        }
        let prefix = self.prefix(from);
        let cipher = packet::verify_data(
            wire,
            &generic_name(&format!("{prefix}/sealed/{handle}"))?,
            &generic_name(&format!("{prefix}/KEY/agent"))?,
            &self.pin(from)?,
        )?;
        let raw = Zeroizing::new(
            age::decrypt(&identity(&self.dir)?, &cipher).map_err(|_| "not for this recipient")?,
        );
        let e: Envelope = decode(&raw)?;
        if e.recipient != self.config.name
            || e.issuer != from
            || e.handle != handle
            || e.issued > t.saturating_add(5)
            || t >= e.expires
            || e.expires <= e.issued
            || e.expires - e.issued > 86400
            || !id(&e.id)
        {
            return Err("private memory scope or lifetime invalid");
        }
        Ok(e)
    }
    pub(crate) fn check_private(
        &self,
        from: &str,
        key: &str,
        raw: &[u8],
        proof: &Received,
    ) -> Result<u64> {
        let e = self.incoming(
            from,
            &proof.handle,
            &hex::decode(&proof.wire).map_err(|_| "bad transfer")?,
            now(),
        )?;
        if e.id != key || e.packet != STANDARD.encode(raw) {
            return Err("private packet mismatch");
        }
        Ok(proof.received_at)
    }
    pub(super) fn import(&self, from: &str, handle: &str, wire: &[u8]) -> Result<Hit> {
        let e = self.incoming(from, handle, wire, now())?;
        let data = STANDARD
            .decode(e.packet)
            .map_err(|_| "invalid inner packet")?;
        let item = memory::Item {
            owner: from.into(),
            wire: hex::encode(data),
            receipt: None,
            private: Some(Received {
                handle: handle.into(),
                received_at: now(),
                wire: hex::encode(wire),
            }),
        };
        self.update(|s| {
            if let Some(old) = s.items.get(&e.id) {
                let proof = old.private.as_ref().ok_or("memory already public")?;
                if proof.handle == handle {
                    if proof.wire != hex::encode(wire) {
                        return Err("conflicting transfer");
                    }
                    return self.hit(&e.id, old);
                }
            }
            let hit = self.hit(&e.id, &item)?;
            s.items.insert(e.id, item);
            Ok(hit)
        })
    }
    pub async fn receive(&self, from: &str, handle: &str) -> Result<Hit> {
        if !id(handle) || !self.config.peers.get(from).is_some_and(|p| p.receive) {
            return Err("encrypted import denied");
        }
        let name = generic_name(&format!("{}/sealed/{handle}", self.prefix(from)))?;
        let socket = self.config.socket.as_deref().ok_or("offline")?;
        let wire = unix::fetch_wire(socket, &name).await?;
        Self::open(&self.dir)?.import(from, handle, &wire)
    }
}
