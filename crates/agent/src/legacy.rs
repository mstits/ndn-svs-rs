//! Read-only importer for the previous age/XChaCha archive. New writes always use v2.
use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

fn old_file(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    let meta = path.symlink_metadata().map_err(|_| "legacy file missing")?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > limit {
        return Err("unsafe legacy file");
    }
    Ok(Zeroizing::new(
        fs::read(path).map_err(|_| "legacy read failed")?,
    ))
}
impl Agent {
    /// Copy a stopped v1 profile to a fresh directory, preserving wire identities.
    /// Never overwrite or delete the original. A new recipient pin is required.
    pub fn upgrade(&self, target: &Path, hardware: bool) -> Result<usize> {
        let folder = File::open(&self.dir).map_err(|_| "missing legacy profile")?;
        folder.lock().map_err(|_| "legacy profile busy")?;
        if self.dir.join("vault.key").exists()
            || self.dir.join("state.json").exists()
            || self.config.peers.values().any(|p| p.recipient.is_some())
        {
            return Err("expected a v1 profile with no configured recipients");
        }
        let raw = old_file(&self.dir.join("vault.agekey"), 512)?;
        let key = std::str::from_utf8(&raw)
            .map_err(|_| "bad legacy key")?
            .parse::<age::pq::Identity>()
            .map_err(|_| "bad legacy identity")?;
        let state = self.legacy_state(&key)?;
        if !state.outbox.is_empty() || state.items.values().any(|v| v.private.is_some()) {
            return Err("retire v1 transfers and private imports before upgrading");
        }
        for (id, item) in &state.items {
            self.hit(id, item)?;
        }
        let pending = protection::NewKey::prepare(hardware)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(target)
            .map_err(|_| "expected a new destination directory")?;
        private_file(&target.join(".gitignore"), b"*\n")?;
        private_file(&target.join("signing.seed"), self.seed.as_ref())?;
        private_file(&target.join("agent.json"), &encode(&self.config)?)?;
        if self.device_pin()?.is_some() {
            private_file(
                &target.join("device.json"),
                &old_file(&self.dir.join("device.json"), 8192)?,
            )?;
        }
        private::create(target, pending)?;
        let dest = Self::open(target)?;
        if self.semantic_enabled() {
            dest.enable_semantic(&load::<PathBuf>(&self.dir.join("model.json"))?)?;
        }
        dest.update(|s| {
            *s = state;
            Ok(())
        })?;
        if Zeroizing::new(encode(&dest.state()?)?)
            != Zeroizing::new(encode(&self.legacy_state(&key)?)?)
        {
            return Err("active memory verification failed");
        }
        let mut added = 0;
        if self.has_index()? {
            let conn = index::db(&self.dir.join("archive.sqlite3"), false)?;
            let wrapped: Vec<u8> = conn
                .query_row("SELECT value FROM meta WHERE name='keys'", [], |r| r.get(0))
                .map_err(|_| "missing legacy index keys")?;
            let keys =
                Zeroizing::new(age::decrypt(&key, &wrapped).map_err(|_| "wrong legacy archive")?);
            let suffix = format!(
                "ndn-local-index-v1/potion-base-8M/bf8b0566{}",
                self.config.public_key
            );
            if keys.get(64..) != Some(suffix.as_bytes()) {
                return Err("wrong legacy index format");
            }
            let cipher =
                XChaCha20Poly1305::new_from_slice(&keys[..32]).map_err(|_| "bad index key")?;
            dest.init_index()?;
            let mut stmt = conn
                .prepare("SELECT slot,data FROM docs ORDER BY slot")
                .map_err(|_| "bad legacy table")?;
            let mut rows = stmt.query([]).map_err(|_| "cannot read old index")?;
            let mut batch = Vec::new();
            while let Some(row) = rows.next().map_err(|_| "error reading old index")? {
                let slot: i64 = row.get(0).map_err(|_| "bad legacy slot")?;
                let data: Vec<u8> = row.get(1).map_err(|_| "missing archived note")?;
                let (iv, msg) = data.split_at_checked(24).ok_or("bad legacy data")?;
                let clear = Zeroizing::new(
                    cipher
                        .decrypt(
                            &XNonce::try_from(iv).map_err(|_| "bad nonce")?,
                            Payload {
                                aad: format!("doc/{slot}").as_bytes(),
                                msg,
                            },
                        )
                        .map_err(|_| "legacy note authentication failed")?,
                );
                let (id, wire) = clear.split_at_checked(32).ok_or("bad legacy note")?;
                let hit = self.hit(
                    &hex::encode(id),
                    &memory::Item {
                        owner: self.config.name.clone(),
                        wire: hex::encode(wire),
                        receipt: None,
                        private: None,
                    },
                )?;
                batch.push(Entry {
                    topic: hit.topic,
                    text: hit.untrusted_text,
                });
                if batch.len() == 8192 {
                    added += dest.archive(&batch)?;
                    batch.clear();
                }
            }
            if !batch.is_empty() {
                added += dest.archive(&batch)?;
            }
            let count: i64 = conn
                .query_row("SELECT count(*) FROM docs", [], |r| r.get(0))
                .map_err(|_| "bad index count")?;
            if added as i64 != count || dest.index_stats()?.records != count {
                return Err("archive verification failed");
            }
        }
        Ok(added)
    }
    fn legacy_state(&self, key: &age::pq::Identity) -> Result<State> {
        decode(&Zeroizing::new(
            age::decrypt(
                key,
                &old_file(&self.dir.join("state.age"), MAX_FILE + 65536)?,
            )
            .map_err(|_| "legacy authentication failed")?,
        ))
    }
}
