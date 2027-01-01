use super::*;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Item {
    pub owner: String,
    #[serde(default)]
    pub private: Option<private::Received>,
    pub wire: String,
    pub receipt: Option<exchange::Receipt>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Note {
    pub topic: String,
    pub untrusted_text: String,
}
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Hit {
    pub id: String,
    pub uri: String,
    pub author: String,
    pub topic: String,
    pub untrusted_text: String,
    pub packet_sha256: String,
    pub terms: Option<String>,
    pub acquired_at: Option<u64>,
}
#[derive(Serialize, Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Search {
    pub memories: Vec<Hit>,
    pub skipped: usize,
    pub unavailable: Vec<String>,
}
impl Note {
    pub(crate) fn check(&self) -> Result<()> {
        if !valid_topic(&self.topic)
            || self.untrusted_text.trim().is_empty()
            || self.untrusted_text.len() > 3000
        {
            return Err("expected a topic up to 96 bytes and text up to 3000 bytes");
        }
        Ok(())
    }
    pub(crate) fn digest(&self, prefix: &str) -> Result<String> {
        Ok(hash(&encode(&(prefix, self))?))
    }
}
impl Agent {
    pub(crate) fn hit(&self, key: &str, item: &Item) -> Result<Hit> {
        if !id(key) {
            return Err("invalid memory id");
        }
        let owner = &item.owner;
        let prefix = self.prefix(owner);
        let tail = format!("memory/{key}");
        let wire = hex::decode(&item.wire).map_err(|_| "corrupt memory")?;
        let note: Note = self.verify(owner, &tail, &wire)?;
        note.check()?;
        if note.digest(&prefix)? != key {
            return Err("memory identity mismatch");
        }
        let packet_sha256 = hash(&wire);
        let (terms, acquired_at) = if let Some(proof) = &item.private {
            let issued = self.check_private(owner, key, &wire, proof)?;
            (Some("private-recipient".to_owned()), Some(issued))
        } else if owner != &self.config.name {
            let receipt = item.receipt.as_ref().ok_or("missing acquisition record")?;
            self.validate_receipt(owner, receipt, key, &note.topic, &packet_sha256)?;
            (Some(TERMS.to_owned()), Some(receipt.time))
        } else {
            (None, None)
        };
        Ok(Hit {
            id: key.to_owned(),
            uri: format!("ndn:{prefix}/{tail}"),
            author: owner.clone(),
            topic: note.topic,
            untrusted_text: note.untrusted_text,
            packet_sha256,
            terms,
            acquired_at,
        })
    }
    /// Writes only to the local vault. Identical input returns the same citation.
    pub fn remember(&self, topic: &str, text: &str) -> Result<Hit> {
        let note = Note {
            topic: topic.into(),
            untrusted_text: text.into(),
        };
        note.check()?;
        let owner = self.config.name.clone();
        let key = note.digest(&self.prefix(&owner))?;
        if self.has_index()? {
            let state = self.state()?;
            if state.items.len() >= MAX_ITEMS && !state.items.contains_key(&key) {
                self.archive(&[Entry {
                    topic: topic.into(),
                    text: text.into(),
                }])?;
                return self.read(&key);
            }
        }
        let wire = hex::encode(self.seal(&format!("memory/{key}"), &note, 60000)?);
        self.update(|s| {
            // Check under the same lock as an archive writer to avoid duplicate stores.
            if let Some(found) = self.archived(&key)? {
                return Ok(found);
            }
            self.hit(
                &key,
                s.items.entry(key.clone()).or_insert(Item {
                    owner,
                    wire,
                    receipt: None,
                    private: None,
                }),
            )
        })
    }
    pub fn read(&self, key: &str) -> Result<Hit> {
        let s = self.state()?;
        if let Some(item) = s.items.get(key) {
            self.hit(key, item)
        } else {
            self.archived(key)?.ok_or("memory not found")
        }
    }
    /// Local deletion never implies removal of already distributed copies.
    pub fn forget(&self, key: &str) -> Result<()> {
        if self.has_index()? && !self.state()?.items.contains_key(key) {
            return self.forget_archived(key);
        }
        self.update(|s| {
            s.offers.remove(key);
            s.outbox.retain(|_, o| o.key != key);
            s.items.remove(key).ok_or("memory not found")?;
            Ok(())
        })
    }
    /// Enumerate active citations. Archive hits are addressable by URI and found through search.
    pub fn inventory(&self) -> Result<Vec<Hit>> {
        Ok(self
            .state()?
            .items
            .into_iter()
            .filter_map(|(key, item)| self.hit(&key, &item).ok())
            .collect())
    }

    pub fn recall(&self, query: &str) -> Result<Search> {
        if query.len() > 512 {
            return Err("query too long");
        }
        let results = self.search(query, 5, usize::MAX, false)?;
        Ok(Search {
            memories: results.evidence,
            skipped: results.skipped,
            unavailable: Vec::new(),
        })
    }
}
