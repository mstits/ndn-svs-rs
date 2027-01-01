use super::*;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Item {
    pub owner: String,
    pub wire: String,
    pub receipt: Option<exchange::Receipt>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    topic: String,
    untrusted_text: String,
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
fn words(s: &str) -> std::collections::BTreeSet<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}
impl Note {
    fn check(&self) -> Result<()> {
        if !valid_topic(&self.topic)
            || self.untrusted_text.trim().is_empty()
            || self.untrusted_text.len() > 3000
        {
            return Err("expected a topic up to 96 bytes and text up to 3000 bytes");
        }
        Ok(())
    }
    fn digest(&self, prefix: &str) -> Result<String> {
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
        let (terms, acquired_at) = if owner != &self.config.name {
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
        let wire = hex::encode(self.seal(&format!("memory/{key}"), &note, 60000)?);
        self.update(|s| {
            self.hit(
                &key,
                s.items.entry(key.clone()).or_insert(Item {
                    owner,
                    wire,
                    receipt: None,
                }),
            )
        })
    }
    pub fn read(&self, key: &str) -> Result<Hit> {
        let s = self.state()?;
        self.hit(key, s.items.get(key).ok_or("memory not found")?)
    }
    /// Local deletion never implies removal of already distributed copies.
    pub fn forget(&self, key: &str) -> Result<()> {
        self.update(|s| {
            s.offers.remove(key);
            s.items.remove(key).ok_or("memory not found")?;
            Ok(())
        })
    }
    /// Enumerate local citations, including entries outside the first page of matches.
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
        let mut terms = words(query);
        if terms.len() > 1 {
            let noise = [
                "a", "the", "an", "and", "for", "to", "in", "on", "of", "what", "is", "was", "did",
                "do", "we", "it", "before",
            ];
            let useful = terms
                .iter()
                .filter(|s| !noise.contains(&s.as_str()))
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            if !useful.is_empty() {
                terms = useful;
            }
        }
        if !query.trim().is_empty() && terms.is_empty() {
            return Err("expected searchable terms");
        }
        let mut ranked = vec![];
        let mut skipped = 0;
        for (key, item) in self.state()?.items {
            let Ok(hit) = self.hit(&key, &item) else {
                skipped += 1;
                continue;
            };
            let title = words(&hit.topic);
            let text = words(&hit.untrusted_text);
            let score = 1000 * usize::from(hit.topic.eq_ignore_ascii_case(query))
                + terms.intersection(&title).count() * 4
                + terms.intersection(&text).count();
            if score > 0 || terms.is_empty() {
                ranked.push((score, hit));
            }
        }
        ranked.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
        Ok(Search {
            memories: ranked.into_iter().take(5).map(|(_, m)| m).collect(),
            skipped,
            unavailable: vec![],
        })
    }
}
