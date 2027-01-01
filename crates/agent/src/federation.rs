//! Explicit pull search. Each owner maintains a separate consented corpus.
//! The requester checks each signed note and computes its own scores.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use svs_v3_lab::stream;

#[derive(Serialize, Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Federated {
    pub context: Context,
    pub responded: Vec<String>,
    pub unavailable: Vec<String>,
    pub truncated: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    from: String,
    to: String,
    challenge: String,
    issued: u64,
    query: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    challenge: String,
    issued: u64,
    packets: Vec<(String, String)>,
    truncated: bool,
}

fn encrypt(peer: &Peer, purpose: &[u8], message: &impl Serialize) -> Result<Vec<u8>> {
    let recipient = peer
        .recipient
        .as_deref()
        .ok_or("missing recipient")?
        .parse::<protection::Recipient>()
        .map_err(|_| "invalid recipient")?;
    recipient
        .encrypt(purpose, &Zeroizing::new(encode(message)?))
        .map_err(|_| "cannot encrypt search")
}

fn check_query(query: &str) -> Result<()> {
    if query.trim().is_empty() || query.len() > 1024 || query.chars().any(char::is_control) {
        return Err("expected a short single-line query up to 1024 bytes");
    }
    Ok(())
}

impl Agent {
    fn shared_index(&self) -> Result<Self> {
        let mut a = Self::open(&self.dir)?;
        a.shared = true;
        Ok(a)
    }
    /// Only the operator can insert records into this distinct index.
    pub fn contribute(&self, entries: &[Entry]) -> Result<usize> {
        let a = self.shared_index()?;
        if !a.has_index()? {
            a.init_index()?;
        }
        a.archive(entries)
    }
    pub fn contribution_stats(&self) -> Result<IndexStats> {
        self.shared_index()?.index_stats()
    }
    pub fn uncontribute(&self, key: &str) -> Result<()> {
        if !id(key) {
            return Err("invalid contribution ID");
        }
        self.shared_index()?.forget_archived(key)
    }
    pub fn contributions(&self, query: &str) -> Result<Context> {
        let a = self.shared_index()?;
        if !a.has_index()? {
            return Err("no contributions index");
        }
        a.prepare(query)
    }
    fn search_peer(&self, name: &str, serving: bool) -> Result<&Peer> {
        self.config
            .peers
            .get(name)
            .filter(|p| if serving { p.serve_index } else { p.search })
            .ok_or("search not permitted")
    }
    fn check_peer_again(&self, name: &str, serving: bool) -> Result<()> {
        let current = Self::open(&self.dir)?;
        let peer = self.search_peer(name, serving)?;
        let latest = current.search_peer(name, serving)?;
        if peer.public_key != latest.public_key
            || peer.ml_dsa_root != latest.ml_dsa_root
            || peer.recipient != latest.recipient
            || self.prefix(&self.config.name) != current.prefix(&current.config.name)
        {
            return Err("search policy changed");
        }
        Ok(())
    }
    fn request(&self, owner: &str, query: &str, challenge: &str) -> Result<Vec<u8>> {
        let peer = self.search_peer(owner, false)?;
        let from = &self.config.name;
        let encrypted = encrypt(
            peer,
            protection::QUERY,
            &Query {
                from: from.clone(),
                to: owner.into(),
                challenge: challenge.into(),
                issued: now(),
                query: query.into(),
            },
        )?;
        let prefix = self.prefix(from);
        let signed = packet::sign_data(
            &generic_name(&format!("{prefix}/query/{challenge}"))?,
            &generic_name(&format!("{prefix}/KEY/agent"))?,
            &encrypted,
            self.seed.as_ref(),
            1,
        )?;
        Ok(stream::announcement_with_lifetime(
            &generic_name(&format!("{}/search", self.prefix(owner)))?,
            &signed,
            4000,
        )?
        .to_vec())
    }
    pub(crate) fn answer_search(&self, wire: &[u8], raw: &[u8]) -> Result<Vec<u8>> {
        let (name, _) = stream::hints(raw)?;
        let uri = packet::generic_uri(&name)?;
        let (from, challenge) = uri
            .strip_prefix(&format!("{}/", self.config.root))
            .and_then(|s| s.split_once("/query/"))
            .ok_or("invalid search name")?;
        let peer = self.search_peer(from, true)?;
        if !id(challenge) {
            return Err("invalid query nonce");
        }
        let cipher = packet::verify_data(
            raw,
            &generic_name(&format!("{}/query/{challenge}", self.prefix(from)))?,
            &generic_name(&format!("{}/KEY/agent", self.prefix(from)))?,
            &self.pin(from)?,
        )?;
        let request: Query =
            decode(&protection::identity(&self.dir)?.decrypt(protection::QUERY, &cipher)?)?;
        if request.from != from
            || request.to != self.config.name
            || request.challenge != challenge
            || request.issued.abs_diff(now()) > 10
        {
            return Err("invalid search scope");
        }
        check_query(&request.query)?;
        let mut reply = Reply {
            challenge: challenge.into(),
            issued: now(),
            packets: vec![],
            truncated: false,
        };
        for hit in self.contributions(&request.query)?.evidence {
            let note = memory::Note {
                topic: hit.topic,
                untrusted_text: hit.untrusted_text,
            };
            let original = self.seal(&format!("memory/{}", hit.id), &note, 60000)?;
            if hash(&original) != hit.packet_sha256 {
                return Err("contribution packet mismatch");
            }
            reply.packets.push((hit.id, STANDARD.encode(original)));
            // Leave room for the ML-KEM envelope, names and outer Data signature.
            if encode(&reply)?.len() > 5400 {
                reply.packets.pop();
                reply.truncated = true;
            }
        }
        self.check_peer_again(from, true)?;
        let encrypted = encrypt(peer, protection::REPLY, &reply)?;
        Ok(packet::sign_data(
            &packet::interest_name(wire)?,
            &generic_name(&format!("{}/KEY/agent", self.prefix(&self.config.name)))?,
            &encrypted,
            self.seed.as_ref(),
            1,
        )?
        .to_vec())
    }
    fn verify_reply(
        &self,
        owner: &str,
        request: &[u8],
        wire: &[u8],
        challenge: &str,
    ) -> Result<(Vec<Hit>, bool)> {
        self.check_peer_again(owner, false)?;
        let prefix = self.prefix(owner);
        let cipher = packet::verify_data(
            wire,
            &packet::interest_name(request)?,
            &generic_name(&format!("{prefix}/KEY/agent"))?,
            &self.pin(owner)?,
        )?;
        let reply: Reply =
            decode(&protection::identity(&self.dir)?.decrypt(protection::REPLY, &cipher)?)?;
        if reply.challenge != challenge
            || reply.issued.abs_diff(now()) > 10
            || reply.packets.len() > 3
        {
            return Err("invalid search response");
        }
        let mut hits = Vec::new();
        for (key, encoded) in reply.packets {
            if !id(&key) {
                return Err("invalid contribution ID");
            }
            let raw = STANDARD
                .decode(encoded)
                .map_err(|_| "invalid contribution packet")?;
            let tail = format!("memory/{key}");
            let note: memory::Note = self.verify(owner, &tail, &raw)?;
            note.check()?;
            if note.digest(&prefix)? != key {
                return Err("contribution identity mismatch");
            }
            hits.push(Hit {
                id: key,
                uri: format!("ndn:{prefix}/{tail}"),
                author: owner.into(),
                topic: note.topic,
                untrusted_text: note.untrusted_text,
                packet_sha256: hash(&raw),
                terms: Some("federated-read".into()),
                acquired_at: None,
            });
        }
        Ok((hits, reply.truncated))
    }
    /// Discloses the query only to explicitly configured search peers. No imports.
    pub async fn federated(&self, query: &str) -> Result<Federated> {
        check_query(query)?;
        let local = self.prepare(query)?;
        self.config.socket.as_ref().ok_or("no search forwarder")?;
        let mut tasks = tokio::task::JoinSet::new();
        let mut unavailable = std::collections::BTreeSet::new();
        for (name, policy) in &self.config.peers {
            if !policy.search {
                continue;
            }
            self.check_peer_again(name, false)?;
            let challenge = hex::encode(random()?.as_ref());
            let request = self.request(name, query, &challenge)?;
            let owner = name.clone();
            let agent = Self::open(&self.dir)?;
            if policy.ml_dsa_root != agent.search_peer(name, false)?.ml_dsa_root {
                return Err("authentication policy changed");
            }
            unavailable.insert(name.clone());
            tasks.spawn(async move {
                let reply = agent.call_peer(&owner, &request).await;
                (owner, request, reply, challenge)
            });
        }
        if tasks.is_empty() {
            return Err("no authorized search peers");
        }
        let mut responded = vec![];
        let mut truncated = vec![];
        let mut pool = local.evidence;
        while let Some(result) = tasks.join_next().await {
            if let Ok((owner, request, Ok(wire), challenge)) = result
                && let Ok((hits, partial)) = self.verify_reply(&owner, &request, &wire, &challenge)
            {
                unavailable.remove(&owner);
                if partial {
                    truncated.push(owner.clone());
                }
                responded.push(owner);
                pool.extend(hits);
            }
        }
        responded.sort();
        truncated.sort();
        let mut context = self.rank(
            query,
            pool.into_iter().map(Ok),
            3,
            4096,
            true,
            &index::Query::default(),
        )?;
        context.skipped += local.skipped;
        Ok(Federated {
            context,
            responded,
            unavailable: unavailable.into_iter().collect(),
            truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_pins_encrypted_queries_and_challenge_binding() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("ndn-search-{}", hex::encode(random()?.as_ref())));
        fs::create_dir(&root).unwrap();
        let a = root.join("a");
        let b = root.join("b");
        let mut left = Agent::init(&a, "a", "/lab")?;
        let mut right = Agent::init(&b, "b", "/lab")?;
        let mut policy = Peer {
            public_key: right.public_key.clone(),
            search: true,
            ..Default::default()
        };
        left.peers.insert("b".into(), policy.clone());
        assert!(left.check().is_err());
        policy.recipient = Some(Agent::open(&b)?.recipient()?);
        left.peers.insert("b".into(), policy);
        let reader = Peer {
            public_key: left.public_key.clone(),
            serve_index: true,
            recipient: Some(Agent::open(&a)?.recipient()?),
            ..Default::default()
        };
        right.peers.insert("a".into(), reader.clone());
        fs::write(a.join("agent.json"), encode(&left)?).unwrap();
        fs::write(b.join("agent.json"), encode(&right)?).unwrap();
        let buyer = Agent::open(&a)?;
        let worker = Agent::open(&b)?;
        let question = "confidential question";
        let challenge = hash(b"first request");
        let request = buyer.request("b", question, &challenge)?;
        assert!(
            !request
                .windows(question.len())
                .any(|s| s == question.as_bytes())
        );
        let payload = stream::parameters(&request, &generic_name("/lab/b/search")?)?;
        // The reader is authorized but an ordinary private vault cannot be served.
        worker.remember("Private", "confidential question")?;
        assert!(worker.answer_search(&request, &payload).is_err());
        let mut reply = Reply {
            challenge: challenge.clone(),
            issued: now(),
            packets: vec![],
            truncated: false,
        };
        let sign = |r: &Reply| -> Result<Vec<u8>> {
            Ok(packet::sign_data(
                &packet::interest_name(&request)?,
                &generic_name("/lab/b/KEY/agent")?,
                &encrypt(&reader, protection::REPLY, r)?,
                worker.seed.as_ref(),
                1,
            )?
            .to_vec())
        };
        let wire = sign(&reply)?;
        buyer.verify_reply("b", &request, &wire, &challenge)?;
        assert!(
            buyer
                .verify_reply("b", &request, &wire, &hash(b"second request"))
                .is_err()
        );
        reply
            .packets
            .push((hash(b"bad"), STANDARD.encode(b"unsigned")));
        assert!(
            buyer
                .verify_reply("b", &request, &sign(&reply)?, &challenge)
                .is_err()
        );
        let root_pin = buyer.auth_init(None)?.root_pin;
        right.peers.get_mut("a").unwrap().ml_dsa_root = Some(root_pin);
        fs::write(b.join("agent.json"), encode(&right)?).unwrap();
        let pinned = Agent::open(&b)?;
        assert_eq!(
            pinned.application(&request, None),
            Err("ML-DSA-87 issuer policy mismatch")
        );
        assert_eq!(
            pinned.application(&request, Some("b")),
            Err("ML-DSA-87 issuer policy mismatch")
        );
        left.peers.clear();
        fs::write(a.join("agent.json"), encode(&left)?).unwrap();
        assert!(
            buyer
                .verify_reply("b", &request, &wire, &challenge)
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
        Ok(())
    }
}
