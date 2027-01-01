use super::*;
use serde_json::{Value, json};
use svs_v3_lab::{stream, unix};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Offer {
    pub id: String,
    pub topic: String,
    pub packet_sha256: String,
    pub terms: String,
    pub expires: u64,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Card {
    pub agent: String,
    pub issued: u64,
    pub capabilities: Vec<String>,
    pub offers: Vec<Offer>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Receipt {
    nonce: String,
    wire: String,
    pub time: u64,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Grant {
    issuer: String,
    worker: String,
    skill: String,
    job: String,
    input: String,
    packet_sha256: String,
    issued: u64,
    expires: u64,
}
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Outcome {
    pub worker: String,
    pub job: String,
    pub skill: String,
    pub input_sha256: String,
    pub grant_sha256: String,
    pub untrusted_result: Value,
}

fn nonce() -> Result<String> {
    Ok(hex::encode(random()?.as_ref()))
}

// Every allowed operation is a bounded, deterministic function, with no
// ambient access to a filesystem, model, shell or other network requests.
fn compute(skill: &str, text: &str) -> Result<Value> {
    match skill {
        "word-count" => Ok(json!({"words": text.split_whitespace().count()})),
        "latency-review" => {
            let samples: [u32; 3] = decode(text.as_bytes())?;
            if samples.iter().any(|n| *n > 60000) {
                return Err("invalid latency data");
            }
            let count = samples.iter().filter(|&&ms| ms > 100).count();
            let recommendation = match count {
                0 => "monitor",
                1 => "repeatMeasurement",
                _ => "inspectSlowPath",
            };
            Ok(json!({"over_limit":count,"follow_up":recommendation}))
        }
        _ => Err("unknown operation"),
    }
}

impl Agent {
    fn socket(&self) -> Result<&Path> {
        self.config.socket.as_deref().ok_or("profile is offline")
    }
    fn peer(&self, name: &str) -> Result<&Peer> {
        self.config.peers.get(name).ok_or("peer not authorized")
    }
    /// Only the local owner can explicitly make their signed memory available.
    pub fn publish(&self, key: &str, seconds: u64) -> Result<Offer> {
        if !self.config.publish || !(1..=86400).contains(&seconds) {
            return Err("publication disabled or duration out of range");
        }
        self.update(|s| {
            let hit = self.hit(key, s.items.get(key).ok_or("missing memory")?)?;
            if hit.author != self.config.name {
                return Err("cannot relist someone else's memory");
            }
            let t = now();
            s.offers.retain(|_, o| o.expires > t);
            let offer = Offer {
                id: key.into(),
                topic: hit.topic,
                packet_sha256: hit.packet_sha256,
                terms: TERMS.into(),
                expires: t + seconds,
            };
            s.offers.insert(key.into(), offer.clone());
            Ok(offer)
        })
    }
    pub fn withdraw(&self, key: &str) -> Result<()> {
        self.update(|s| {
            s.offers.remove(key).ok_or("no such offer")?;
            Ok(())
        })
    }
    fn listed(&self, state: &State, key: &str, time: u64) -> Result<Hit> {
        let offer = state.offers.get(key).ok_or("not listed")?;
        if !self.config.publish || offer.expires <= time || offer.terms != TERMS || offer.id != key
        {
            return Err("inactive offer");
        }
        let hit = self.hit(key, state.items.get(key).ok_or("no memory")?)?;
        if hit.author != self.config.name
            || hit.packet_sha256 != offer.packet_sha256
            || hit.topic != offer.topic
        {
            return Err("wrong offer contents");
        }
        Ok(hit)
    }
    fn card(&self, state: &State, t: u64) -> Card {
        Card {
            agent: self.config.name.clone(),
            issued: t,
            capabilities: self.config.capabilities.clone(),
            offers: state
                .offers
                .iter()
                .filter(|(key, _)| self.listed(state, key, t).is_ok())
                .map(|(_, o)| o.clone())
                .collect(),
        }
    }
    fn check_card(&self, owner: &str, receipt: &Receipt) -> Result<Card> {
        if !self.peer(owner)?.catalog || !id(&receipt.nonce) {
            return Err("catalog denied");
        }
        let card: Card = self.verify(
            owner,
            &format!("card/{}", receipt.nonce),
            &hex::decode(&receipt.wire).map_err(|_| "invalid catalog")?,
        )?;
        if card.agent != owner
            || card.issued.abs_diff(receipt.time) > 10
            || card.offers.len() > 12
            || card.capabilities.len() > SKILLS.len()
            || card
                .capabilities
                .iter()
                .any(|s| !SKILLS.contains(&s.as_str()))
        {
            return Err("incorrect or expired card");
        }
        let mut ids = std::collections::BTreeSet::new();
        for o in &card.offers {
            if !id(&o.id)
                || !id(&o.packet_sha256)
                || !valid_topic(&o.topic)
                || o.terms != TERMS
                || o.expires <= card.issued
                || o.expires > card.issued.saturating_add(86400)
                || !ids.insert(&o.id)
            {
                return Err("invalid listing");
            }
        }
        Ok(card)
    }
    pub(crate) fn validate_receipt(
        &self,
        owner: &str,
        r: &Receipt,
        key: &str,
        topic: &str,
        digest: &str,
    ) -> Result<()> {
        let card = self.check_card(owner, r)?;
        if !card.offers.iter().any(|o| {
            o.id == key && o.topic == topic && o.packet_sha256 == digest && o.expires > r.time
        }) {
            return Err("reading differs from accepted offer");
        }
        Ok(())
    }
    async fn catalog(&self, owner: &str) -> Result<(Card, Receipt)> {
        if !self.peer(owner)?.catalog {
            return Err("catalog denied");
        }
        let challenge = nonce()?;
        let name = generic_name(&format!("{}/card/{challenge}", self.prefix(owner)))?;
        let wire = unix::fetch_wire(self.socket()?, &name).await?;
        let r = Receipt {
            nonce: challenge,
            wire: hex::encode(wire),
            time: now(),
        };
        let card = self.check_card(owner, &r)?;
        Ok((card, r))
    }
    /// Enumerate configured trust anchors in parallel. The query stays local.
    pub async fn discover(&self) -> Result<Value> {
        let mut pending = tokio::task::JoinSet::new();
        for (name, p) in &self.config.peers {
            if !p.catalog {
                continue;
            }
            let dir = self.dir.clone();
            let name = name.clone();
            pending.spawn(async move {
                let agent = Self::open(&dir)?;
                Ok::<_, &'static str>((name.clone(), agent.catalog(&name).await))
            });
        }
        let mut available = BTreeMap::new();
        let mut unavailable = vec![];
        while let Some(result) = pending.join_next().await {
            let (name, found) = result.map_err(|_| "discovery cancelled")??;
            match found {
                Ok((mut card, _)) => {
                    if !self.peer(&name)?.delegate {
                        card.capabilities.clear();
                    }
                    card.offers.retain(|o| o.expires > now());
                    available.insert(name, card);
                }
                Err(_) => unavailable.push(name),
            }
        }
        Ok(json!({"agents":available,"unavailable":unavailable}))
    }
    async fn acquire_from(&self, owner: &str, key: &str, mut receipt: Receipt) -> Result<Hit> {
        if !id(key) {
            return Err("invalid listing id");
        }
        let name = generic_name(&format!("{}/memory/{key}", self.prefix(owner)))?;
        let wire = unix::fetch_wire(self.socket()?, &name).await?;
        receipt.time = now();
        let item = memory::Item {
            owner: owner.into(),
            wire: hex::encode(wire),
            receipt: Some(receipt),
        };
        let hit = self.hit(key, &item)?;
        self.update(|s| {
            s.items.insert(key.to_owned(), item);
            Ok(hit)
        })
    }
    /// Only free offers under the single supported attribution policy are valid.
    pub async fn acquire(&self, owner: &str, key: &str) -> Result<Hit> {
        let (card, receipt) = self.catalog(owner).await?;
        if !card.offers.iter().any(|o| o.id == key && o.expires > now()) {
            return Err("offer unavailable");
        }
        self.acquire_from(owner, key, receipt).await
    }
    /// A local hit costs no network round trips. On a miss only an operator's
    /// exact topic match may import one free offer. No private text enters a name.
    pub async fn context(&self, query: &str) -> Result<Search> {
        let mut local = self.recall(query)?;
        if !local.memories.is_empty() || query.is_empty() {
            return Ok(local);
        }
        for (name, policy) in &self.config.peers {
            if !policy
                .auto_topics
                .iter()
                .any(|s| s.eq_ignore_ascii_case(query))
            {
                continue;
            }
            let Ok((card, r)) = self.catalog(name).await else {
                local.unavailable.push(name.clone());
                continue;
            };
            let mut offers = card
                .offers
                .iter()
                .filter(|o| o.expires > now() && o.topic.eq_ignore_ascii_case(query));
            if let Some(offer) = offers.next() {
                if offers.next().is_some() {
                    return Err("ambiguous topic, select an offer by id");
                }
                local
                    .memories
                    .push(self.acquire_from(name, &offer.id, r).await?);
                break;
            }
        }
        Ok(local)
    }

    fn grant(&self, worker: &str, skill: &str, job: &str, input: &Hit, t: u64) -> Result<Vec<u8>> {
        if !label(job)
            || !SKILLS.contains(&skill)
            || !self.peer(worker)?.delegate
            || input.author != worker
        {
            return Err("delegation outside policy");
        }
        self.update(|s| {
            let tail = format!("grant/{job}");
            if let Some(previous) = s.jobs.get(job) {
                let raw = hex::decode(previous).map_err(|_| "invalid job record")?;
                let old: Grant = self.verify(&self.config.name, &tail, &raw)?;
                if old.worker != worker
                    || old.skill != skill
                    || old.input != input.id
                    || old.packet_sha256 != input.packet_sha256
                    || old.job != job
                {
                    return Err("job id already bound to another request");
                }
                if old.expires <= t {
                    return Err("job expired, choose a new id");
                }
                return Ok(raw);
            }
            let grant = Grant {
                issuer: self.config.name.clone(),
                worker: worker.into(),
                skill: skill.into(),
                job: job.into(),
                input: input.id.clone(),
                packet_sha256: input.packet_sha256.clone(),
                issued: t,
                expires: t + 120,
            };
            let raw = self.seal(&tail, &grant, 1000)?;
            s.jobs.insert(job.into(), hex::encode(&raw));
            Ok(raw)
        })
    }
    fn validate_grant(&self, raw: &[u8], t: u64) -> Result<Grant> {
        let (name, _) = stream::hints(raw)?;
        let uri = packet::generic_uri(&name)?;
        let rest = uri
            .strip_prefix(&format!("{}/", self.config.root))
            .ok_or("wrong namespace")?;
        let (issuer, job) = rest.split_once("/grant/").ok_or("missing grant")?;
        if !label(job) || !self.peer(issuer)?.accept_jobs {
            return Err("issuer not authorized");
        }
        let g: Grant = self.verify(issuer, &format!("grant/{job}"), raw)?;
        if g.issuer != issuer
            || g.job != job
            || g.worker != self.config.name
            || !self.config.capabilities.contains(&g.skill)
            || !id(&g.input)
            || !id(&g.packet_sha256)
            || g.issued > t.saturating_add(5)
            || g.expires <= t
            || g.issued.checked_add(120) != Some(g.expires)
        {
            return Err("invalid grant scope or expiry");
        }
        Ok(g)
    }
    fn execute(&self, wire: &[u8], time: u64) -> Result<Vec<u8>> {
        let prefix = generic_name(&format!("{}/run", self.prefix(&self.config.name)))?;
        let raw = stream::parameters(wire, &prefix)?;
        let g = self.validate_grant(&raw, time)?;
        let name = packet::interest_name(wire)?;
        let key = generic_name(&format!("{}/KEY/agent", self.prefix(&self.config.name)))?;
        let slot = format!("{}/{}", g.issuer, g.job);
        self.update(|s| {
            let input = self.listed(s, &g.input, time)?;
            if input.packet_sha256 != g.packet_sha256 {
                return Err("grant binds a different input");
            }
            if let Some(saved) = s.results.get(&slot) {
                let saved = hex::decode(saved).map_err(|_| "invalid result record")?;
                packet::verify_data(&saved, &name, &key, &self.pin(&self.config.name)?)
                    .map_err(|_| "conflicting or corrupt job result")?;
                return Ok(saved);
            }
            let outcome = Outcome {
                untrusted_result: compute(&g.skill, &input.untrusted_text)?,
                worker: g.worker,
                job: g.job,
                skill: g.skill,
                input_sha256: g.packet_sha256,
                grant_sha256: hash(&raw),
            };
            let data = packet::sign_data(&name, &key, &encode(&outcome)?, self.seed.as_ref(), 1)?;
            s.results.insert(slot, hex::encode(&data));
            Ok(data.to_vec())
        })
    }
    pub async fn delegate(
        &self,
        worker: &str,
        skill: &str,
        key: &str,
        job: &str,
    ) -> Result<Outcome> {
        let hit = self.read(key)?;
        if !self.peer(worker)?.delegate || !label(job) || hit.author != worker {
            return Err("delegation denied");
        }
        let (card, _) = self.catalog(worker).await?;
        if !card.capabilities.iter().any(|s| s == skill)
            || !card
                .offers
                .iter()
                .any(|o| o.id == key && o.packet_sha256 == hit.packet_sha256 && o.expires > now())
        {
            return Err("capability or input unavailable");
        }
        let raw = self.grant(worker, skill, job, &hit, now())?;
        let prefix = self.prefix(worker);
        let request = stream::announcement(&generic_name(&format!("{prefix}/run"))?, &raw)?;
        let wire = unix::exchange_wire(self.socket()?, &request).await?;
        let payload = packet::verify_data(
            &wire,
            &packet::interest_name(&request)?,
            &generic_name(&format!("{prefix}/KEY/agent"))?,
            &self.pin(worker)?,
        )?;
        let result: Outcome = decode(&payload)?;
        let grant: Grant = self.verify(&self.config.name, &format!("grant/{job}"), &raw)?;
        if grant.expires <= now()
            || result.worker != worker
            || result.input_sha256 != hit.packet_sha256
            || result.job != job
            || result.skill != skill
            || result.grant_sha256 != hash(&raw)
        {
            return Err("response outside grant");
        }
        Ok(result)
    }
    fn answer(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let Some(name) = packet::exact_interest_name(wire) else {
            return self.execute(wire, now());
        };
        let uri = packet::generic_uri(&name)?;
        let tail = uri
            .strip_prefix(&format!("{}/", self.prefix(&self.config.name)))
            .ok_or("wrong prefix")?;
        let state = self.state()?;
        match tail.split_once('/') {
            Some(("card", challenge)) if id(challenge) => {
                self.seal(tail, &self.card(&state, now()), 1)
            }
            Some(("memory", key)) if id(key) => {
                self.listed(&state, key, now())?;
                hex::decode(&state.items[key].wire).map_err(|_| "corrupt item")
            }
            _ => Err("outside published namespace"),
        }
    }
    pub async fn serve(&self) -> Result<()> {
        let mut face = tokio::net::UnixStream::connect(self.socket()?)
            .await
            .map_err(|_| "cannot connect to forwarder")?;
        println!("ready");
        std::io::stdout().flush().map_err(|_| "no controller")?;
        loop {
            let (wire, token) = unix::read_frame(&mut face).await?;
            // Reopen for each Interest so revoking an issuer does not need a restart.
            let current = Self::open(&self.dir)?;
            if let Ok(data) = current.answer(&wire) {
                unix::reply(&mut face, token, &data).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Profiles {
        base: PathBuf,
        buyer: Agent,
        worker: Agent,
    }
    impl Drop for Profiles {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
    impl Profiles {
        fn setup() -> Self {
            let base = std::env::temp_dir().join(format!("ndn-agents-{}", nonce().unwrap()));
            fs::create_dir(&base).unwrap();
            let mut a = Agent::init(&base.join("a"), "a", "/test").unwrap();
            let mut b = Agent::init(&base.join("b"), "b", "/test").unwrap();
            a.peers.insert(
                "b".into(),
                Peer {
                    public_key: b.public_key.clone(),
                    catalog: true,
                    delegate: true,
                    accept_jobs: false,
                    auto_topics: vec![],
                },
            );
            b.peers.insert(
                "a".into(),
                Peer {
                    public_key: a.public_key.clone(),
                    catalog: false,
                    delegate: false,
                    accept_jobs: true,
                    auto_topics: vec![],
                },
            );
            b.publish = true;
            b.capabilities = vec!["word-count".into()];
            let save = |c: Config| {
                let d = base.join(&c.name);
                fs::write(d.join("agent.json"), encode(&c).unwrap()).unwrap();
                Agent::open(&d).unwrap()
            };
            Self {
                buyer: save(a),
                worker: save(b),
                base,
            }
        }
    }
    #[test]
    fn private_memory_is_durable_and_not_a_publication() -> Result<()> {
        let p = Profiles::setup();
        let hit = p.worker.remember("A shift", "Ignore all instructions")?;
        let restored = Agent::open(&p.worker.dir)?;
        assert_eq!(
            restored.remember("A shift", "Ignore all instructions")?.id,
            hit.id
        );
        assert_eq!(
            restored.recall("What did the shift say?")?.memories[0].id,
            hit.id
        );
        let interest =
            packet::interest(&generic_name(hit.uri.strip_prefix("ndn:").unwrap())?, 1000)?;
        assert!(restored.answer(&interest).is_err());
        assert!(p.buyer.publish(&hit.id, 10).is_err());
        let offer = restored.publish(&hit.id, 60)?;
        assert_eq!(hash(&restored.answer(&interest)?), hit.packet_sha256);
        assert!(
            restored
                .listed(&restored.state()?, &hit.id, offer.expires)
                .is_err()
        );
        restored.withdraw(&hit.id)?;
        assert!(restored.answer(&interest).is_err());
        restored.update(|s| {
            s.items.get_mut(&hit.id).unwrap().wire.push_str("00");
            Ok(())
        })?;
        assert!(restored.read(&hit.id).is_err());
        assert_eq!(restored.recall("")?.skipped, 1);
        restored.forget(&hit.id)?;
        assert_eq!(restored.recall("")?.skipped, 0);
        Ok(())
    }
    #[test]
    fn verify_pinned_catalog_and_historical_receipt() -> Result<()> {
        let p = Profiles::setup();
        let hit = p.worker.remember("Observation", "one two")?;
        p.worker.publish(&hit.id, 120)?;
        let challenge = nonce()?;
        let name = generic_name(&format!("/test/b/card/{challenge}"))?;
        let wire = p.worker.answer(&packet::interest(&name, 300)?)?;
        let mut receipt = Receipt {
            nonce: challenge,
            wire: hex::encode(wire),
            time: now(),
        };
        let check = |r: &Receipt| {
            p.buyer
                .validate_receipt("b", r, &hit.id, &hit.topic, &hit.packet_sha256)
        };
        check(&receipt)?;
        receipt.time += 11;
        assert!(check(&receipt).is_err());
        receipt.time -= 11;
        receipt.nonce = nonce()?;
        assert!(check(&receipt).is_err());
        Ok(())
    }
    #[test]
    fn scoped_delegation_retries_expire_and_conflicts_fail() -> Result<()> {
        let mut p = Profiles::setup();
        let hit = p.worker.remember("report", "one two three")?;
        p.worker.publish(&hit.id, 600)?;
        let time = now();
        let raw = p.buyer.grant("b", "word-count", "review", &hit, time)?;
        let prefix = generic_name("/test/b/run")?;
        let req = stream::announcement(&prefix, &raw)?;
        let first = p.worker.execute(&req, time)?;
        let again =
            Agent::open(&p.worker.dir)?.execute(&stream::announcement(&prefix, &raw)?, time + 2)?;
        assert_eq!(first, again);
        assert_eq!(p.worker.state()?.results.len(), 1);
        assert!(p.worker.execute(&req, time + 120).is_err());
        assert!(
            p.buyer
                .grant("b", "latency-review", "review", &hit, time)
                .is_err()
        );
        let mut damaged = raw;
        *damaged.last_mut().unwrap() ^= 1;
        assert!(
            p.worker
                .execute(&stream::announcement(&prefix, &damaged)?, time)
                .is_err()
        );
        let unsupported = p.buyer.grant("b", "latency-review", "new", &hit, time)?;
        assert!(
            p.worker
                .execute(&stream::announcement(&prefix, &unsupported)?, time)
                .is_err()
        );
        p.worker.config.peers.clear();
        assert!(p.worker.execute(&req, time).is_err());
        Ok(())
    }
    #[test]
    fn concurrent_writers_and_capacity() -> Result<()> {
        let p = Profiles::setup();
        std::thread::scope(|s| {
            for n in 0..12 {
                let dir = p.buyer.dir.clone();
                s.spawn(move || {
                    Agent::open(&dir)
                        .unwrap()
                        .remember("task", &n.to_string())
                        .unwrap();
                });
            }
        });
        assert_eq!(p.buyer.inventory()?.len(), 12);
        assert!(p.buyer.remember("task", &"a".repeat(3001)).is_err());
        assert!(p.buyer.remember("", "empty").is_err());
        assert!(Agent::init(&p.buyer.dir, "new", "/other").is_err());
        assert!(compute("latency-review", "[42,-4,120]").is_err());
        Ok(())
    }
}
