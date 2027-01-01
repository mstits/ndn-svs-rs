//! A signed, one-hop service directory. Referrals are observations only.
//! The capability filter stays local. Finding a service cannot grant authority.
use super::*;
use svs_v3_lab::unix;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    issued: u64,
    names: BTreeMap<String, String>,
}

#[derive(Serialize, Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Service {
    pub agent: String,
    pub public_key: String,
    pub capability: String,
    pub via: Option<String>,
    pub can_delegate: bool,
    pub checked_at: u64,
}
#[derive(Serialize, Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Discoveries {
    pub services: Vec<Service>,
    pub unavailable: Vec<String>,
    pub conflicts: Vec<String>,
}

impl Agent {
    pub(crate) fn directory(&self, tail: &str) -> Result<Vec<u8>> {
        let names: BTreeMap<_, _> = self
            .config
            .peers
            .iter()
            .filter(|(_, p)| p.advertise)
            .map(|(n, p)| (n.clone(), p.public_key.clone()))
            .collect();
        if names.is_empty() {
            return Err("directory disabled");
        }
        self.seal(
            tail,
            &Directory {
                issued: now(),
                names,
            },
            1,
        )
    }
    async fn referrals(&self, name: &str) -> Result<BTreeMap<String, String>> {
        let challenge = hex::encode(random()?.as_ref());
        let tail = format!("directory/{challenge}");
        let socket = self.config.socket.as_deref().ok_or("offline")?;
        let wire = unix::fetch_wire(
            socket,
            &generic_name(&format!("{}/{tail}", self.prefix(name)))?,
        )
        .await?;
        let d: Directory = self.verify(name, &tail, &wire)?;
        if now().abs_diff(d.issued) > 10
            || d.names.len() > 12
            || d.names.iter().any(|(n, p)| !label(n) || !id(p))
        {
            return Err("invalid service directory");
        }
        Ok(d.names)
    }

    pub async fn find(&self, skill: &str) -> Result<Discoveries> {
        if !SKILLS.contains(&skill) {
            return Err("unknown capability");
        }
        let mut directories = tokio::task::JoinSet::new();
        let mut candidates = BTreeMap::new();
        let mut conflicts = std::collections::BTreeSet::new();
        let mut unavailable = vec![];
        for (name, peer) in &self.config.peers {
            if peer.catalog {
                candidates.insert(name.clone(), (peer.public_key.clone(), None));
            }
            if peer.directory {
                let dir = self.dir.clone();
                let n = name.clone();
                directories.spawn(async move {
                    let agent = Self::open(&dir)?;
                    Ok::<_, &'static str>((n.clone(), agent.referrals(&n).await))
                });
            }
        }
        let mut all = BTreeMap::new();
        while let Some(result) = directories.join_next().await {
            let (via, found) = result.map_err(|_| "directory cancelled")??;
            match found {
                Ok(pins) => {
                    all.insert(via, pins);
                }
                Err(_) => unavailable.push(via),
            }
        }
        for (via, pins) in all {
            for (name, pin) in pins {
                if name == self.config.name || self.config.peers.contains_key(&name) {
                    continue;
                }
                if pin == self.config.public_key
                    || self.config.peers.values().any(|p| p.public_key == pin)
                {
                    conflicts.insert(name);
                    continue;
                }
                if let Some((existing, _)) = candidates.get(&name) {
                    if existing != &pin {
                        conflicts.insert(name);
                    }
                } else {
                    candidates.insert(name, (pin, Some(via.clone())));
                }
            }
        }
        let mut peers = tokio::task::JoinSet::new();
        let mut referrals = 0;
        for (name, (pin, via)) in candidates {
            if conflicts.contains(&name) {
                continue;
            }
            if via.is_some() {
                if referrals >= 12 {
                    continue;
                }
                referrals += 1;
            }
            let mut agent = Self::open(&self.dir)?;
            if let Some(issuer) = &via {
                if !agent.config.peers.get(issuer).is_some_and(|p| p.directory)
                    || agent.pin(issuer)? != self.pin(issuer)?
                    || agent.config.peers.contains_key(&name)
                {
                    continue;
                }
                agent.config.peers.insert(
                    name.clone(),
                    Peer {
                        public_key: pin.clone(),
                        catalog: true,
                        ..Peer::default()
                    },
                );
            } else if !agent
                .config
                .peers
                .get(&name)
                .is_some_and(|p| p.catalog && p.public_key == pin)
            {
                continue;
            }
            peers.spawn(async move {
                let found = agent.catalog(&name).await;
                (name, pin, via, found)
            });
        }
        let mut services = vec![];
        while let Some(result) = peers.join_next().await {
            let (name, pin, via, found) = result.map_err(|_| "discovery cancelled")?;
            match found {
                Ok((card, _)) if card.capabilities.iter().any(|s| s == skill) => {
                    let current = Self::open(&self.dir)?;
                    let trusted = if let Some(source) = &via {
                        current.config.peers.get(source).is_some_and(|p| {
                            p.directory && self.config.peers[source].public_key == p.public_key
                        })
                    } else {
                        current
                            .config
                            .peers
                            .get(&name)
                            .is_some_and(|p| p.catalog && p.public_key == pin)
                    };
                    if !trusted {
                        continue;
                    }
                    services.push(Service {
                        can_delegate: via.is_none() && current.config.peers[&name].delegate,
                        agent: name,
                        public_key: pin,
                        capability: skill.into(),
                        via,
                        checked_at: now(),
                    });
                }
                Err(_) => unavailable.push(name),
                _ => {}
            }
        }
        services.sort_by_key(|s| (!s.can_delegate, s.agent.clone()));
        unavailable.sort();
        unavailable.dedup();
        Ok(Discoveries {
            services,
            unavailable,
            conflicts: conflicts.into_iter().collect(),
        })
    }
}
