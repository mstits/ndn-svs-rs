//! Small private memory vault and opt-in NDN exchange. The host owns the
//! directory, policy and signing key. No query or raw tool input is broadcast.
mod auth;
pub use auth::AuthStatus;
mod device;
mod discovery;
pub use discovery::{Discoveries, Service};
mod exchange;
mod federation;
pub use federation::Federated;
mod index;
pub use index::{Entry, IndexStats};
mod legacy;
mod memory;
mod private;
mod protection;
mod semantic;
pub use exchange::portable::PortableHistory;
pub use exchange::{Card, Offer, Outcome, Reputation, SkillHistory};
pub use memory::{Hit, Search};
pub use semantic::Context;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use svs_v3_lab::packet::{self, generic_name};
use zeroize::Zeroizing;
pub type Result<T> = std::result::Result<T, &'static str>;
const MAX_ITEMS: usize = 256;
const MAX_FILE: u64 = 16 * 1024 * 1024;
const TERMS: &str = "free-attribution-v1";
const SKILLS: [&str; 2] = ["latency-review", "word-count"];

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub public_key: String,
    #[serde(default)]
    pub catalog: bool,
    #[serde(default)]
    pub device: Option<String>,
    /// Require a pinned ML-DSA-87 root for authenticated agent calls.
    #[serde(default)]
    pub ml_dsa_root: Option<String>,
    #[serde(default)]
    pub reviews: bool,
    #[serde(default)]
    pub directory: bool,
    #[serde(default)]
    pub advertise: bool,
    #[serde(default)]
    pub recipient: Option<String>,
    #[serde(default)]
    pub receive: bool,
    /// Allow explicit encrypted queries to this peer.
    #[serde(default)]
    pub search: bool,
    /// Allow this peer to search the separate contributions database.
    #[serde(default)]
    pub serve_index: bool,
    #[serde(default)]
    pub delegate: bool,
    #[serde(default)]
    pub accept_jobs: bool,
    #[serde(default)]
    pub auto_topics: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub root: String,
    pub name: String,
    pub public_key: String,
    pub socket: Option<PathBuf>,
    #[serde(default)]
    pub publish: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub peers: BTreeMap<String, Peer>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct State {
    items: BTreeMap<String, memory::Item>,
    offers: BTreeMap<String, Offer>,
    jobs: BTreeMap<String, String>,
    results: BTreeMap<String, String>,
    #[serde(default)]
    assessments: BTreeMap<String, exchange::Assessment>,
    #[serde(default)]
    reviews: BTreeMap<String, exchange::portable::Bundle>,
    #[serde(default)]
    outbox: BTreeMap<String, private::Outgoing>,
}

pub struct Agent {
    dir: PathBuf,
    config: Config,
    shared: bool,
    seed: Zeroizing<[u8; 32]>,
}

fn random() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| "no local entropy")?;
    Ok(bytes)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| "serialization failed")
}
fn decode<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|_| "invalid agent document")
}
fn id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn label(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
fn valid_topic(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 96 && !s.chars().any(char::is_control)
}
fn private_file(path: &Path, raw: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create private file")?;
    f.write_all(raw)
        .and_then(|_| f.sync_all())
        .map_err(|_| "cannot persist private file")
}
fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path).map_err(|_| "missing agent file")?;
    let mut raw = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "agent file unreadable")?;
    if raw.len() as u64 > MAX_FILE {
        return Err("agent file too large");
    }
    decode(&raw)
}

impl Config {
    fn check(&self) -> Result<()> {
        generic_name(&self.root)?;
        if self.root.len() > 180
            || !label(&self.name)
            || !id(&self.public_key)
            || self.peers.len() > 12
            || self.socket.as_ref().is_some_and(|s| !s.is_absolute())
            || self
                .capabilities
                .iter()
                .any(|s| !SKILLS.contains(&s.as_str()))
        {
            return Err("invalid agent configuration");
        }
        let mut pins = std::collections::BTreeSet::from([self.public_key.as_str()]);
        for (n, p) in &self.peers {
            if !label(n)
                || n == &self.name
                || !id(&p.public_key)
                || !pins.insert(&p.public_key)
                || p.ml_dsa_root
                    .as_deref()
                    .is_some_and(|pin| auth::parse_pin(pin).is_err())
                || p.device.as_deref().is_some_and(|d| device::key(d).is_err())
                || p.recipient
                    .as_deref()
                    .is_some_and(|k| k.parse::<protection::Recipient>().is_err())
                || ((p.search || p.serve_index) && p.recipient.is_none())
                || p.auto_topics.len() > 16
                || p.auto_topics.iter().any(|t| !valid_topic(t))
                || (!p.auto_topics.is_empty() && !p.catalog)
            {
                return Err("invalid peer policy");
            }
        }
        Ok(())
    }
}

impl Agent {
    /// Creates a new private, offline profile. Never replaces an existing directory.
    pub fn init(dir: &Path, name: &str, root: &str) -> Result<Config> {
        Self::init_with_protection(dir, name, root, false)
    }
    pub fn init_with_protection(
        dir: &Path,
        name: &str,
        root: &str,
        hardware: bool,
    ) -> Result<Config> {
        let seed = random()?;
        let cfg = Config {
            root: root.into(),
            name: name.into(),
            public_key: hex::encode(packet::public_key(seed.as_ref())?),
            socket: None,
            publish: false,
            capabilities: vec![],
            peers: BTreeMap::new(),
        };
        cfg.check()?;
        let pending = protection::NewKey::prepare(hardware)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| "expected a new profile directory")?;
        private_file(&dir.join(".gitignore"), b"*\n")?;
        private_file(&dir.join("signing.seed"), seed.as_ref())?;
        private::create(dir, pending)?;
        private_file(
            &dir.join("agent.json"),
            &serde_json::to_vec_pretty(&cfg).map_err(|_| "configuration error")?,
        )?;
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| "cannot sync profile")?;
        Ok(cfg)
    }
    pub fn open(dir: &Path) -> Result<Self> {
        let meta = dir.symlink_metadata().map_err(|_| "profile unavailable")?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err("agent profile must be a private directory");
        }
        let config: Config = load(&dir.join("agent.json"))?;
        config.check()?;
        let path = dir.join("signing.seed");
        let meta = path.symlink_metadata().map_err(|_| "missing signing key")?;
        if !meta.is_file() || meta.len() != 32 || meta.permissions().mode() & 0o077 != 0 {
            return Err("invalid private signing key");
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        File::open(path)
            .and_then(|mut f| f.read_exact(seed.as_mut()))
            .map_err(|_| "could not open signing key")?;
        if config.public_key != hex::encode(packet::public_key(seed.as_ref())?) {
            return Err("wrong profile key");
        }
        Ok(Self {
            dir: dir.to_owned(),
            config,
            shared: false,
            seed,
        })
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    fn replace_setting(&self, name: &str, raw: &[u8]) -> Result<()> {
        let directory = File::open(&self.dir).map_err(|_| "missing profile")?;
        directory.lock().map_err(|_| "cannot lock profile")?;
        let tmp = self.dir.join("setting.next");
        if tmp.try_exists().map_err(|_| "cannot check setting")? {
            fs::remove_file(&tmp).map_err(|_| "cannot clear temporary setting")?;
        }
        private_file(&tmp, raw)?;
        fs::rename(tmp, self.dir.join(name))
            .and_then(|_| directory.sync_all())
            .map_err(|_| "cannot commit setting")
    }
    fn update<T>(&self, op: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let directory = File::open(&self.dir).map_err(|_| "missing profile")?;
        directory.lock().map_err(|_| "cannot lock profile")?;
        let mut state = self.state()?;
        let result = op(&mut state)?;
        if state.items.len() > MAX_ITEMS
            || state.offers.len() > 12
            || state.jobs.len() > 256
            || state.results.len() > 512
        {
            return Err("agent profile capacity reached");
        }
        self.write_state(&directory, &state)?;
        Ok(result)
    }
    fn prefix(&self, owner: &str) -> String {
        format!("{}/{owner}", self.config.root)
    }
    fn pin(&self, owner: &str) -> Result<Vec<u8>> {
        let key = if owner == self.config.name {
            &self.config.public_key
        } else {
            &self
                .config
                .peers
                .get(owner)
                .ok_or("untrusted publisher")?
                .public_key
        };
        hex::decode(key).map_err(|_| "invalid pin")
    }
    fn seal<T: Serialize>(&self, tail: &str, value: &T, fresh: u32) -> Result<Vec<u8>> {
        let prefix = self.prefix(&self.config.name);
        Ok(packet::sign_data(
            &generic_name(&format!("{prefix}/{tail}"))?,
            &generic_name(&format!("{prefix}/KEY/agent"))?,
            &encode(value)?,
            self.seed.as_ref(),
            fresh,
        )?
        .to_vec())
    }
    fn verify<T: DeserializeOwned>(&self, owner: &str, tail: &str, wire: &[u8]) -> Result<T> {
        let prefix = self.prefix(owner);
        decode(&packet::verify_data(
            wire,
            &generic_name(&format!("{prefix}/{tail}"))?,
            &generic_name(&format!("{prefix}/KEY/agent"))?,
            &self.pin(owner)?,
        )?)
    }
}
