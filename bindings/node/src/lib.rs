use napi::bindgen_prelude::{BigInt, Buffer, Error, Result};
use napi_derive::napi;
use svs_v3_lab::packet;

fn integer(n: BigInt) -> Result<u64> {
    match n.get_u64() {
        (false, value, true) => Ok(value),
        _ => Err(Error::from_reason("expected unsigned 64-bit integer")),
    }
}

fn unsigned32(n: f64) -> Result<u32> {
    if n >= 0.0 && n <= u32::MAX as f64 && n.fract() == 0.0 {
        Ok(n as u32)
    } else {
        Err(Error::from_reason("expected unsigned 32-bit value"))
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
        packet::sign_data(&name, &key_name, &content, &seed, unsigned32(freshness_ms)?)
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
    Ok(packet::interest(&name, unsigned32(lifetime_ms)?)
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

#[napi]
pub fn authorize(
    wire: Buffer,
    root: String,
    role: String,
    action: String,
    authority: Buffer,
    now: BigInt,
) -> Result<String> {
    svs_v3_lab::discovery::authorize(&wire, &root, &role, &action, &authority, integer(now)?)
        .map_err(Error::from_reason)
}

#[napi]
pub fn segment_name(base: Buffer, index: f64) -> Result<Buffer> {
    Ok(packet::segment_name(&base, unsigned32(index)?)
        .map_err(Error::from_reason)?
        .to_vec()
        .into())
}

#[napi]
pub fn sign_segment(
    base: Buffer,
    key: Buffer,
    content: Buffer,
    seed: Buffer,
    index: f64,
    last: f64,
) -> Result<Buffer> {
    Ok(packet::sign_segment(
        &base,
        &key,
        &content,
        &seed,
        unsigned32(index)?,
        unsigned32(last)?,
    )
    .map_err(Error::from_reason)?
    .to_vec()
    .into())
}

#[napi]
pub fn verify_segment(
    wire: Buffer,
    base: Buffer,
    key: Buffer,
    pin: Buffer,
    index: f64,
    last: f64,
) -> Result<Buffer> {
    Ok(packet::verify_segment(
        &wire,
        &base,
        &key,
        &pin,
        unsigned32(index)?,
        unsigned32(last)?,
    )
    .map_err(Error::from_reason)?
    .to_vec()
    .into())
}

#[napi]
pub struct Sync(svs_v3_lab::sync::Sync);

#[napi]
impl Sync {
    #[napi(constructor)]
    pub fn new(period_ms: f64) -> Result<Self> {
        Ok(Self(
            svs_v3_lab::sync::Sync::new(unsigned32(period_ms)?).map_err(Error::from_reason)?,
        ))
    }
    #[napi]
    pub fn wait_ms(&self) -> f64 {
        self.0.wait_ms() as f64
    }
    #[napi]
    pub fn publish(&mut self, wire: Buffer, now: BigInt) -> Result<()> {
        self.0
            .publish(&wire, integer(now)?)
            .map_err(Error::from_reason)
    }
    #[napi]
    pub fn observe(&mut self, wire: Buffer, now: BigInt) -> Result<()> {
        self.0
            .observe(&wire, integer(now)?)
            .map_err(Error::from_reason)
    }
    #[napi]
    pub fn poll(&mut self) -> Result<Option<Buffer>> {
        Ok(self
            .0
            .poll()
            .map_err(Error::from_reason)?
            .map(|b| b.to_vec().into()))
    }
}

#[napi]
pub struct Agent {
    home: std::path::PathBuf,
}

impl Agent {
    fn open(&self) -> Result<ndn_agent::Agent> {
        ndn_agent::Agent::open(&self.home).map_err(Error::from_reason)
    }
}
#[napi]
impl Agent {
    #[napi(constructor)]
    pub fn new(home: String) -> Result<Self> {
        let agent = Self { home: home.into() };
        agent.open()?;
        Ok(agent)
    }
    #[napi]
    pub async fn remember(&self, topic: String, text: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .remember(&topic, &text)
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn read(&self, id: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?.read(&id).map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn recall(&self, query: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?.recall(&query).map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn prepare(&self, task: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?.prepare(&task).map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn reputation(&self, agent: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .reputation(&agent)
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn receive(&self, agent: String, handle: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .receive(&agent, &handle)
                .await
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn context(&self, query: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .context(&query)
                .await
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn find(&self, skill: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .find(&skill)
                .await
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn index_stats(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?.index_stats().map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn archive(&self, entries: serde_json::Value) -> Result<u32> {
        let batch: Vec<ndn_agent::Entry> = serde_json::from_value(entries)
            .map_err(|_| Error::from_reason("expected {topic,text} records"))?;
        Ok(self.open()?.archive(&batch).map_err(Error::from_reason)? as u32)
    }
    #[napi]
    pub async fn federated(&self, query: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .federated(&query)
                .await
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn discover(&self) -> Result<serde_json::Value> {
        self.open()?.discover().await.map_err(Error::from_reason)
    }
    #[napi]
    pub async fn acquire(&self, agent: String, id: String) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .acquire(&agent, &id)
                .await
                .map_err(Error::from_reason)?
        ))
    }
    #[napi]
    pub async fn delegate(
        &self,
        agent: String,
        skill: String,
        id: String,
        job: String,
    ) -> Result<serde_json::Value> {
        Ok(serde_json::json!(
            self.open()?
                .delegate(&agent, &skill, &id, &job)
                .await
                .map_err(Error::from_reason)?
        ))
    }
}
