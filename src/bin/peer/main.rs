//! Continuous producer/consumer. Stdio is restricted to local lifecycle,
//! certificate enrollment and counters. Publications only travel over NDNd.
use bytes::Bytes;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use svs_v3_lab::{
    certificate::{self as cert, Certificate},
    packet::{self, generic_name},
    stream::{self, Group, slot},
    sync::Sync,
    unix,
};
use tokio::{
    io::AsyncWriteExt,
    net::{UnixStream, unix::OwnedWriteHalf},
    sync::mpsc,
    time::timeout,
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn emit(value: Value) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{value}")?;
    out.flush()?;
    Ok(())
}

struct Signing {
    id: u64,
    seed: Zeroizing<[u8; 32]>,
    cert: Option<Certificate>,
}
impl Signing {
    fn enroll(id: u64) -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| "no signing key entropy")?;
        emit(json!({"enroll":id,"pin":hex::encode(packet::public_key(seed.as_ref())?)}))?;
        Ok(Self {
            id,
            seed,
            cert: None,
        })
    }
}

enum Request {
    Certificate(usize, u64),
    Object(usize, u64),
}
struct Pending {
    kind: Request,
    retry: Instant,
    sent: bool,
}
struct Member {
    role: String,
    name: Bytes,
    certs: BTreeMap<u64, Certificate>,
    // At most one untrusted advertisement awaiting a certificate per member.
    waiting: Option<(u64, Bytes)>,
}

struct Peer {
    root: String,
    group: Bytes,
    prefix: Bytes,
    anchor: [u8; 32],
    members: Vec<Member>,
    me: usize,
    boot: u64,
    span: u64,
    state: Group,
    engine: Sync,
    key: Signing,
    reserve: BTreeMap<u64, Signing>,
    drop_next: bool,
    dropped: u64,
    directory: PathBuf,
    requests: HashMap<Bytes, Pending>,
    period: Duration,
    next: Instant,
    running: bool,
    produced: u64,
    retries: u64,
    rejected: u64,
    announcements: u64,
    received: u64,
    served: u64,
}

impl Peer {
    fn open(socket: &Path, args: &[String]) -> Result<Self> {
        let root = args[0].clone();
        let roles: Vec<_> = args[1].split(',').collect();
        let me = roles
            .iter()
            .position(|&r| r == args[2])
            .ok_or("unknown role")?;
        let boot = args[3].parse()?;
        let span = args[4].parse()?;
        let ms = args[5].parse()?;
        if !(2..=1_000_000).contains(&span) || !(50..=60_000).contains(&ms) {
            return Err("invalid generation span or interval".into());
        }
        let anchor = hex::decode(&args[6])?
            .try_into()
            .map_err(|_| "invalid trust anchor")?;
        let mut members = vec![];
        for role in roles {
            cert::key(&root, role, 1)?;
            members.push(Member {
                role: role.into(),
                name: generic_name(&format!("{root}/{role}"))?,
                certs: BTreeMap::new(),
                waiting: None,
            });
        }
        let names = members.iter().map(|m| m.name.clone()).collect::<Vec<_>>();
        let state = Group::new(boot, &names)?;
        let group = generic_name(&format!("{root}/samples"))?;
        let prefix = stream::sync_name(&group)?;
        let directory = socket
            .parent()
            .ok_or("missing directory")?
            .join(format!("journal-{me}"));
        fs::create_dir(&directory)?;
        let key = Signing::enroll(1)?;
        Ok(Self {
            root,
            group,
            prefix,
            anchor,
            members,
            me,
            boot,
            span,
            state,
            engine: Sync::new(1200)?,
            key,
            reserve: BTreeMap::new(),
            drop_next: false,
            dropped: 0,
            directory,
            requests: HashMap::new(),
            period: Duration::from_millis(ms),
            next: Instant::now(),
            running: false,
            produced: 0,
            retries: 0,
            rejected: 0,
            announcements: 0,
            received: 0,
            served: 0,
        })
    }

    fn path(&self, name: &[u8]) -> PathBuf {
        self.directory.join(hex::encode(Sha256::digest(name)))
    }

    // Immutable, per-run spool. No cursor can advance after a failed write.
    fn save(&self, name: &[u8], wire: &[u8]) -> Result<()> {
        let mut file = fs::File::create_new(self.path(name))?;
        file.write_all(wire)?;
        file.sync_data()?;
        Ok(())
    }

    // Enroll a bounded reserve while the site is online. During a link
    // outage the data plane needs neither an issuer nor a shared filesystem.
    fn prepare(&mut self) -> Result<()> {
        while self.reserve.len() < 10 {
            let id = self.key.id + 1 + self.reserve.len() as u64;
            self.reserve.insert(id, Signing::enroll(id)?);
        }
        Ok(())
    }

    fn install(&mut self, id: u64, wire: &[u8]) -> Result<()> {
        let role = &self.members[self.me].role;
        let name = cert::name(&self.root, role, id)?;
        let issued = cert::verify(wire, &self.root, role, id, &self.anchor, now())?;
        let key = if id == self.key.id {
            &mut self.key
        } else {
            self.reserve.get_mut(&id).ok_or("unsolicited certificate")?
        };
        if key.cert.is_some() || *issued.pin(now())? != packet::public_key(key.seed.as_ref())? {
            return Err("duplicate or mismatched certificate".into());
        }
        key.cert = Some(issued);
        self.save(&name, wire)?;
        if id == 1 {
            emit(json!({"ready":true}))?;
        }
        Ok(())
    }

    fn publish(&mut self) -> Result<()> {
        let seq = self.produced.checked_add(1).ok_or("sequence exhausted")?;
        let id = slot(seq, self.span)?;
        if self.key.id != id {
            // Previous private seed is zeroized. Original signed packets stay available.
            self.key = match self.reserve.remove(&id) {
                Some(key) => key,
                None => Signing::enroll(id)?,
            };
        }
        let Some(own) = &self.key.cert else {
            return Ok(());
        };
        own.pin(now())?;
        let me = &self.members[self.me];
        let name = packet::publication_name(&me.name, &self.group, self.boot, seq)?;
        let key = cert::key(&self.root, &me.role, id)?;
        let mut sample = [0u8; 16];
        getrandom::fill(&mut sample).map_err(|_| "no observation entropy")?;
        let payload =
            json!({"publisher":me.role,"sequence":seq,"sample":hex::encode(sample)}).to_string();
        let wire = packet::sign_data(
            &name,
            &key,
            payload.as_bytes(),
            self.key.seed.as_ref(),
            60000,
        )?;
        self.save(&name, &wire)?;
        self.state.commit(&me.name, seq, &wire, true)?;
        self.produced = seq;
        self.engine.publish(&self.state.vector()?, now())?;
        self.next = Instant::now() + self.period;
        Ok(())
    }

    fn observe(&mut self, index: usize, id: u64, data: Bytes) -> Result<()> {
        let peer = &mut self.members[index];
        let (known, _, _) = self.state.status(&peer.name)?;
        if known > 0 && id < slot(known, self.span)? {
            return Err("retired sync signer".into());
        }
        let Some(c) = peer.certs.get(&id) else {
            peer.waiting = Some((id, data));
            return Ok(());
        };
        let key = cert::key(&self.root, &peer.role, id)?;
        let state = packet::verify_data(&data, &self.prefix, &key, c.pin(now())?)?;
        let admitted = self
            .state
            .observe(&peer.name, &state, now(), id, self.span)?;
        self.engine.observe(&admitted, now())?;
        self.received += 1;
        Ok(())
    }

    fn hear(&mut self, wire: &[u8]) -> Result<()> {
        let data = stream::parameters(wire, &self.prefix)?;
        let (name, key) = stream::hints(&data)?;
        if name != self.prefix {
            return Err("wrong inner name".into());
        }
        for (i, peer) in self.members.iter().enumerate() {
            if i != self.me
                && let Ok(id) = cert::generation(&key, &peer.name)
            {
                return self.observe(i, id, data);
            }
        }
        Err("unknown signer".into())
    }

    fn plan(&mut self) -> Result<()> {
        for (i, m) in self.members.iter().enumerate() {
            if i == self.me {
                continue;
            }
            let next = self.state.pending(&m.name)?;
            let need = next.map(|n| slot(n, self.span)).transpose()?;
            // An out-of-order advertisement can replace a previous lookup hint.
            // Keep at most the latest hint and the next historical generation.
            let hint = m.waiting.as_ref().map(|(g, _)| *g);
            self.requests.retain(|_, p| match p.kind {
                Request::Certificate(j, g) if i == j => Some(g) == hint || Some(g) == need,
                _ => true,
            });
            for id in [hint, need].into_iter().flatten() {
                if !m.certs.contains_key(&id) {
                    let name = cert::name(&self.root, &m.role, id)?;
                    self.requests.entry(name).or_insert(Pending {
                        kind: Request::Certificate(i, id),
                        retry: Instant::now(),
                        sent: false,
                    });
                }
            }
            if let (Some(seq), Some(id)) = (next, need)
                && m.certs.contains_key(&id)
            {
                let name = packet::publication_name(&m.name, &self.group, self.boot, seq)?;
                self.requests.entry(name).or_insert(Pending {
                    kind: Request::Object(i, seq),
                    retry: Instant::now(),
                    sent: false,
                });
            }
        }
        Ok(())
    }

    fn receive(&mut self, wire: &[u8]) -> Result<()> {
        let (name, _) = stream::hints(wire)?;
        let Some(p) = self.requests.get(&name) else {
            return Ok(());
        };
        match p.kind {
            Request::Certificate(i, id) => {
                let m = &self.members[i];
                let issued = cert::verify(wire, &self.root, &m.role, id, &self.anchor, now())?;
                if m.certs
                    .values()
                    .any(|c| c.pin(now()).ok() == issued.pin(now()).ok())
                {
                    return Err("generation reused a key".into());
                }
                self.save(&name, wire)?;
                let peer = &mut self.members[i];
                peer.certs.insert(id, issued);
                self.requests.remove(&name);
                if peer.waiting.as_ref().is_some_and(|(g, _)| *g == id)
                    && let Some((_, data)) = peer.waiting.take()
                {
                    self.observe(i, id, data)?;
                }
            }
            Request::Object(i, seq) => {
                if self.drop_next {
                    self.drop_next = false;
                    self.dropped += 1;
                    return Ok(());
                }
                let m = &self.members[i];
                let id = slot(seq, self.span)?;
                let key = cert::key(&self.root, &m.role, id)?;
                let pin = m.certs.get(&id).ok_or("missing certificate")?.pin(now())?;
                packet::verify_data(wire, &name, &key, pin)?;
                self.save(&name, wire)?;
                self.state.commit(&m.name, seq, wire, false)?;
                self.requests.remove(&name);
            }
        }
        Ok(())
    }

    async fn tick(&mut self, tx: &mut OwnedWriteHalf) -> Result<()> {
        if self.running && Instant::now() >= self.next {
            self.publish()?;
        }
        if self.produced > 0
            && let Some(own) = &self.key.cert
            && let Some(v) = self.engine.poll()?
        {
            own.pin(now())?;
            let key = cert::key(&self.root, &self.members[self.me].role, self.key.id)?;
            let d = packet::sign_data(&self.prefix, &key, &v, self.key.seed.as_ref(), 1000)?;
            tx.write_all(&stream::announcement(&self.prefix, &d)?)
                .await?;
            self.announcements += 1;
        }
        self.plan()?;
        for (name, p) in &mut self.requests {
            if Instant::now() >= p.retry {
                tx.write_all(&packet::interest(name, 1100)?).await?;
                if p.sent {
                    self.retries += 1;
                }
                p.sent = true;
                p.retry = Instant::now() + Duration::from_millis(700);
            }
        }
        Ok(())
    }

    async fn frame(
        &mut self,
        wire: Bytes,
        token: Option<Bytes>,
        tx: &mut OwnedWriteHalf,
    ) -> Result<()> {
        if wire.first() == Some(&5) {
            if let Some(name) = packet::exact_interest_name(&wire) {
                match fs::read(self.path(&name)) {
                    Ok(data) => {
                        unix::reply(tx, token, &data).await?;
                        self.served += 1;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            } else if self.hear(&wire).is_err() {
                self.rejected += 1;
            }
        } else if wire.first() == Some(&6)
            && let Err(e) = self.receive(&wire)
        {
            if e.is::<io::Error>() {
                return Err(e);
            }
            self.rejected += 1;
        }
        Ok(())
    }

    fn report(&self) -> Result<()> {
        let mut all = BTreeMap::new();
        for (i, m) in self.members.iter().enumerate() {
            let (advertised, delivered, digest) = self.state.status(&m.name)?;
            let certs = if i == self.me {
                slot(self.produced.max(1), self.span)?
            } else {
                m.certs.len() as u64
            };
            all.insert(&m.role,json!({"advertised":advertised,"delivered":delivered,"digest":digest,"certificates":certs}));
        }
        emit(
            json!({"status":all,"announcementCount":self.announcements,"received":self.received,
            "standby":self.reserve.values().filter(|k|k.cert.is_some()).count(),"dropped":self.dropped,
            "pending":self.requests.len(),"rejected":self.rejected,"served":self.served,"retries":self.retries}),
        )
    }
}

enum Event {
    Control(String),
    Frame(Bytes, Option<Bytes>),
    Disconnected,
    End,
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 8 {
        return Err("expected SOCKET ROOT ROLES ROLE BOOT SPAN PERIOD_MS AUTHORITY_PIN".into());
    }
    let path = Path::new(&args[0]);
    let (mut input, mut output) = UnixStream::connect(path).await?.into_split();
    let mut peer = Peer::open(path, &args[1..])?;
    let (sender, mut inbox) = mpsc::channel(256);
    let control = sender.clone();
    std::thread::spawn(move || {
        for line in io::stdin()
            .lock()
            .lines()
            .map_while(std::result::Result::ok)
        {
            if line.len() > 20000 || control.blocking_send(Event::Control(line)).is_err() {
                break;
            }
        }
        let _ = control.blocking_send(Event::End);
    });
    // The receive task owns the stream so a timer cannot cancel a partial frame.
    tokio::spawn(async move {
        while let Ok((wire, token)) = unix::read_frame(&mut input).await {
            if sender.send(Event::Frame(wire, token)).await.is_err() {
                return;
            }
        }
        let _ = sender.send(Event::Disconnected).await;
    });
    loop {
        match timeout(Duration::from_millis(10), inbox.recv()).await {
            Ok(Some(Event::Control(cmd))) => match cmd.as_str() {
                "start" => {
                    peer.running = true;
                    peer.next = Instant::now();
                }
                "pause" => peer.running = false,
                "prepare" => peer.prepare()?,
                "drop-next" => peer.drop_next = true,
                "status" => peer.report()?,
                "stop" => break,
                _ => {
                    let (id, wire) = cmd
                        .strip_prefix("cert ")
                        .and_then(|s| s.split_once(' '))
                        .ok_or("unknown command")?;
                    peer.install(id.parse()?, &hex::decode(wire)?)?;
                }
            },
            Ok(Some(Event::Frame(wire, token))) => peer.frame(wire, token, &mut output).await?,
            Ok(Some(Event::Disconnected)) => return Err("NDNd disconnected".into()),
            Ok(Some(Event::End) | None) => break,
            Err(_) => {}
        }
        peer.tick(&mut output).await?;
    }
    Ok(())
}
fn main() -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run())
}
