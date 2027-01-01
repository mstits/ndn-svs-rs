//! Local archive of signed NDN Data packets. SQLite handles atomic commits and
//! recovery. Only the encrypted vector pages of nearby clusters need a scan.
use super::*;
mod lexical;
use hmac::{Hmac, Mac};
pub(crate) use lexical::Query;
use model2vec_rs::model::StaticModel;
use rayon::prelude::*;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{cmp::Reverse, collections::BinaryHeap, time::Duration};

const WIDTH: usize = 256;
const PAGE: usize = 256;
const LISTS: usize = 128;
const PROBES: usize = 12;
const KEEP: usize = 48;
const FORMAT: &[u8] = b"ndn-local-index-v2/potion-base-8M/bf8b0566";
const DB: &str = "archive.sqlite3";
const ERROR: &str = "archive storage unavailable or corrupt";
type Vector = [i8; WIDTH];

#[derive(Serialize, Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IndexStats {
    pub records: i64,
    pub pages: i64,
    pub clusters: usize,
    pub bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub topic: String,
    pub text: String,
}

struct Keys {
    lexical: bool,
    cipher: Zeroizing<[u8; 32]>,
    lookup: Zeroizing<[u8; 32]>,
}

impl Keys {
    fn seal(&self, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        protection::seal(self.cipher.as_ref(), aad, data)
    }
    fn open(&self, aad: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !(28..=1024 * 1024).contains(&data.len()) {
            return Err(ERROR);
        }
        protection::open(self.cipher.as_ref(), aad, data)
    }
    fn tag(&self, kind: &[u8], value: &str) -> [u8; 48] {
        let mut mac = <Hmac<sha2::Sha384> as Mac>::new_from_slice(self.lookup.as_ref())
            .expect("fixed key length");
        mac.update(kind);
        mac.update(value.as_bytes());
        mac.finalize().into_bytes().into()
    }
}

pub(super) fn db(path: &Path, write: bool) -> Result<Connection> {
    let meta = path.symlink_metadata().map_err(|_| ERROR)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err("insecure archive file");
    }
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    // macOS temporary profiles often live under /var -> /private/var.
    // Resolve the parent while keeping SQLite's no-follow check on the file itself.
    let real = path
        .parent()
        .ok_or(ERROR)?
        .canonicalize()
        .map_err(|_| ERROR)?
        .join(path.file_name().ok_or(ERROR)?);
    let conn = Connection::open_with_flags(
        real,
        flags | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| ERROR)?;
    conn.busy_timeout(Duration::from_secs(10))
        .map_err(|_| ERROR)?;
    conn.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-98304;",
    )
    .map_err(|_| ERROR)?;
    Ok(conn)
}

fn keys(conn: &Connection, agent: &Agent) -> Result<Keys> {
    let (wrapped, lexical): (Vec<u8>, bool) = conn
        .query_row(
            "SELECT value, name='keys-terms-v1' FROM meta
             WHERE name IN ('keys','keys-terms-v1') ORDER BY name DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| ERROR)?;
    if wrapped.len() > 8192 {
        return Err(ERROR);
    }
    let raw = protection::identity(&agent.dir)?.unwrap(agent.index_format(), &wrapped)?;
    let format = agent.index_format();
    if raw.len() != 64 + format.len() + 64
        || &raw[64..64 + format.len()] != format
        || &raw[64 + format.len()..] != agent.config.public_key.as_bytes()
    {
        return Err("incompatible archive");
    }
    Ok(Keys {
        lexical,
        cipher: Zeroizing::new(raw[..32].try_into().map_err(|_| ERROR)?),
        lookup: Zeroizing::new(raw[32..64].try_into().map_err(|_| ERROR)?),
    })
}

fn quantize(values: &[f32]) -> Result<Vector> {
    if values.len() != WIDTH {
        return Err("embedding dimension mismatch");
    }
    let max = values.iter().fold(1e-8f32, |m, v| m.max(v.abs()));
    let mut out = [0; WIDTH];
    for (x, v) in out.iter_mut().zip(values) {
        *x = (v * 127. / max).round() as i8;
    }
    // A zero page slot is a tombstone, including for an empty embedding.
    Ok(out)
}
fn dot(a: &Vector, b: &[i8]) -> i32 {
    a.iter()
        .zip(b)
        .map(|(&x, &y)| i32::from(x) * i32::from(y))
        .sum()
}
fn norm(v: &[i8]) -> f32 {
    (v.iter().map(|&x| i32::from(x) * i32::from(x)).sum::<i32>() as f32)
        .sqrt()
        .max(1.)
}
fn closest(centers: &[Vector], norms: &[f32], v: &Vector) -> i64 {
    centers
        .iter()
        .enumerate()
        .max_by_key(|(i, c)| (dot(v, *c) as f32 * 1024. / norms[*i]) as i32)
        .map_or(-1, |(i, _)| i as i64)
}

// Learn spherical centroids once. Early unclustered pages are always probed.
fn train(sample: &[Vector]) -> Vec<Vector> {
    let mut centers: Vec<Vector> = (0..LISTS)
        .map(|i| sample[i * sample.len() / LISTS])
        .collect();
    for _ in 0..4 {
        let norms: Vec<_> = centers.iter().map(|v| norm(v)).collect();
        let assignments: Vec<_> = sample
            .par_iter()
            .map(|v| closest(&centers, &norms, v) as usize)
            .collect();
        let mut sums = vec![[0f32; WIDTH]; LISTS];
        for (v, idx) in sample.iter().zip(assignments) {
            let scale = 1. / norm(v);
            for (s, &x) in sums[idx].iter_mut().zip(v) {
                *s += scale * f32::from(x);
            }
        }
        for (c, s) in centers.iter_mut().zip(sums) {
            if s.iter().any(|x| *x != 0.) {
                *c = quantize(&s).expect("fixed dimension");
            }
        }
    }
    centers
}

fn centers(conn: &Connection, k: &Keys) -> Result<Vec<Vector>> {
    let raw: Vec<u8> = conn
        .query_row("SELECT value FROM meta WHERE name='centers'", [], |r| {
            r.get(0)
        })
        .map_err(|_| ERROR)?;
    let data = k.open(b"centers", &raw)?;
    if !data.is_empty() && data.len() != LISTS * WIDTH {
        return Err(ERROR);
    }
    Ok(bytemuck::cast_slice::<u8, i8>(&data)
        .chunks_exact(WIDTH)
        .map(|c| c.try_into().expect("fixed dimension"))
        .collect())
}

fn page_aad(page: i64, bucket: i64, used: usize) -> String {
    format!("vectors/{page}/{bucket}/{used}")
}
fn check_page(
    k: &Keys,
    page: i64,
    bucket: i64,
    used: usize,
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = k.open(page_aad(page, bucket, used).as_bytes(), raw)?;
    if used == 0 || used > PAGE || bytes.len() != used * WIDTH {
        return Err(ERROR);
    }
    Ok(bytes)
}

struct CipherPage {
    id: i64,
    bucket: i64,
    used: usize,
    bytes: Vec<u8>,
}

type Best = BinaryHeap<Reverse<(i32, i64)>>;

fn consider(best: &mut Best, candidate: Reverse<(i32, i64)>) {
    if best.len() < KEEP || best.peek().is_some_and(|min| candidate < *min) {
        best.push(candidate);
        if best.len() > KEEP {
            best.pop();
        }
    }
}

// Decrypt in parallel outside the SQL connection. Limit memory to 128 encrypted
// pages plus one clear page per worker. Merge only each worker's best candidates.
fn scan(pages: &mut Vec<CipherPage>, k: &Keys, v: &Vector, best: &mut Best) -> Result<()> {
    let hits = pages
        .par_chunks(8)
        .map(|group| {
            let mut local = Best::new();
            for page in group {
                let bytes = check_page(k, page.id, page.bucket, page.used, &page.bytes)?;
                let base = page
                    .id
                    .checked_mul(PAGE as i64)
                    .filter(|n| *n > 0)
                    .ok_or(ERROR)?;
                for (n, x) in bytemuck::cast_slice::<u8, i8>(&bytes)
                    .chunks_exact(WIDTH)
                    .enumerate()
                {
                    let d = dot(v, x);
                    if d > 0 {
                        let score = (d as f32 * 1024. / norm(x)) as i32;
                        consider(&mut local, Reverse((score, base + n as i64)));
                    }
                }
            }
            Ok(local)
        })
        .collect::<Result<Vec<_>>>()?;
    for chunk in hits {
        for candidate in chunk {
            consider(best, candidate);
        }
    }
    pages.clear();
    Ok(())
}

struct Record {
    id: String,
    topic: String,
    text: String,
    wire: Vec<u8>,
    vector: Vector,
}

impl Agent {
    fn db_name(&self) -> &'static str {
        if self.shared {
            "contributions.sqlite3"
        } else {
            DB
        }
    }
    fn index_format(&self) -> &'static [u8] {
        if self.shared {
            b"ndn-shared-index-v2/potion-base-8M/bf8b0566"
        } else {
            FORMAT
        }
    }
    pub fn has_index(&self) -> Result<bool> {
        self.dir
            .join(self.db_name())
            .try_exists()
            .map_err(|_| ERROR)
    }

    /// Create the database beside the protected vault. Never overwrite an existing index.
    pub fn init_index(&self) -> Result<IndexStats> {
        self.embeddings()?
            .ok_or("enable semantic search before indexing")?;
        let folder = File::open(&self.dir).map_err(|_| ERROR)?;
        folder.lock().map_err(|_| ERROR)?;
        if !self.has_index()? {
            let key = protection::identity(&self.dir)?;
            let mut material = Zeroizing::new(vec![0u8; 64]);
            getrandom::fill(&mut material).map_err(|_| "no local entropy")?;
            material.extend_from_slice(self.index_format());
            material.extend_from_slice(self.config.public_key.as_bytes());
            let wrapped = key
                .wrap(self.index_format(), &material)
                .map_err(|_| ERROR)?;
            let tmp = self.dir.join("archive.next");
            if tmp.try_exists().map_err(|_| ERROR)? {
                fs::remove_file(&tmp).map_err(|_| ERROR)?;
            }
            private_file(&tmp, &[])?;
            {
                let conn = db(&tmp, true)?;
                conn.execute_batch("BEGIN IMMEDIATE;
                  CREATE TABLE meta(name TEXT PRIMARY KEY, value BLOB NOT NULL);
                  CREATE TABLE docs(slot INTEGER PRIMARY KEY, tag BLOB UNIQUE NOT NULL, title BLOB NOT NULL, data BLOB NOT NULL);
                  CREATE INDEX titles ON docs(title);
                  CREATE TABLE pages(id INTEGER PRIMARY KEY, bucket INTEGER NOT NULL, used INTEGER NOT NULL, data BLOB NOT NULL);
                  CREATE INDEX clusters ON pages(bucket,id);").map_err(|_| ERROR)?;
                lexical::create(&conn)?;
                conn.execute("INSERT INTO meta VALUES ('keys-terms-v1',?1)", [wrapped])
                    .map_err(|_| ERROR)?;
                let k = keys(&conn, self)?;
                conn.execute(
                    "INSERT INTO meta VALUES ('centers',?1)",
                    [k.seal(b"centers", &[])?],
                )
                .map_err(|_| ERROR)?;
                conn.execute_batch("COMMIT").map_err(|_| ERROR)?;
            }
            fs::rename(tmp, self.dir.join(self.db_name()))
                .and_then(|_| folder.sync_all())
                .map_err(|_| ERROR)?;
        }
        self.index_stats()
    }

    /// Upgrade a vector-only archive in one transaction. Older writers cannot
    /// open the renamed key row and therefore cannot stale the new postings.
    pub fn index_terms(&self, shared: bool) -> Result<IndexStats> {
        let mut profile = Self::open(&self.dir)?;
        profile.shared = shared;
        let folder = File::open(&profile.dir).map_err(|_| ERROR)?;
        folder.lock().map_err(|_| ERROR)?;
        let mut conn = db(&profile.dir.join(profile.db_name()), true)?;
        let tx = conn.transaction().map_err(|_| ERROR)?;
        let k = keys(&tx, &profile)?;
        if !k.lexical {
            lexical::create(&tx)?;
            let mut batch = lexical::Batch::default();
            let mut docs = tx
                .prepare("SELECT slot,data FROM docs ORDER BY slot")
                .map_err(|_| ERROR)?;
            let mut rows = docs.query([]).map_err(|_| ERROR)?;
            let mut pending = 0;
            while let Some(row) = rows.next().map_err(|_| ERROR)? {
                let slot = row.get(0).map_err(|_| ERROR)?;
                let hit = profile.archive_hit(
                    &k,
                    slot,
                    row.get_ref(1)
                        .map_err(|_| ERROR)?
                        .as_blob()
                        .map_err(|_| ERROR)?,
                )?;
                batch.add(&k, slot, &hit.topic, &hit.untrusted_text);
                pending += 1;
                if pending == 1024 {
                    std::mem::take(&mut batch).apply(&tx, &k, false)?;
                    pending = 0;
                }
            }
            batch.apply(&tx, &k, false)?;
            tx.execute("UPDATE meta SET name='keys-terms-v1' WHERE name='keys'", [])
                .map_err(|_| ERROR)?;
        }
        tx.commit().map_err(|_| ERROR)?;
        profile.index_stats()
    }

    pub fn index_stats(&self) -> Result<IndexStats> {
        let path = self.dir.join(self.db_name());
        let conn = db(&path, false)?;
        let k = keys(&conn, self)?;
        let (records, pages) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM docs),(SELECT count(*) FROM pages)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| ERROR)?;
        Ok(IndexStats {
            records,
            pages,
            clusters: centers(&conn, &k)?.len(),
            bytes: path.metadata().map_err(|_| ERROR)?.len(),
        })
    }

    fn build_record(&self, model: &StaticModel, e: &Entry) -> Result<Record> {
        let note = memory::Note {
            topic: e.topic.clone(),
            untrusted_text: e.text.clone(),
        };
        note.check()?;
        let id = note.digest(&self.prefix(&self.config.name))?;
        let wire = self.seal(&format!("memory/{id}"), &note, 60000)?;
        let vector = quantize(&model.encode_single(&format!("{}. {}", e.topic, e.text)))?;
        Ok(Record {
            id,
            topic: e.topic.to_ascii_lowercase(),
            text: e.text.clone(),
            wire,
            vector,
        })
    }

    /// Append one atomic, bounded set of local notes. Idempotent by signed memory ID.
    pub fn archive(&self, entries: &[Entry]) -> Result<usize> {
        if entries.is_empty() || entries.len() > 8192 {
            return Err("expected 1 to 8192 entries");
        }
        let model = self.embeddings()?.ok_or("embedding model required")?;
        let records: Vec<Record> = entries
            .par_iter()
            .map(|e| self.build_record(&model, e))
            .collect::<Result<_>>()?;
        let folder = File::open(&self.dir).map_err(|_| ERROR)?;
        folder.lock().map_err(|_| ERROR)?;
        let active = if self.shared {
            State::default()
        } else {
            self.state()?
        };
        let mut conn = db(&self.dir.join(self.db_name()), true)?;
        let tx = conn.transaction().map_err(|_| ERROR)?;
        let k = keys(&tx, self)?;
        let mut c = centers(&tx, &k)?;
        if c.is_empty() {
            let mut sample: Vec<_> = records.iter().take(4096).map(|r| r.vector).collect();
            if sample.len() < 2048 {
                let mut q = tx
                    .prepare("SELECT id,used,data FROM pages WHERE bucket=-1 ORDER BY id LIMIT 32")
                    .map_err(|_| ERROR)?;
                let mut rows = q.query([]).map_err(|_| ERROR)?;
                while let Some(row) = rows.next().map_err(|_| ERROR)? {
                    let v = check_page(
                        &k,
                        row.get(0).map_err(|_| ERROR)?,
                        -1,
                        row.get::<_, u32>(1).map_err(|_| ERROR)? as usize,
                        &row.get::<_, Vec<u8>>(2).map_err(|_| ERROR)?,
                    )?;
                    sample.extend(
                        bytemuck::cast_slice::<u8, i8>(&v)
                            .chunks_exact(WIDTH)
                            .map(|s| Vector::try_from(s).expect("fixed dimension")),
                    );
                    if sample.len() >= 4096 {
                        break;
                    }
                }
            }
            if sample.len() >= 2048 {
                c = train(&sample);
                tx.execute(
                    "UPDATE meta SET value=?1 WHERE name='centers'",
                    [k.seal(b"centers", bytemuck::cast_slice(c.as_flattened()))?],
                )
                .map_err(|_| ERROR)?;
            }
        }
        let norms: Vec<_> = c.iter().map(|v| norm(v)).collect();
        let assignments: Vec<_> = records
            .par_iter()
            .map(|r| closest(&c, &norms, &r.vector))
            .collect();
        let mut groups = BTreeMap::<i64, Vec<Record>>::new();
        for (r, b) in records.into_iter().zip(assignments) {
            if !active.items.contains_key(&r.id) {
                groups.entry(b).or_default().push(r);
            }
        }
        let mut added = 0;
        let mut terms = lexical::Batch::default();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO docs(slot,tag,title,data) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(tag) DO NOTHING",
                )
                .map_err(|_| ERROR)?;
            let mut alloc = tx
                .prepare("INSERT INTO pages(bucket,used,data) VALUES(?1,0,x'')")
                .map_err(|_| ERROR)?;
            let mut save = tx
                .prepare("UPDATE pages SET used=?1,data=?2 WHERE id=?3")
                .map_err(|_| ERROR)?;
            for (b, group) in groups {
                let old = tx
                    .query_row(
                        "SELECT id,used,data FROM pages WHERE bucket=?1 AND used<256
                   ORDER BY id DESC LIMIT 1",
                        [b],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, u32>(1)? as usize,
                                r.get::<_, Vec<u8>>(2)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|_| ERROR)?;
                let (mut page, mut vectors) = if let Some((p, n, raw)) = old {
                    (p, check_page(&k, p, b, n, &raw)?)
                } else {
                    (0, Zeroizing::new(Vec::new()))
                };
                let mut dirty = false;
                for r in group {
                    if page == 0 {
                        alloc.execute([b]).map_err(|_| ERROR)?;
                        page = tx.last_insert_rowid();
                    }
                    let slot = page * PAGE as i64 + (vectors.len() / WIDTH) as i64;
                    let mut data = hex::decode(&r.id).map_err(|_| ERROR)?;
                    data.extend_from_slice(&r.wire);
                    let count = insert
                        .execute(params![
                            slot,
                            k.tag(b"id", &r.id).as_slice(),
                            k.tag(b"title", &r.topic).as_slice(),
                            k.seal(format!("doc/{slot}").as_bytes(), &data)?
                        ])
                        .map_err(|_| ERROR)?;
                    if count == 0 {
                        continue;
                    }
                    if k.lexical {
                        terms.add(&k, slot, &r.topic, &r.text);
                    }
                    added += 1;
                    dirty = true;
                    vectors.extend_from_slice(bytemuck::cast_slice(&r.vector));
                    if vectors.len() == PAGE * WIDTH {
                        save.execute(params![
                            PAGE as i64,
                            k.seal(page_aad(page, b, PAGE).as_bytes(), &vectors)?,
                            page
                        ])
                        .map_err(|_| ERROR)?;
                        page = 0;
                        dirty = false;
                        vectors.clear();
                    }
                }
                if dirty {
                    let used = vectors.len() / WIDTH;
                    save.execute(params![
                        used as i64,
                        k.seal(page_aad(page, b, used).as_bytes(), &vectors)?,
                        page
                    ])
                    .map_err(|_| ERROR)?;
                } else if page != 0 && vectors.is_empty() {
                    tx.execute("DELETE FROM pages WHERE id=?1", [page])
                        .map_err(|_| ERROR)?;
                }
            }
        }
        terms.apply(&tx, &k, false)?;
        tx.commit().map_err(|_| ERROR)?;
        Ok(added)
    }

    fn archive_hit(&self, k: &Keys, slot: i64, raw: &[u8]) -> Result<Hit> {
        let data = k.open(format!("doc/{slot}").as_bytes(), raw)?;
        let (id, wire) = data.split_at_checked(32).ok_or(ERROR)?;
        self.hit(
            &hex::encode(id),
            &memory::Item {
                owner: self.config.name.clone(),
                wire: hex::encode(wire),
                receipt: None,
                private: None,
            },
        )
    }
    pub(crate) fn archived(&self, id: &str) -> Result<Option<Hit>> {
        if !self.has_index()? {
            return Ok(None);
        }
        let conn = db(&self.dir.join(self.db_name()), false)?;
        let k = keys(&conn, self)?;
        let row = conn
            .query_row(
                "SELECT slot,data FROM docs WHERE tag=?1",
                [k.tag(b"id", id).as_slice()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|_| ERROR)?;
        let Some((slot, raw)) = row else {
            return Ok(None);
        };
        let hit = self.archive_hit(&k, slot, &raw)?;
        if hit.id != id {
            return Err(ERROR);
        }
        Ok(Some(hit))
    }
    pub(crate) fn forget_archived(&self, id: &str) -> Result<()> {
        let folder = File::open(&self.dir).map_err(|_| ERROR)?;
        folder.lock().map_err(|_| ERROR)?;
        let mut conn = db(&self.dir.join(self.db_name()), true)?;
        let tx = conn.transaction().map_err(|_| ERROR)?;
        let k = keys(&tx, self)?;
        let slot: i64 = tx
            .query_row(
                "SELECT slot FROM docs WHERE tag=?1",
                [k.tag(b"id", id).as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| "memory not found")?;
        let page = slot / PAGE as i64;
        let at = (slot % PAGE as i64) as usize * WIDTH;
        let (bucket, n, raw) = tx
            .query_row(
                "SELECT bucket,used,data FROM pages WHERE id=?1",
                [page],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get::<_, u32>(1)? as usize,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .map_err(|_| ERROR)?;
        let mut v = check_page(&k, page, bucket, n, &raw)?;
        v.get_mut(at..at + WIDTH).ok_or(ERROR)?.fill(0);
        tx.execute(
            "UPDATE pages SET data=?1 WHERE id=?2",
            params![k.seal(page_aad(page, bucket, n).as_bytes(), &v)?, page],
        )
        .map_err(|_| ERROR)?;
        if k.lexical {
            let data: Vec<u8> = tx
                .query_row("SELECT data FROM docs WHERE slot=?1", [slot], |row| {
                    row.get(0)
                })
                .map_err(|_| ERROR)?;
            let hit = self.archive_hit(&k, slot, &data)?;
            if hit.id != id {
                return Err(ERROR);
            }
            let mut terms = lexical::Batch::default();
            terms.add(&k, slot, &hit.topic, &hit.untrusted_text);
            terms.apply(&tx, &k, true)?;
        }
        tx.execute("DELETE FROM docs WHERE slot=?1", [slot])
            .map_err(|_| ERROR)?;
        tx.commit().map_err(|_| ERROR)
    }

    pub(crate) fn candidates(&self, query: &str, vector: &[f32]) -> Result<(Vec<Hit>, Query)> {
        let mut conn = db(&self.dir.join(self.db_name()), false)?;
        let tx = conn.transaction().map_err(|_| ERROR)?;
        let k = keys(&tx, self)?;
        let mut slots = std::collections::BTreeSet::<i64>::new();
        let mut q = tx
            .prepare("SELECT slot FROM docs WHERE title=?1 LIMIT 16")
            .map_err(|_| ERROR)?;
        for row in q
            .query_map(
                [k.tag(b"title", &query.to_ascii_lowercase()).as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|_| ERROR)?
        {
            slots.insert(row.map_err(|_| ERROR)?);
        }
        let v = quantize(vector)?;
        let centers = centers(&tx, &k)?;
        let mut order: Vec<_> = centers
            .iter()
            .enumerate()
            .map(|(i, c)| ((dot(&v, c) as f32 * 1024. / norm(c)) as i32, i as i64))
            .collect();
        order.sort_unstable_by(|a, b| b.cmp(a));
        let mut best = BinaryHeap::new();
        let mut select = tx
            .prepare("SELECT id,used,data FROM pages WHERE bucket=?1")
            .map_err(|_| ERROR)?;
        let mut pages = Vec::with_capacity(128);
        // Widen a weak first pass before deciding there is no match.
        let strong = (norm(&v) * 1024. * (semantic::MIN_SIM + 0.02)) as i32;
        for (probe, bucket) in std::iter::once(-1)
            .chain(order.iter().map(|x| x.1))
            .enumerate()
        {
            if probe == PROBES + 1 {
                scan(&mut pages, &k, &v, &mut best)?;
                if !slots.is_empty() || best.iter().any(|Reverse((score, _))| *score >= strong) {
                    break;
                }
            }
            let mut rows = select.query([bucket]).map_err(|_| ERROR)?;
            while let Some(r) = rows.next().map_err(|_| ERROR)? {
                let data = r
                    .get_ref(2)
                    .map_err(|_| ERROR)?
                    .as_blob()
                    .map_err(|_| ERROR)?;
                if data.len() > WIDTH * PAGE + 28 {
                    return Err(ERROR);
                }
                pages.push(CipherPage {
                    id: r.get(0).map_err(|_| ERROR)?,
                    bucket,
                    used: r.get::<_, u32>(1).map_err(|_| ERROR)? as usize,
                    bytes: data.to_owned(),
                });
                if pages.len() == 128 {
                    scan(&mut pages, &k, &v, &mut best)?;
                }
            }
        }
        scan(&mut pages, &k, &v, &mut best)?;
        slots.extend(best.into_iter().map(|Reverse((_, slot))| slot));
        let plan = Query::candidates(&tx, &k, query, &mut slots)?;
        let mut get = tx
            .prepare("SELECT data FROM docs WHERE slot=?1")
            .map_err(|_| ERROR)?;
        let hits = slots
            .into_iter()
            .map(|slot| {
                let raw: Vec<u8> = get.query_row([slot], |r| r.get(0)).map_err(|_| ERROR)?;
                self.archive_hit(&k, slot, &raw)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((hits, plan))
    }
}
