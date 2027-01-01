//! Persistent term candidates. Each encrypted block covers one stem in a range
//! of slots. A database observer sees block sizes and equality, not raw terms.
use super::*;
use rust_stemmers::{Algorithm, Stemmer};
use std::collections::{BTreeSet, HashMap};

const BLOCK: i64 = 8192;
const MIN_DOCUMENTS: i64 = 256;
const MAX_POSTINGS: usize = 500_000;
const MAX_TERMS: usize = 32;
const ROW: usize = 6;
type Tag = [u8; 48];

pub(super) fn create(tx: &Connection) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE terms(tag BLOB NOT NULL, block INTEGER NOT NULL, data BLOB NOT NULL,
         PRIMARY KEY(tag,block)) WITHOUT ROWID;",
    )
    .map_err(|_| ERROR)
}

fn words(text: &str, query: bool) -> impl Iterator<Item = String> + '_ {
    let stemmer = Stemmer::create(Algorithm::English);
    text.split(|ch: char| !ch.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .filter(move |word| !query || !semantic::is_noise(word))
        .map(move |lower| {
            if lower.bytes().all(|b| b.is_ascii_alphabetic()) {
                stemmer.stem(&lower).into_owned()
            } else {
                lower
            }
        })
}

fn tokens(topic: &str, text: &str) -> impl Iterator<Item = String> {
    words(topic, false).chain(words(text, false))
}

#[derive(Default)]
pub(super) struct Batch(BTreeMap<(Tag, i64), Vec<[u16; 3]>>);

fn aad(tag: &Tag, block: i64) -> Vec<u8> {
    [
        b"lexical/v1/".as_slice(),
        tag.as_slice(),
        &block.to_be_bytes(),
    ]
    .concat()
}

fn unpack(k: &Keys, tag: &Tag, block: i64, data: &[u8]) -> Result<Vec<[u16; 3]>> {
    if !(1..=BLOCK as usize * ROW).contains(&data.len().saturating_sub(28))
        || !(0..=i64::MAX / BLOCK).contains(&block)
    {
        return Err(ERROR);
    }
    let plain = k.open(&aad(tag, block), data)?;
    if plain.len() % ROW != 0 {
        return Err(ERROR);
    }
    let mut rows = Vec::with_capacity(plain.len() / ROW);
    let mut prev = None;
    for r in plain.as_chunks::<ROW>().0 {
        let [slot, tf, len] = [0, 2, 4].map(|i| u16::from_be_bytes([r[i], r[i + 1]]));
        if i64::from(slot) >= BLOCK || tf == 0 || tf > len || prev.is_some_and(|old| old >= slot) {
            return Err(ERROR);
        }
        prev = Some(slot);
        rows.push([slot, tf, len]);
    }
    Ok(rows)
}

impl Batch {
    pub(super) fn add(&mut self, k: &Keys, slot: i64, topic: &str, text: &str) {
        let mut counts = HashMap::new();
        let mut len = 0u16;
        // A validated note is at most 3,096 bytes before tokenization.
        for word in tokens(topic, text) {
            *counts.entry(word).or_insert(0u16) += 1;
            len += 1;
        }
        for (word, tf) in counts {
            self.0
                .entry((k.tag(b"stem/v1/", &word), slot / BLOCK))
                .or_default()
                .push([(slot % BLOCK) as u16, tf, len]);
        }
    }

    pub(super) fn apply(self, tx: &Connection, k: &Keys, remove: bool) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        let mut select = tx
            .prepare("SELECT data FROM terms WHERE tag=?1 AND block=?2")
            .map_err(|_| ERROR)?;
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO terms VALUES (?1,?2,?3)")
            .map_err(|_| ERROR)?;
        let mut delete = tx
            .prepare("DELETE FROM terms WHERE tag=?1 AND block=?2")
            .map_err(|_| ERROR)?;
        for ((tag, block), mut changes) in self.0 {
            let existing: Option<Vec<u8>> = select
                .query_row(params![tag.as_slice(), block], |r| r.get(0))
                .optional()
                .map_err(|_| ERROR)?;
            let mut rows = match existing {
                Some(raw) => unpack(k, &tag, block, &raw)?,
                None => vec![],
            };
            if remove {
                for record in changes {
                    let i = rows.binary_search(&record).map_err(|_| ERROR)?;
                    rows.remove(i);
                }
            } else {
                rows.append(&mut changes);
                rows.sort_unstable();
                if rows.windows(2).any(|w| w[0][0] == w[1][0]) {
                    return Err(ERROR);
                }
            }
            if rows.is_empty() {
                delete
                    .execute(params![tag.as_slice(), block])
                    .map_err(|_| ERROR)?;
            } else {
                let bytes = Zeroizing::new(
                    rows.iter()
                        .flatten()
                        .flat_map(|n| n.to_be_bytes())
                        .collect::<Vec<_>>(),
                );
                put.execute(params![
                    tag.as_slice(),
                    block,
                    k.seal(&aad(&tag, block), &bytes)?
                ])
                .map_err(|_| ERROR)?;
            }
        }
        Ok(())
    }
}

fn saturation(tf: f32, len: f32) -> f32 {
    // A fixed 120-token pivot makes scores stable as short batches arrive.
    tf * 2.2 / (tf + 1.2 * (0.35 + 0.65 * len / 120.))
}

#[derive(Default)]
pub(crate) struct Query {
    weights: BTreeMap<String, f32>,
    ordered: Vec<String>,
    total: f32,
}

impl Query {
    pub(super) fn candidates(
        tx: &Connection,
        k: &Keys,
        query: &str,
        slots: &mut BTreeSet<i64>,
    ) -> Result<Self> {
        let mut plan = Self::default();
        if !k.lexical {
            return Ok(plan);
        }
        let n: i64 = tx
            .query_row("SELECT count(*) FROM docs", [], |r| r.get(0))
            .map_err(|_| ERROR)?;
        if n < MIN_DOCUMENTS {
            return Ok(plan);
        }
        let mut count = tx
            .prepare("SELECT coalesce(sum(length(data)-28),0) FROM terms WHERE tag=?1")
            .map_err(|_| ERROR)?;
        let mut select = tx
            .prepare("SELECT block,data FROM terms WHERE tag=?1 ORDER BY block")
            .map_err(|_| ERROR)?;
        let mut scores = HashMap::<i64, f32>::new();
        let mut remaining = MAX_POSTINGS;
        let mut seen = BTreeSet::new();
        let ordered: Vec<_> = words(query, true).collect();
        for term in &ordered {
            if !seen.insert(term) {
                continue;
            }
            if plan.weights.len() == MAX_TERMS {
                break;
            }
            let tag = k.tag(b"stem/v1/", term);
            let size: i64 = count
                .query_row([tag.as_slice()], |r| r.get(0))
                .map_err(|_| ERROR)?;
            let size = usize::try_from(size).map_err(|_| ERROR)?;
            if !size.is_multiple_of(ROW) {
                return Err(ERROR);
            }
            let df = size / ROW;
            let weight = ((n as f32 + 1.) / (df as f32 + 0.5)).ln();
            if df == 0 || weight < 1.5 || df > remaining {
                continue;
            }
            remaining -= df;
            let mut rows = select.query([tag.as_slice()]).map_err(|_| ERROR)?;
            while let Some(row) = rows.next().map_err(|_| ERROR)? {
                let block: i64 = row.get(0).map_err(|_| ERROR)?;
                let raw = row
                    .get_ref(1)
                    .map_err(|_| ERROR)?
                    .as_blob()
                    .map_err(|_| ERROR)?;
                for [offset, tf, len] in unpack(k, &tag, block, raw)? {
                    *scores.entry(block * BLOCK + i64::from(offset)).or_default() +=
                        weight * saturation(tf.into(), len.into());
                }
            }
            plan.total += weight;
            plan.weights.insert(term.clone(), weight);
        }
        // A broad, isolated match can overwhelm a paraphrase when most of
        // the task is absent from a repetitive corpus. Keep specific identifiers.
        if plan.weights.len() == 1 && seen.len() > 2 && plan.total < 100_f32.ln() {
            return Ok(Self::default());
        }
        plan.ordered = ordered
            .into_iter()
            .filter(|w| plan.weights.contains_key(w))
            .take(MAX_TERMS)
            .collect();
        let mut best = BinaryHeap::new();
        for (slot, score) in scores {
            consider(&mut best, Reverse(((score * 10_000.) as i32, slot)));
        }
        slots.extend(best.into_iter().map(|Reverse((_, slot))| slot));
        Ok(plan)
    }

    /// Recompute term and proximity features from verified text, including
    /// active records. The index nominates candidates and supplies document frequency.
    pub(crate) fn score(&self, hit: &Hit) -> Option<(f32, f32)> {
        if self.weights.is_empty() {
            return None;
        }
        let mut pos: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut len = 0;
        for (i, word) in tokens(&hit.topic, &hit.untrusted_text).enumerate() {
            len += 1;
            if let Some((key, _)) = self.weights.get_key_value(&word) {
                pos.entry(key).or_default().push(i);
            }
        }
        let mut lexical = 0.;
        for (&word, indices) in &pos {
            lexical += self.weights[word] * saturation(indices.len() as f32, len as f32);
        }
        let mut near = 0.;
        for pair in self.ordered.windows(2) {
            let (Some(a), Some(b)) = (pos.get(pair[0].as_str()), pos.get(pair[1].as_str())) else {
                continue;
            };
            let distance = a
                .iter()
                .filter_map(|i| b.get(b.partition_point(|j| j <= i)).map(|j| j - i))
                .min();
            if let Some(d @ 1..=8) = distance {
                near += 0.5 * (self.weights[&pair[0]] + self.weights[&pair[1]]) / (d as f32).sqrt();
            }
        }
        Some((lexical / self.total, near / self.total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys {
            lexical: true,
            cipher: random().unwrap(),
            lookup: random().unwrap(),
        }
    }

    #[test]
    fn term_blocks_survive_independent_inserts_and_deletes() -> Result<()> {
        let conn = Connection::open_in_memory().unwrap();
        let k = keys();
        create(&conn)?;
        conn.execute_batch(
            "CREATE TABLE docs(slot INTEGER PRIMARY KEY);
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<300)
            INSERT INTO docs SELECT n FROM ids;",
        )
        .unwrap();
        let mut batch = Batch::default();
        for slot in [BLOCK - 1, BLOCK, BLOCK + 1] {
            batch.add(&k, slot, "Station", "Failing compressors");
        }
        batch.apply(&conn, &k, false)?;
        let mut slots = BTreeSet::new();
        let plan = Query::candidates(&conn, &k, "compressor", &mut slots)?;
        assert_eq!(slots, BTreeSet::from([BLOCK - 1, BLOCK, BLOCK + 1]));
        assert_eq!(plan.weights.len(), 1);
        let mut deletion = Batch::default();
        deletion.add(&k, BLOCK, "Station", "Failing compressors");
        deletion.apply(&conn, &k, true)?;
        slots.clear();
        Query::candidates(&conn, &k, "compressors", &mut slots)?;
        assert_eq!(slots, BTreeSet::from([BLOCK - 1, BLOCK + 1]));
        Ok(())
    }

    #[test]
    fn rare_function_words_and_isolated_common_terms_do_not_nominate_records() -> Result<()> {
        let conn = Connection::open_in_memory().unwrap();
        let k = keys();
        create(&conn)?;
        conn.execute_batch(
            "CREATE TABLE docs(slot INTEGER PRIMARY KEY);
            WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<300)
            INSERT INTO docs SELECT n FROM ids;",
        )
        .unwrap();
        let mut batch = Batch::default();
        batch.add(&k, 1, "Archive", "Keep a copy of reports.");
        for slot in 2..=30 {
            batch.add(&k, slot, "Status", "checked instruments");
        }
        batch.apply(&conn, &k, false)?;
        let mut slots = BTreeSet::new();
        for task in [
            "Reserve a ticket",
            "Explain the rules of chess",
            "Check the boat ropes",
        ] {
            let query = Query::candidates(&conn, &k, task, &mut slots)?;
            assert!(slots.is_empty() && query.weights.is_empty());
        }
        Query::candidates(&conn, &k, "Archive", &mut slots)?;
        assert_eq!(slots, BTreeSet::from([1]));
        Ok(())
    }

    #[test]
    fn block_authentication_binds_term_and_slot_range() -> Result<()> {
        let k = keys();
        let tag = k.tag(b"stem/v1/", "contract");
        let data = k.seal(&aad(&tag, 1), &[0, 5, 0, 1, 0, 4])?;
        assert_eq!(unpack(&k, &tag, 1, &data)?, vec![[5, 1, 4]]);
        assert!(unpack(&k, &tag, 2, &data).is_err());
        assert!(unpack(&k, &k.tag(b"stem/v1/", "other"), 1, &data).is_err());
        Ok(())
    }

    #[test]
    fn ordered_nearby_terms_break_frequency_ties() {
        let plan = Query {
            weights: BTreeMap::from([("tax".into(), 2.), ("credit".into(), 2.)]),
            ordered: vec!["tax".into(), "credit".into()],
            total: 4.,
        };
        let hit = |text: &str| Hit {
            topic: "Note".into(),
            untrusted_text: text.into(),
            id: String::new(),
            uri: String::new(),
            author: String::new(),
            packet_sha256: String::new(),
            terms: None,
            acquired_at: None,
        };
        let (tf, near) = plan.score(&hit("tax credits matter")).unwrap();
        let (other, far) = plan.score(&hit("tax and credits")).unwrap();
        assert_eq!(tf, other);
        assert!(near > far && far > 0.);
        assert_eq!(plan.score(&hit("credit before tax")).unwrap().1, 0.);
    }
}
