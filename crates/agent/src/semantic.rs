//! Verified local search with optional encrypted archive candidates.
use super::*;
use model2vec_rs::model::StaticModel;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

const MODEL: &str = "minishlab/potion-base-8M";
pub(crate) const MIN_SIM: f32 = 0.42;
static CACHE: Mutex<Option<(PathBuf, Arc<StaticModel>)>> = Mutex::new(None);

fn checked(dir: &Path, file: &str, size: u64, expected: &str) -> Result<Vec<u8>> {
    let path = dir.join(file);
    let f = File::open(path).map_err(|_| "embedding file missing")?;
    let mut bytes = Vec::new();
    f.take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read embedding file")?;
    if bytes.len() as u64 != size || hash(&bytes) != expected {
        return Err("embedding asset integrity check failed");
    }
    Ok(bytes)
}

fn model(dir: &Path) -> Result<Arc<StaticModel>> {
    if !dir.is_absolute() {
        return Err("expected absolute model directory");
    }
    let mut cache = CACHE.lock().map_err(|_| "model cache unavailable")?;
    if let Some((path, instance)) = &*cache
        && path == dir
    {
        return Ok(instance.clone());
    }
    let tokenizer = checked(
        dir,
        "tokenizer.json",
        683666,
        "e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50",
    )?;
    let weights = checked(
        dir,
        "model.safetensors",
        30236760,
        "f65d0f325faadc1e121c319e2faa41170d3fa07d8c89abd48ca5358d9a223de2",
    )?;
    let config = checked(
        dir,
        "config.json",
        202,
        "2a6ac0e9aaa356a68a5688070db78fc3a464fefe85d2f06a1905ce3718687553",
    )?;
    let instance = Arc::new(
        StaticModel::from_bytes(tokenizer, weights, config, Some(true))
            .map_err(|_| "cannot load local embedding model")?,
    );
    *cache = Some((dir.into(), instance.clone()));
    Ok(instance)
}

#[derive(Serialize, Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Context {
    pub mode: String,
    pub evidence: Vec<Hit>,
    pub scores: BTreeMap<String, f32>,
    pub skipped: usize,
    pub text_bytes: usize,
}

pub(crate) fn is_noise(word: &str) -> bool {
    const NOISE: &[&str] = &[
        "a", "an", "the", "to", "of", "this", "that", "was", "is", "for", "it", "do", "did",
        "what", "where", "which", "my", "we", "i", "our", "and", "before", "how", "can", "on",
        "in", "please", "are", "about", "find", "me", "with", "should", "could", "you", "last",
        "previous", "say", "said", "use",
    ];
    NOISE.contains(&word)
}

fn terms(s: &str) -> BTreeSet<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn cosine(query: &[f32], v: &[f32]) -> f32 {
    query
        .iter()
        .zip(v)
        .map(|(a, b)| a * b)
        .sum::<f32>()
        .clamp(-1., 1.)
}

impl Agent {
    /// Only accept the reviewed model revision. An explicit broken configuration
    /// returns an error, so users do not silently lose semantic retrieval.
    pub fn enable_semantic(&self, dir: &Path) -> Result<&'static str> {
        let dir = dir
            .canonicalize()
            .map_err(|_| "missing embedding model directory")?;
        model(&dir)?;
        self.replace_setting("model.json", &encode(&dir)?)?;
        Ok(MODEL)
    }
    pub(crate) fn embeddings(&self) -> Result<Option<Arc<StaticModel>>> {
        let setting = self.dir.join("model.json");
        if !setting
            .try_exists()
            .map_err(|_| "cannot check model setting")?
        {
            return Ok(None);
        }
        Ok(Some(model(&load::<PathBuf>(&setting)?)?))
    }
    pub fn semantic_enabled(&self) -> bool {
        self.dir.join("model.json").is_file()
    }
    pub(crate) fn search(
        &self,
        query: &str,
        limit: usize,
        budget: usize,
        strict: bool,
    ) -> Result<Context> {
        if query.len() > 2048 || strict && query.trim().is_empty() {
            return Err("expected a non-empty task up to 2048 bytes");
        }
        let model = self.embeddings()?;
        let vector = model
            .as_ref()
            .map(|m| m.encode_single(&query.to_lowercase()));
        let (archive, plan) = if !query.trim().is_empty() && self.has_index()? {
            self.candidates(
                query,
                vector.as_deref().ok_or("archive requires semantic model")?,
            )?
        } else {
            Default::default()
        };
        // Neither the active vault nor its private archive participate in a served query.
        let items = if self.shared {
            BTreeMap::new()
        } else {
            self.state()?.items
        };
        let active = items.into_iter().map(|(key, item)| self.hit(&key, &item));
        self.rank(
            query,
            active.chain(archive.into_iter().map(Ok)),
            limit,
            budget,
            strict,
            &plan,
        )
    }

    /// Re-score signed candidates locally, including those returned by other devices.
    pub(crate) fn rank(
        &self,
        query: &str,
        hits: impl IntoIterator<Item = Result<Hit>>,
        limit: usize,
        budget: usize,
        strict: bool,
        plan: &index::Query,
    ) -> Result<Context> {
        let all = terms(query);
        if !query.trim().is_empty() && all.is_empty() {
            return Err("expected searchable terms");
        }
        let reduced = all
            .iter()
            .filter(|w| !is_noise(w))
            .cloned()
            .collect::<BTreeSet<_>>();
        let keywords = if reduced.is_empty() { &all } else { &reduced };
        let model = self.embeddings()?;
        let vector = model
            .as_ref()
            .map(|m| m.encode_single(&query.to_lowercase()));
        let mut ranked = Vec::new();
        let mut skipped = 0;
        let focused = model
            .as_ref()
            .filter(|_| !reduced.is_empty())
            .map(|m| m.encode_single(&reduced.iter().cloned().collect::<Vec<_>>().join(" ")));
        let mut seen = BTreeSet::new();
        for found in hits {
            let Ok(hit) = found else {
                skipped += 1;
                continue;
            };
            if !seen.insert(hit.id.clone()) {
                continue;
            }
            let title = terms(&hit.topic);
            let text = terms(&hit.untrusted_text);
            let top = keywords.intersection(&title).count();
            let body = keywords.intersection(&text).count();
            let exact = hit.topic.eq_ignore_ascii_case(query);
            let lexical = (top as f32 + 0.65 * body as f32) / keywords.len().max(1) as f32;
            // Preserve the full sentence and compare a second view containing
            // only content words. Titles help separate neighboring subjects.
            let (semantic, agreement, sentence) = if let (Some(m), Some(q)) = (&model, &vector) {
                let doc = m.encode_single(&format!("{}. {}", hit.topic, hit.untrusted_text));
                let sentence = cosine(q, &doc);
                let focus = focused.as_ref().unwrap_or(q);
                let core = cosine(focus, &doc);
                let heading = cosine(focus, &m.encode_single(&hit.topic));
                let context = 0.55 * sentence + 0.45 * core;
                let score = context + 0.32 * (heading - context).max(0.);
                (score, sentence.min(core), sentence)
            } else {
                (0., 0., 0.)
            };
            let sparse = plan.score(&hit);
            let accepted = exact
                || sparse.is_some_and(|(bm25, _)| bm25 >= 0.32)
                || keywords.is_empty()
                || semantic >= MIN_SIM
                || (lexical > 0. && (!strict || lexical >= 0.3));
            let score = if exact {
                1.0
            } else if let Some((bm25, near)) = sparse {
                let fused = (bm25 + sentence + 0.6 * near).max(0.);
                // Monotone compression keeps exact title matches first.
                fused / (1. + fused)
            } else if model.is_some() {
                (0.76 * semantic.max(0.) + 0.24 * lexical.min(1.)).min(0.999)
            } else {
                lexical.min(0.999)
            };
            ranked.push((score, hit, accepted, agreement));
        }
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        // Relax the absolute threshold only for a clear winner corroborated
        // by both views. Ambiguous low scores never fill the remaining slots.
        let runner_up = ranked.get(1).map_or(0., |r| r.0);
        let mut out = Context {
            mode: if model.is_some() { MODEL } else { "lexical" }.into(),
            evidence: vec![],
            scores: BTreeMap::new(),
            skipped,
            text_bytes: 0,
        };
        for (position, (score, h, accepted, agreement)) in ranked.into_iter().enumerate() {
            if !accepted && (position != 0 || agreement < 0.32 || score - runner_up < 0.04) {
                continue;
            }
            if out.evidence.len() >= limit {
                break;
            }
            let bytes = h.topic.len() + h.untrusted_text.len();
            if out.text_bytes + bytes > budget {
                continue;
            }
            out.text_bytes += bytes;
            out.scores.insert(h.id.clone(), score);
            out.evidence.push(h);
        }
        Ok(out)
    }
    /// Read-only task preparation. Neither misses nor matches trigger network access.
    pub fn prepare(&self, task: &str) -> Result<Context> {
        self.search(task, 3, 4096, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits_and_bad_model_fail_closed() -> Result<()> {
        let dir =
            std::env::temp_dir().join(format!("ndn-search-{}", hex::encode(random()?.as_ref())));
        Agent::init(&dir, "reader", "/lab")?;
        let agent = Agent::open(&dir)?;
        let result = (|| {
            for i in 0..6 {
                agent.remember("Shift log", &format!("Entry {i}"))?;
            }
            assert_eq!(agent.prepare("shift log")?.evidence.len(), 3);
            assert!(agent.prepare("    ").is_err());
            assert!(agent.prepare(&"q".repeat(2049)).is_err());
            assert!(agent.prepare("unrelated")?.evidence.is_empty());
            for c in ["a", "b", "c"] {
                agent.remember("Briefing", &c.repeat(2300))?;
            }
            let context = agent.prepare("briefing")?;
            assert_eq!(context.evidence.len(), 1);
            assert_eq!(context.text_bytes, 2308);
            private_file(&dir.join("tokenizer.json"), b"bad model")?;
            assert!(agent.enable_semantic(&dir).is_err());
            assert!(!agent.semantic_enabled());
            agent.replace_setting("model.json", &encode(&dir)?)?;
            assert!(agent.prepare("shift log").is_err());
            Ok(())
        })();
        let _ = fs::remove_dir_all(dir);
        result
    }
}
