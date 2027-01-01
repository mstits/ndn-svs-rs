//! Transportable work evidence. A reviewer signs a digest of a complete,
//! expiring bundle. Verification does not depend on a remote reputation score.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    reviewer: String,
    job: String,
    issued: u64,
    expires: u64,
    grant: String,
    input: String,
    source: memory::Item,
    assessment: Assessment,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    evidence: Evidence,
    signature: String,
}

#[derive(Serialize, Debug, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PortableHistory {
    pub reviewers: usize,
    pub verified_inputs: usize,
    pub disputed_inputs: usize,
    pub ignored: usize,
    pub skills: BTreeMap<String, SkillHistory>,
}

impl Agent {
    pub fn export_review(&self, job: &str, ttl: u64) -> Result<Value> {
        if !(1..=2592000).contains(&ttl) || !label(job) {
            return Err("invalid review scope");
        }
        let mut s = self.state()?;
        let a = s.assessments.remove(job).ok_or("missing job assessment")?;
        let checked = self.assess(&s, job, &a)?;
        let input = checked.grant.input;
        let issued = now();
        let evidence = Evidence {
            reviewer: self.config.name.clone(),
            job: job.into(),
            issued,
            expires: issued + ttl,
            grant: s.jobs.remove(job).ok_or("missing grant")?,
            source: s.items.remove(&input).ok_or("missing source")?,
            input,
            assessment: a,
        };
        let digest = hash(&encode(&evidence)?);
        let signature = hex::encode(self.seal(&format!("review/{job}/{digest}"), &digest, 1)?);
        serde_json::to_value(Bundle {
            evidence,
            signature,
        })
        .map_err(|_| "invalid review")
    }

    fn check_bundle(&self, bundle: &Bundle, time: u64) -> Result<Checked> {
        let e = &bundle.evidence;
        if !label(&e.job)
            || !id(&e.input)
            || !self.peer(&e.reviewer)?.reviews
            || e.reviewer == e.assessment.worker
            || e.issued > time.saturating_add(5)
            || e.expires <= time
            || e.expires <= e.issued
            || e.expires - e.issued > 2592000
            || e.assessment.checked_at > e.issued
            || e.source.private.is_some()
            || e.source.receipt.is_none()
        {
            return Err("expired or unapproved reviewer evidence");
        }
        let digest = hash(&encode(e)?);
        let statement: String = self.verify(
            &e.reviewer,
            &format!("review/{}/{digest}", e.job),
            &hex::decode(&bundle.signature).map_err(|_| "invalid review packet")?,
        )?;
        if statement != digest {
            return Err("wrong review digest");
        }
        let mut snapshot = State::default();
        snapshot.jobs.insert(e.job.clone(), e.grant.clone());
        snapshot
            .items
            .insert(e.input.clone(), decode(&encode(&e.source)?)?);
        let result = self.assess_as(&snapshot, &e.reviewer, &e.job, &e.assessment)?;
        if result.grant.issued < e.source.receipt.as_ref().ok_or("missing receipt")?.time {
            return Err("assignment precedes acquisition");
        }
        Ok(result)
    }

    /// Operator import. Retrying identical evidence is idempotent. A second
    /// statement for an unexpired issuer/job cannot silently replace it.
    pub fn import_review(&self, raw: &[u8]) -> Result<Reputation> {
        if raw.len() > 131072 {
            return Err("oversize review");
        }
        let bundle: Bundle = decode(raw)?;
        let checked = self.check_bundle(&bundle, now())?;
        let e = &bundle.evidence;
        let key = format!("{}/{}", e.reviewer, e.job);
        self.update(|s| {
            s.reviews.retain(|_, r| r.evidence.expires > now());
            if let Some(old) = s.reviews.get(&key) {
                if old.signature != bundle.signature {
                    return Err("conflicting reviewer job");
                }
            } else {
                if s.reviews.len() >= 128 {
                    return Err("review store full");
                }
                s.reviews.insert(key, bundle);
            }
            Ok(())
        })?;
        self.reputation(&checked.grant.worker)
    }

    pub(super) fn portable_history(&self, s: &State, worker: &str) -> Option<PortableHistory> {
        let mut checked = BTreeMap::new();
        let mut reviewers = std::collections::BTreeSet::new();
        let mut history = PortableHistory::default();
        for b in s
            .reviews
            .values()
            .filter(|b| b.evidence.assessment.worker == worker)
        {
            match self.check_bundle(b, now()) {
                Ok(record) => {
                    reviewers.insert(&b.evidence.reviewer);
                    *checked
                        .entry((record.grant.skill, record.input_hash))
                        .or_insert(true) &= record.matched;
                }
                Err(_) => history.ignored += 1,
            }
        }
        if checked.is_empty() && history.ignored == 0 {
            return None;
        }
        history.reviewers = reviewers.len();
        for ((skill, _), matches) in checked {
            let entry = history.skills.entry(skill).or_default();
            if matches {
                entry.verified_inputs += 1;
                history.verified_inputs += 1;
            } else {
                entry.disputed_inputs += 1;
                history.disputed_inputs += 1;
            }
        }
        Some(history)
    }
}
