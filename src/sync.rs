//! SVS v3 steady/suppression state. The caller validates and authorizes incoming
//! vectors. Timeouts use a monotonic clock, bootstrap validation uses Unix time.
use super::{Result, Vector};
use bytes::Bytes;
use std::{collections::BTreeMap, time::Instant};

const SUPPRESSION_MS: u64 = 200;

fn sample() -> Result<f64> {
    let mut bytes = [0; 4];
    getrandom::fill(&mut bytes).map_err(|_| "no timer entropy")?;
    Ok(f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX))
}

pub struct Sync {
    state: Vector,
    updated: BTreeMap<Bytes, u64>,
    aggregate: Option<Vector>,
    started: Instant,
    deadline: u64,
    period: u32,
}

impl Sync {
    pub fn new(period_ms: u32) -> Result<Self> {
        if period_ms < 1000 {
            return Err("minimum heartbeat is 1 second");
        }
        Ok(Self {
            state: Vector::default(),
            updated: BTreeMap::new(),
            aggregate: None,
            started: Instant::now(),
            deadline: 0,
            period: period_ms,
        })
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn wait_ms(&self) -> u64 {
        self.deadline.saturating_sub(self.now())
    }

    fn steady(&mut self, now: u64, jitter: f64) {
        self.aggregate = None;
        self.deadline = now + (f64::from(self.period) * (0.9 + 0.2 * jitter)).round() as u64;
    }

    fn replace(&mut self, merged: Vector, now: u64) {
        for (node, epochs) in &merged.nodes {
            if self.state.nodes.get(node) != Some(epochs) {
                self.updated.insert(node.clone(), now);
            }
        }
        self.state = merged;
    }

    /// Queue an immediate announcement of new local progress.
    pub fn publish(&mut self, vector: &[u8], unix: u64) -> Result<()> {
        let (merged, _) = self.state.reconcile(&Vector::decode(vector, unix)?)?;
        self.replace(merged, self.now());
        self.aggregate = None;
        self.deadline = 0;
        Ok(())
    }

    pub fn observe(&mut self, wire: &[u8], unix: u64) -> Result<()> {
        self.receive(Vector::decode(wire, unix)?, self.now(), sample()?)
    }

    fn behind(&self, peer: &Vector) -> Vec<&Bytes> {
        self.state
            .nodes
            .iter()
            .filter_map(|(node, epochs)| {
                let current = peer.nodes.get(node).is_some_and(|their| {
                    epochs
                        .iter()
                        .all(|(boot, seq)| their.get(boot).is_some_and(|value| value >= seq))
                });
                (!current).then_some(node)
            })
            .collect()
    }

    fn receive(&mut self, peer: Vector, now: u64, jitter: f64) -> Result<()> {
        let behind = self.behind(&peer);
        let stale = !behind.is_empty();
        if self.aggregate.is_none()
            && stale
            && behind.iter().all(|node| {
                self.updated
                    .get(*node)
                    .is_some_and(|then| now.saturating_sub(*then) <= SUPPRESSION_MS)
            })
        {
            return Ok(());
        }
        let merged = self.state.reconcile(&peer)?.0;
        if let Some(aggregate) = &self.aggregate {
            self.aggregate = Some(aggregate.reconcile(&peer)?.0);
        } else if stale {
            self.aggregate = Some(peer);
            self.deadline = now
                + (SUPPRESSION_MS as f64 * (1.0 - ((jitter - 1.0) * 10.0).exp())).round() as u64;
        } else {
            self.steady(now, jitter);
        }
        self.replace(merged, now);
        Ok(())
    }

    pub fn poll(&mut self) -> Result<Option<Bytes>> {
        let now = self.now();
        if now < self.deadline {
            return Ok(None);
        }
        self.expire(now, sample()?)
    }

    fn expire(&mut self, now: u64, jitter: f64) -> Result<Option<Bytes>> {
        let send = self
            .aggregate
            .as_ref()
            .is_none_or(|v| !self.behind(v).is_empty());
        self.steady(now, jitter);
        send.then(|| self.state.encode()).transpose()
    }
}

impl Default for Sync {
    fn default() -> Self {
        Self::new(30000).expect("valid default period")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vector(n: u8) -> Vector {
        let mut wire = hex::decode("c90fca0d0703080161d206d40102d60105").unwrap();
        *wire.last_mut().unwrap() = n;
        Vector::decode(&wire, 10).unwrap()
    }

    #[test]
    fn recent_updates_are_suppressed_and_unresolved_stale_peers_trigger_repair() {
        let mut s = Sync::default();
        s.publish(&vector(5).encode().unwrap(), 10).unwrap();
        assert!(s.poll().unwrap().is_some());
        assert!((27000..=33000).contains(&s.deadline));
        s.receive(vector(3), 100, 0.4).unwrap();
        assert!(s.aggregate.is_none());
        s.receive(vector(3), 1000, 0.95).unwrap();
        assert!((1000..=1200).contains(&s.deadline));
        assert_eq!(
            s.expire(1200, 0.5).unwrap(),
            Some(vector(5).encode().unwrap())
        );
        assert!(s.aggregate.is_none());
    }

    #[test]
    fn newer_peer_cancels_pending_repair_without_losing_progress() {
        let mut s = Sync::default();
        s.receive(vector(4), 20, 0.0).unwrap();
        s.receive(vector(2), 500, 0.3).unwrap();
        let deadline = s.deadline;
        s.receive(vector(7), 525, 0.3).unwrap();
        assert_eq!(deadline, s.deadline);
        assert!(s.expire(deadline, 0.2).unwrap().is_none());
        assert_eq!(s.state, vector(7));
        s.publish(&vector(8).encode().unwrap(), 100).unwrap();
        assert_eq!(s.poll().unwrap(), Some(vector(8).encode().unwrap()));
    }
}
