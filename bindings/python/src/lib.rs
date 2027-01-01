//! Native Python API. PyO3 converts Vec<u8> to Python bytes.
use pyo3::{exceptions::PyValueError, prelude::*};
use svs_v3_lab::packet;

fn value_error(message: &'static str) -> PyErr {
    PyValueError::new_err(message)
}

#[pyfunction]
fn public_key(seed: &[u8]) -> PyResult<Vec<u8>> {
    Ok(packet::public_key(seed).map_err(value_error)?.to_vec())
}

#[pyfunction]
fn sign_data(
    name: &[u8],
    key_name: &[u8],
    content: &[u8],
    seed: &[u8],
    freshness_ms: u32,
) -> PyResult<Vec<u8>> {
    Ok(
        packet::sign_data(name, key_name, content, seed, freshness_ms)
            .map_err(value_error)?
            .to_vec(),
    )
}

#[pyfunction]
fn verify_data(wire: &[u8], name: &[u8], key_name: &[u8], pin: &[u8]) -> PyResult<Vec<u8>> {
    Ok(packet::verify_data(wire, name, key_name, pin)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn interest(name: &[u8], lifetime_ms: u32) -> PyResult<Vec<u8>> {
    Ok(packet::interest(name, lifetime_ms)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn publication_name(node: &[u8], group: &[u8], boot: u64, sequence: u64) -> PyResult<Vec<u8>> {
    Ok(packet::publication_name(node, group, boot, sequence)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn reconcile_json(local: &[u8], peer: &[u8], now: u64) -> PyResult<String> {
    svs_v3_lab::reconcile_json(local, peer, now).map_err(value_error)
}

#[pyfunction]
fn issue(root: &str, role: &str, pin: &[u8], seed: &[u8], now: u64) -> PyResult<Vec<u8>> {
    svs_v3_lab::discovery::issue(root, role, pin, seed, now).map_err(value_error)
}

#[pyfunction]
fn authorize(
    wire: &[u8],
    root: &str,
    role: &str,
    action: &str,
    authority: &[u8],
    now: u64,
) -> PyResult<String> {
    svs_v3_lab::discovery::authorize(wire, root, role, action, authority, now).map_err(value_error)
}

#[pyfunction]
fn segment_name(base: &[u8], index: u32) -> PyResult<Vec<u8>> {
    Ok(packet::segment_name(base, index)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn sign_segment(
    base: &[u8],
    key: &[u8],
    content: &[u8],
    seed: &[u8],
    index: u32,
    last: u32,
) -> PyResult<Vec<u8>> {
    Ok(packet::sign_segment(base, key, content, seed, index, last)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn verify_segment(
    wire: &[u8],
    base: &[u8],
    key: &[u8],
    pin: &[u8],
    index: u32,
    last: u32,
) -> PyResult<Vec<u8>> {
    Ok(packet::verify_segment(wire, base, key, pin, index, last)
        .map_err(value_error)?
        .to_vec())
}

#[pyclass]
struct Sync(svs_v3_lab::sync::Sync);

#[pymethods]
impl Sync {
    #[new]
    fn new(period_ms: u32) -> PyResult<Self> {
        Ok(Self(
            svs_v3_lab::sync::Sync::new(period_ms).map_err(value_error)?,
        ))
    }
    fn wait_ms(&self) -> u64 {
        self.0.wait_ms()
    }
    fn publish(&mut self, wire: &[u8], now: u64) -> PyResult<()> {
        self.0.publish(wire, now).map_err(value_error)
    }
    fn observe(&mut self, wire: &[u8], now: u64) -> PyResult<()> {
        self.0.observe(wire, now).map_err(value_error)
    }
    fn poll(&mut self) -> PyResult<Option<Vec<u8>>> {
        Ok(self.0.poll().map_err(value_error)?.map(|b| b.to_vec()))
    }
}

#[pyfunction]
fn issue_certificate(
    root: &str,
    role: &str,
    generation: u64,
    pin: &[u8],
    seed: &[u8],
    now: u64,
) -> PyResult<Vec<u8>> {
    Ok(
        svs_v3_lab::certificate::issue(root, role, generation, pin, seed, now)
            .map_err(value_error)?
            .to_vec(),
    )
}

#[pymodule]
fn ndn_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(public_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign_data, m)?)?;
    m.add_function(wrap_pyfunction!(verify_data, m)?)?;
    m.add_function(wrap_pyfunction!(interest, m)?)?;
    m.add_function(wrap_pyfunction!(publication_name, m)?)?;
    m.add_function(wrap_pyfunction!(reconcile_json, m)?)?;
    m.add_function(wrap_pyfunction!(issue, m)?)?;
    m.add_function(wrap_pyfunction!(authorize, m)?)?;
    m.add_function(wrap_pyfunction!(segment_name, m)?)?;
    m.add_function(wrap_pyfunction!(sign_segment, m)?)?;
    m.add_function(wrap_pyfunction!(verify_segment, m)?)?;
    m.add_function(wrap_pyfunction!(issue_certificate, m)?)?;
    m.add_class::<Sync>()?;
    m.add_class::<Agent>()?;
    Ok(())
}

/// A private profile shared with native Rust, Node and MCP clients.
#[pyclass]
struct Agent {
    home: std::path::PathBuf,
}

impl Agent {
    fn invoke<T: serde::Serialize, F: Future<Output = ndn_agent::Result<T>> + Send>(
        &self,
        py: Python<'_>,
        work: F,
    ) -> PyResult<Py<PyAny>> {
        let raw = py
            .detach(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "runtime unavailable")?;
                let output = runtime.block_on(work)?;
                serde_json::to_string(&output).map_err(|_| "encoding failed")
            })
            .map_err(value_error)?;
        Ok(py.import("json")?.call_method1("loads", (raw,))?.unbind())
    }
}

#[pymethods]
impl Agent {
    #[new]
    fn new(home: std::path::PathBuf) -> PyResult<Self> {
        ndn_agent::Agent::open(&home).map_err(value_error)?;
        Ok(Self { home })
    }
    fn remember(&self, py: Python<'_>, topic: &str, text: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.remember(topic, text)
        })
    }
    fn read(&self, py: Python<'_>, id: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async { ndn_agent::Agent::open(&self.home)?.read(id) })
    }
    fn recall(&self, py: Python<'_>, query: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.recall(query)
        })
    }
    fn prepare(&self, py: Python<'_>, task: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.prepare(task)
        })
    }
    fn reputation(&self, py: Python<'_>, agent: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.reputation(agent)
        })
    }
    fn receive(&self, py: Python<'_>, agent: &str, handle: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?
                .receive(agent, handle)
                .await
        })
    }
    fn context(&self, py: Python<'_>, query: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.context(query).await
        })
    }
    fn find(&self, py: Python<'_>, skill: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.find(skill).await
        })
    }
    fn index_stats(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.index_stats()
        })
    }
    fn archive(
        &self,
        py: Python<'_>,
        entries: Vec<std::collections::BTreeMap<String, String>>,
    ) -> PyResult<Py<PyAny>> {
        self.invoke(py, async move {
            let records: Vec<ndn_agent::Entry> = serde_json::from_value(serde_json::json!(entries))
                .map_err(|_| "expected {topic,text} records")?;
            ndn_agent::Agent::open(&self.home)?.archive(&records)
        })
    }
    fn federated(&self, py: Python<'_>, query: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.federated(query).await
        })
    }
    fn discover(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.discover().await
        })
    }
    fn acquire(&self, py: Python<'_>, agent: &str, id: &str) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?.acquire(agent, id).await
        })
    }
    fn delegate(
        &self,
        py: Python<'_>,
        agent: &str,
        skill: &str,
        id: &str,
        job: &str,
    ) -> PyResult<Py<PyAny>> {
        self.invoke(py, async {
            ndn_agent::Agent::open(&self.home)?
                .delegate(agent, skill, id, job)
                .await
        })
    }
}
