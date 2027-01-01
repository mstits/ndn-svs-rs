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
    Ok(())
}
